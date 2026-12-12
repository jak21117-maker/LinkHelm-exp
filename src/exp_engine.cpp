// LinkHelm-exp — WinDivert + SOCKS5 transparent data plane implementation.
// See exp_engine.h for the architecture summary.
//
// Provenance: the TCP "address reflection" scheme follows okatodev/wfp-divert
// (MIT, vendored under wfp-divert-ref/) with the plan document's P0 fixes:
//   - RFC 1929 username/password auth (method 0x02)
//   - no global lock held across the UDP ASSOCIATE handshake
//   - relay endpoint validation on every UDP reply
//   - fail-CLOSED: a packet we cannot proxy is dropped, never reinjected
// WinDivert itself is loaded dynamically (LoadLibrary) — no import lib.
#include "exp_engine.h"
#include "cancel_io.h"

#include "exp_socks5.h"
#include "net_control.h"
#include "capture_filter.h"
#include "link_coord.h"
#include "event_groups.h"
#include "dns_pool_check.h"

// NOTE: all libstdc++ headers MUST come before the Windows/SAL headers —
// sal.h `#define __out` (and friends) poisons STL internals otherwise.
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "tcp_io_pool.h"
#include "dial_pool.h"
#include "textconv.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include "windivert.h"

// SIO_KEEPALIVE_VALS is declared in mstcpip.h, which is not present in every
// MinGW-w64 sysroot. Define the ioctl locally (same layout as WinDivert-
// based relays and ProxyBridge pb_relay.c:711-718).
#ifndef SIO_KEEPALIVE_VALS
#define SIO_KEEPALIVE_VALS _WSAIOW(IOC_VENDOR, 4)
#endif
// this behaviour stops Windows from converting an ICMP port-unreachable
// for an earlier UDP reply into WSAECONNRESET on the next recvfrom.
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
struct TcpKeepaliveVals {
    ULONG onoff;
    ULONG keepalivetime;
    ULONG keepaliveinterval;
};

namespace linkhelm {

// v1.0.0: ToUtf8/FromUtf8 definitions moved to textconv.cpp (their
// declared home since v0.5.11) so file_transfer and the shell no longer
// pull the whole engine translation unit just for the converters.
namespace {

using linkhelm::FromUtf8;
using linkhelm::ToUtf8;

// ---------------------------------------------------------------- WinDivert
// Function pointer table, resolved at Start from WinDivert.dll next to the
// exe. Keeping this dynamic avoids MinGW/MSVC import-lib friction entirely.
typedef HANDLE (*WD_Open)(const char*, WINDIVERT_LAYER, INT16, UINT64);
typedef BOOL (*WD_Close)(HANDLE);
typedef BOOL (*WD_Recv)(HANDLE, PVOID, UINT, UINT*, WINDIVERT_ADDRESS*);
typedef BOOL (*WD_Send)(HANDLE, const PVOID, UINT, UINT*,
                        const WINDIVERT_ADDRESS*);
// v0.7.4: derive the signatures from the shipped windivert.h instead of
// hand-writing them. The bundled header declares these as BOOL; the old
// void/UINT typedefs were an ABI mismatch (report 06, P2).
using WD_Shutdown = decltype(&WinDivertShutdown);
using WD_Parse = decltype(&WinDivertHelperParsePacket);
using WD_Checksums = decltype(&WinDivertHelperCalcChecksums);

struct WD {
    HMODULE dll = nullptr;
    WD_Open open = nullptr;
    WD_Close close = nullptr;
    WD_Shutdown shutdown_recv = nullptr;
    WD_Recv recv = nullptr;
    WD_Send send = nullptr;
    WD_Parse parse = nullptr;
    WD_Checksums checksums = nullptr;
    bool ok() const { return dll && open && close && shutdown_recv && recv && send &&
                             parse && checksums; }
};

bool LoadWinDivert(WD* wd, std::wstring* err) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t sl = dir.rfind(L'\\');
    if (sl != std::wstring::npos) dir = dir.substr(0, sl);
    std::wstring path = dir + L"\\WinDivert.dll";
    wd->dll = LoadLibraryW(path.c_str());
    if (!wd->dll) {
        if (err)
            *err = L"WinDivert.dll load failed (must be next to exe): " + path;
        return false;
    }
    wd->open = reinterpret_cast<WD_Open>(
        GetProcAddress(wd->dll, "WinDivertOpen"));
    wd->close = reinterpret_cast<WD_Close>(
        GetProcAddress(wd->dll, "WinDivertClose"));
    wd->shutdown_recv = reinterpret_cast<WD_Shutdown>(
        GetProcAddress(wd->dll, "WinDivertShutdown"));
    wd->recv = reinterpret_cast<WD_Recv>(
        GetProcAddress(wd->dll, "WinDivertRecv"));
    wd->send = reinterpret_cast<WD_Send>(
        GetProcAddress(wd->dll, "WinDivertSend"));
    wd->parse = reinterpret_cast<WD_Parse>(
        GetProcAddress(wd->dll, "WinDivertHelperParsePacket"));
    wd->checksums = reinterpret_cast<WD_Checksums>(
        GetProcAddress(wd->dll, "WinDivertHelperCalcChecksums"));
    if (!wd->ok()) {
        if (err) *err = L"WinDivert.dll missing required exports";
        FreeLibrary(wd->dll);
        wd->dll = nullptr;
        return false;
    }
    return true;
}

// ----------------------------------------------------------------- helpers
uint32_t IpToNet(const std::string& ip) {  // network order
    uint32_t v = 0;
    inet_pton(AF_INET, ip.c_str(), &v);
    return v;
}

bool IsBypassDst(uint32_t dst_net) {
    uint32_t h = ntohl(dst_net);
    uint8_t o1 = (uint8_t)(h >> 24), o2 = (uint8_t)(h >> 16);
    if (o1 == 0 || o1 == 10 || o1 == 127) return true;             // 0/8, 10/8, 127/8
    if (o1 == 169 && o2 == 254) return true;                       // link-local
    if (o1 == 172 && o2 >= 16 && o2 <= 31) return true;            // 172.16/12
    if (o1 == 192 && o2 == 168) return true;                       // 192.168/16
    if (o1 >= 224) return true;                                    // multicast + reserved
    return false;
}

// Protected/anti-cheat services must NEVER be routed through the phone
// SOCKS5 plane: doing so trips integrity checks, hardware/account bans and
// can break the anti-cheat handshake entirely. Their packets are reinjected
// verbatim (Windows' native route) instead of being proxied. This is the
// same "should_proxy=false -> WinDivertSend verbatim" pattern used by the
// vendored wfp-divert reference (src/divert.cpp:707-733), adapted here with a
// PID-name cache so the OS connection table is not walked on every packet.
namespace anticheat {

std::wstring LowerW(std::wstring s) {
    for (wchar_t& c : s) c = static_cast<wchar_t>(std::towlower(c));
    return s;
}

// Built-in denylist (process image names). Kept deliberately to the services
// that actually enforce anti-cheat / DRM, NOT to game executables themselves.
// Extra names can be added via linkhelm_direct_exes.txt (one name per line).
const wchar_t* kBuiltinNames[] = {
    // Riot Vanguard
    L"vanguard.exe", L"vgtray.exe", L"vgk.exe",
    // Tencent ACE (Anti-Cheat Expert) / SGuard
    L"ace-service.exe", L"ace-tray.exe", L"acesv.exe", L"aceclient.exe",
    L"sguard64.exe", L"sguard32.exe", L"ace-base64.exe",
    // Easy Anti-Cheat
    L"easyanticheat.exe", L"easyanticheat_eos.exe", L"eaclauncher.exe",
    // BattlEye
    L"beservice.exe", L"beclient.exe", L"belauncher.exe",
    // nProtect GameGuard
    L"npkcrypt.exe", L"npkcmsvc.exe", L"npclient.exe", L"npgg.exe",
    // Tencent TenProtect / TP
    L"tenprotect.exe", L"tphelper.exe", L"tpservice.exe", L"qqprotect.exe",
    // only egress is the phone SOCKS5 relay (the native route has no Internet),
    // so forcing these processes DIRECT leaves them offline. Steam++'s loopback
    // proxy (127.0.0.1:<port>) is handled by Steam++ itself; its upstream MUST
    // be captured by WinDivert and carried over the phone SOCKS5 plane. The
};

struct NameCache {
    std::mutex mtx;
    std::unordered_map<DWORD, std::wstring> by_pid;   // "" = not found
    std::unordered_set<std::wstring> direct_names;
};

NameCache& Cache() {
    static NameCache c;
    return c;
}

// Load extra process names once from linkhelm_direct_exes.txt next to the exe.
void LoadDirectExeFile() {
    NameCache& c = Cache();
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t sl = dir.rfind(L'\\');
    if (sl != std::wstring::npos) dir = dir.substr(0, sl);
    FILE* f = _wfopen((dir + L"\\linkhelm_direct_exes.txt").c_str(), L"r,ccs=UTF-8");
    if (!f) return;
    wchar_t line[512];
    while (fgetws(line, 512, f)) {
        std::wstring n(line);
        while (!n.empty() && (n.back() == L'\r' || n.back() == L'\n' ||
                              n.back() == L' ' || n.back() == L'\t')) n.pop_back();
        size_t p = n.find_first_not_of(L" \t");
        if (p == std::wstring::npos || n[p] == L'#') continue;
        if (p) n = n.substr(p);
        if (!n.empty()) c.direct_names.insert(LowerW(n));
    }
    fclose(f);
}

void InitNames() {
    NameCache& c = Cache();
    {
        std::lock_guard<std::mutex> lk(c.mtx);
        if (!c.direct_names.empty()) return;   // already initialised
        for (const wchar_t* n : kBuiltinNames) c.direct_names.insert(LowerW(n));
    }
    LoadDirectExeFile();
}

std::wstring ProcessName(DWORD pid) {
    NameCache& c = Cache();
    {
        std::lock_guard<std::mutex> lk(c.mtx);
        auto it = c.by_pid.find(pid);
        if (it != c.by_pid.end()) return it->second;
    }
    std::wstring name;
    // Fast path: Toolhelp snapshot gives the image name without opening the
    // process (works even for protected PIDs we cannot OpenProcess).
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) { name = LowerW(pe.szExeFile); break; }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    if (name.empty()) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (h) {
            wchar_t buf[MAX_PATH]{};
            DWORD n = MAX_PATH;
            if (QueryFullProcessImageNameW(h, 0, buf, &n) && n > 0) {
                std::wstring full(buf);
                size_t slash = full.find_last_of(L"\\/");
                name = LowerW(slash == std::wstring::npos ? full
                                                          : full.substr(slash + 1));
            }
            CloseHandle(h);
        }
    }
    {
        std::lock_guard<std::mutex> lk(c.mtx);
        // v0.8.1: bound the PID cache (only relay modes 1/2 populate it, but
        // it used to grow forever without a cap like direct_names has).
        if (c.by_pid.size() >= 4096) c.by_pid.clear();
        c.by_pid[pid] = name;   // "" cached too (avoids repeated work for gone PIDs)
    }
    return name;
}

bool IsDirectProcess(DWORD pid) {
    if (pid == 0) return false;
    std::wstring name = LowerW(ProcessName(pid));  // defensive: normalise here
    if (name.empty()) return false;
    NameCache& c = Cache();
    std::lock_guard<std::mutex> lk(c.mtx);
    return c.direct_names.find(name) != c.direct_names.end();
}

// Reverse-map a captured outbound flow to its owning PID using the OS table.
// Ports arrive in network order from WinDivert and from the IP helper API.
uint32_t PidByUdp(uint32_t src_ip_net, uint16_t src_port_net) {
    ULONG sz = 0;
    if (GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET,
                            UDP_TABLE_OWNER_PID, 0) != ERROR_INSUFFICIENT_BUFFER ||
        sz == 0) return 0;
    std::vector<uint8_t> buf(sz);
    auto* t = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
    if (GetExtendedUdpTable(t, &sz, FALSE, AF_INET,
                            UDP_TABLE_OWNER_PID, 0) != NO_ERROR) return 0;
    for (DWORD i = 0; i < t->dwNumEntries; ++i) {
        const auto& r = t->table[i];
        if ((r.dwLocalAddr == src_ip_net || r.dwLocalAddr == 0) &&
            static_cast<uint16_t>(r.dwLocalPort) == src_port_net)
            return r.dwOwningPid;
    }
    return 0;
}

uint32_t PidByTcp(uint32_t src_ip_net, uint16_t src_port_net,
                  uint32_t dst_ip_net, uint16_t dst_port_net) {
    ULONG sz = 0;
    if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) != ERROR_INSUFFICIENT_BUFFER ||
        sz == 0) return 0;
    std::vector<uint8_t> buf(sz);
    auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    if (GetExtendedTcpTable(t, &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) return 0;
    for (DWORD i = 0; i < t->dwNumEntries; ++i) {
        const auto& r = t->table[i];
        if ((r.dwLocalAddr == src_ip_net || r.dwLocalAddr == 0) &&
            static_cast<uint16_t>(r.dwLocalPort) == src_port_net &&
            r.dwRemoteAddr == dst_ip_net &&
            static_cast<uint16_t>(r.dwRemotePort) == dst_port_net)
            return r.dwOwningPid;
    }
    return 0;
}

}  // namespace anticheat

std::wstring IpW(uint32_t net) {
    in_addr a;
    a.s_addr = net;
    char b[32] = "";
    inet_ntop(AF_INET, &a, b, sizeof(b));
    return FromUtf8(b);
}

// IPv6 addresses that must stay on the LAN and are therefore safe to pass
// through (the phone's SOCKS5 only supports ATYP=IPv4). Everything else is
// dropped so the OS falls back to IPv4 instead of leaking onto the native
// uplink or dying in a black hole.
bool IsIpv6Local(const UINT32 a[4]) {
    uint32_t w0 = ntohl(a[0]);
    uint8_t b0 = (uint8_t)(w0 >> 24);
    uint8_t b1 = (uint8_t)(w0 >> 16);
    if (b0 == 0xff) return true;                          // ff00::/8 multicast
    if (b0 == 0xfe && (b1 & 0xc0) == 0x80) return true;   // fe80::/10 link-local
    if (a[0] == 0 && a[1] == 0 && a[2] == 0 &&
        (a[3] == 0 || a[3] == htonl(1))) return true;      // :: and ::1
    if (a[0] == 0 && a[1] == 0 && a[2] == htonl(0xffff))
        return true;                                       // ::ffff:0:0/96 mapped
    return false;
}

// AAAA (QTYPE=28) suppression. With no IPv6 SOCKS5 support, returning a
// clean NOERROR + zero answers makes the OS stop attempting IPv6 entirely
// (no black-holed Happy-Eyeballs sockets, no egress IP flapping).
bool IsAaaaOnlyQuery(const uint8_t* q, size_t n) {
    if (n < 12) return false;
    uint16_t qdcount = (q[4] << 8) | q[5];
    if (qdcount != 1) return false;
    size_t p = 12;
    while (p < n && q[p] != 0) {
        if (q[p] & 0xc0) return false;          // compressed QNAME in query
        p += 1 + q[p];
    }
    if (p + 4 >= n) return false;
    ++p;                                       // skip the root label
    uint16_t qtype = (q[p] << 8) | q[p + 1];
    return qtype == 28;                         // AAAA
}

// Build a NOERROR / 0-answer response that echoes the query, with the
// question section copied verbatim. used for AAAA suppression.
std::vector<uint8_t> MakeEmptyDnsReply(const uint8_t* q, size_t n) {
    std::vector<uint8_t> r(q, q + n);
    if (r.size() < 12) return {};
    r[2] = (uint8_t)(r[2] | 0x80);            // QR=1 (response), keep RD
    r[3] = 0;                                 // RCODE=0 (NOERROR)
    r[6] = r[7] = r[8] = r[9] = 0;            // AN/NS/AR counts = 0
    return r;
}

// Build a SERVFAIL (RCODE=2) response echoing the query's ID and question
// section — used when the DNS worker queue is full so the app's resolver
// gets an explainable failure instead of silence.
static std::vector<uint8_t> MakeDnsErrorResponse(const uint8_t* q, size_t n,
                                                 uint8_t rcode) {
    if (q == nullptr || n < 12) return {};
    std::vector<uint8_t> r(q, q + n);
    r[2] = (uint8_t)((r[2] & 0x7F) | 0x80);   // QR=1, keep RD
    r[3] = (uint8_t)((r[3] & 0xF0) | (rcode & 0x0F));
    r[6] = r[7] = r[8] = r[9] = 0;            // AN/NS/AR counts = 0
    return r;
}

// -------------------------------------------------------------------- NAT
// Key semantics (mirrors wfp-divert's proven scheme):
//   outbound app packet  : key = {dst_ip, src_port}   -> entry{orig dst}
//   listener return path : key = {dst_ip, dst_port}   (dst is the app-side
//   peer endpoint after reflection, which equals {orig_dst_ip, app_port})
struct NatKey {
    uint32_t ip;      // host order
    uint16_t port;    // host order
    bool operator<(const NatKey& o) const {
        return ip != o.ip ? ip < o.ip : port < o.port;
    }
};

struct NatEntry {
    uint32_t orig_dst_ip = 0;   // host order
    uint16_t orig_dst_port = 0; // host order
    // The source IP captured on the first SYN. The listener is bound to
    // INADDR_ANY, so with several adapters Windows may pick a DIFFERENT
    // source address for the reply; reusing iph->SrcAddr there made the
    // injected reply's destination drift across adapters and reset the
    // connection ("IP 跳动"). Pin it here and use it on the return path.
    uint32_t app_ip = 0;        // network order
    uint32_t if_idx = 0;
    uint32_t sub_if_idx = 0;
    uint64_t flow_id = 0;       // stable trace id for structured logs
    // that created this mapping. A retransmitted SYN carries the SAME ISN;
    // a NEW connection that reuses the ephemeral port carries a different
    // one. That is the only reliable way to tell "the same connection
    // retransmitting" from "a new connection took over the port".
    uint32_t isn = 0;
    std::chrono::steady_clock::time_point last;
    // ProxyBridge connection_fin(): after a FIN the mapping must survive the
    // trailing ACK/FIN handshake but must NOT linger for minutes. A retired
    // entry is removed by ExpireLoop a few seconds later.
    std::chrono::steady_clock::time_point retire_at =
        std::chrono::steady_clock::time_point::max();
    // Set once the flow has been closed (FIN/RST). A SYN with the same ISN
    // arriving after that point is a NEW connection on a recycled port,
    // not a retransmission.
    bool retired = false;
};

// (or two different destination ports) sharing {dst_ip, src_port} must NEVER
inline bool NatEntryClashes(const NatEntry& e, uint32_t app_ip_net,
                            uint16_t orig_dst_port_host) {
    return e.app_ip != app_ip_net ||
           e.orig_dst_port != orig_dst_port_host;
}

// Plan §4.5: UDP:443 is not only browser QUIC; some games use it too. It is
// datagram (fail-closed if the phone cannot relay it). Named predicate keeps
inline bool IsQuicPort(uint16_t port_host) { return port_host == 443; }

// ---------------------------------------------------- internal relay dispatch
// One admission/lifetime mechanism for every task the engine launches (TCP
// session, DNS query, UDP ASSOCIATE+recv). The check-and-increment is a
// single CAS and the budget slot is taken BEFORE the worker thread exists,
// so Stop() can never observe a zero budget while tasks are pending/running.
// Each path releases its slot exactly once on its single exit path
// (SessionFinalize / worker lease release) — no second release site allowed.
namespace relay {

constexpr int kTcpSessionCap = static_cast<int>(tcpio::Pool::kCap); // shared TCP+UDP
constexpr int kDnsWorkerCap = 64;        // concurrent DNS exchanges
// v0.7.4: a confirmed phone business success inside this window is proof
// the phone is still alive; it vetoes a phone-loss stop request. 60s covers
// several liveness probe intervals without pinning the decision to a stale
// success from minutes ago.
constexpr uint64_t kVerifiedIoWindowMs = 60000;

}  // namespace relay

// -------------------------------------------------------------- TCP session

// Defined with the socket helpers below; declared here so CloseOnce() can
// emit an RST on a failed proxy handshake (ProxyBridge pb_relay.c:686).
void ResetClose(SOCKET& s);

struct TcpSession {
    coord::SessionLease lease; // exactly one admission; released by SessionFinalize
    // v0.6.6 P0: publishing the remote leg and closing it must be one
    // serialized decision. Previously Stop could slip between the running
    // check and remote.store() and leave a dead handle published.
    std::mutex life_mtx;
    bool stopping = false;  // guarded by life_mtx
    std::atomic<bool> abort_io{false}; // cancel the pending SOCKS5 handshake
    // Handles are atomics: Stop() and the owning worker may both decide to
    // close, and exactly one of them must win (see CloseOnce).
    std::atomic<SOCKET> client{INVALID_SOCKET};  // accepted (reflected) socket
    std::atomic<SOCKET> remote{INVALID_SOCKET};  // SOCKS5 socket to the phone
    std::atomic<bool> finalized{false};
    std::atomic<uint64_t> up{0};     // app -> phone bytes successfully sent
    std::atomic<uint64_t> down{0};   // phone -> app bytes successfully sent
    // mapping whose relay session is still alive (ProxyBridge pb_conntrack
    // keeps conntrack entries for the lifetime of the CONNECTION, not a
    // fixed idle clock). Set by AcceptLoop at accept time.
    uint64_t flow_id = 0;
    std::atomic<coord::TcpPhase> phase{coord::TcpPhase::Dialing};
    tcpio::Pool* reservation_pool = nullptr;
    int io_ticket = -1;

    // ProxyBridge pb_relay.c:686 — when the proxy handshake fails, an
    // immediate RST tells the app to retry instead of idling for its own
    // timeout. Only the app-facing leg is reset; the phone leg closes normally.
    std::atomic<bool> want_reset{false};

    // the accepted socket and returned WITHOUT deregistering, so the session
    // stayed in tcp_reg.live holding a dead handle; Stop() then closed it a
    // second time — by which point Windows may have recycled the number for
    // an unrelated socket. Whoever flips the atomic to INVALID_SOCKET first
    // performs the shutdown+close; every later caller is a no-op.
    void CloseOnce() {
        std::lock_guard<std::mutex> lk(life_mtx);
        SOCKET c = client.exchange(INVALID_SOCKET);
        if (c != INVALID_SOCKET) {
            if (want_reset.exchange(false)) ResetClose(c);
            else { shutdown(c, SD_BOTH); closesocket(c); }
        }
        SOCKET r = remote.exchange(INVALID_SOCKET);
        if (r != INVALID_SOCKET) {
            shutdown(r, SD_BOTH);
            closesocket(r);
        }
    }
    // Returns false when Stop/finalize already won the race.
    bool PublishRemote(SOCKET r, bool still_alive) {
        std::lock_guard<std::mutex> lk(life_mtx);
        if (!still_alive || stopping || finalized.load() ||
            client.load() == INVALID_SOCKET) return false;
        remote.store(r);
        return true;
    }

    // Cancellation WITHOUT concurrent closesocket. Microsoft
    // requires that closesocket never run while other Winsock calls are in
    // progress on the same socket. shutdown(SD_BOTH) under life_mtx wakes
    // every blocked Winsock call with an error; the last owner still closes
    // via CloseOnce in SessionFinalize once the IO lane has retired the
    // session (v1.0.0: the sibling "pump" threads were replaced by the
    // shared WSAPoll lanes long ago — this comment finally says so).
    // Normal EOF half-close semantics are unchanged.
    void AbortIo() {
        std::lock_guard<std::mutex> lk(life_mtx);
        stopping = true;
        abort_io.store(true);
        SOCKET c = client.load();
        if (c != INVALID_SOCKET) shutdown(c, SD_BOTH);
        SOCKET r = remote.load();
        if (r != INVALID_SOCKET) shutdown(r, SD_BOTH);
    }
};

struct TcpRegistry {
    std::mutex mtx;
    std::vector<std::shared_ptr<TcpSession>> live;
};

using coord::DnsEnd;
using coord::UdpEnd;
static const wchar_t* DnsEndName(DnsEnd v) {
    switch (v) {
        case DnsEnd::Forwarded: return L"forwarded";
        case DnsEnd::Cache: return L"cache";
        case DnsEnd::Local: return L"local";
        case DnsEnd::BadQuery: return L"bad-query";
        case DnsEnd::Dial: return L"dial";
        case DnsEnd::Send: return L"send";
        case DnsEnd::ReadTimeout: return L"read-timeout";
        case DnsEnd::ReadEof: return L"read-eof";
        case DnsEnd::ReadError: return L"read-error";
        case DnsEnd::Protocol: return L"protocol";
        case DnsEnd::Inject: return L"inject";
        case DnsEnd::CacheInject: return L"cache-inject";
        case DnsEnd::Cancelled: return L"cancelled";
        default: return L"unknown";
    }
}
#include "exp_stats.inc"

void ConfigureRelaySocket(SOCKET s, bool data_phase) {
    if (s == INVALID_SOCKET) return;
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&one), sizeof(one));
    // 1 MB per direction (ProxyBridge uses 4 MB; we keep it lower because a
    // phone uplink cannot sustain a larger in-flight window anyway).
    int bufsz = 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF,
               reinterpret_cast<const char*>(&bufsz), sizeof(bufsz));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF,
               reinterpret_cast<const char*>(&bufsz), sizeof(bufsz));
    if (data_phase) {
        // ProxyBridge pb_relay.c:704-709 — the stream phase must NOT inherit
        // the control-plane timeouts; recv()/send() must block indefinitely.
        DWORD zero = 0;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&zero), sizeof(zero));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
                   reinterpret_cast<const char*>(&zero), sizeof(zero));
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE,
                   reinterpret_cast<const char*>(&one), sizeof(one));
        TcpKeepaliveVals ka{1, 300000, 1000};  // 5 min idle, 1 s probes
        DWORD back = 0;
        WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0,
                 &back, nullptr, nullptr);
    }
}

// Reference: ProxyBridge Windows/src/pb_relay.c:575-583 (`reset_close`) used
// at :686/:698 when the proxy handshake fails. SO_LINGER{1,0} emits an RST so
// the application learns IMMEDIATELY that this connection cannot be served —
// a plain FIN leaves it waiting for its own 5 s timeout ("通了又关").
void ResetClose(SOCKET& s) {
    if (s == INVALID_SOCKET) return;
    linger lg{};
    lg.l_onoff = 1;
    lg.l_linger = 0;
    setsockopt(s, SOL_SOCKET, SO_LINGER,
               reinterpret_cast<const char*>(&lg), sizeof(lg));
    // NO shutdown() here: SD_SEND would emit a FIN first, and the app would
    // see a clean EOF instead of the reset it needs in order to retry NOW.
    // ProxyBridge's reset_close closes directly on a linger{1,0} socket.
    closesocket(s);
    s = INVALID_SOCKET;
}

// ---------------------------------------------------------------------------
// so adding the file can only CHANGE behaviour the tester explicitly asks for.
// Reference: the architecture review's "每项保留可回退的开关" requirement.
struct ExpPolicy {
    bool udp443_drop = false;       // false = offer UDP/443 to ASSOCIATE
    bool ipv6_allow = false;        // false = block global IPv6 egress
    bool aaaa_suppress = true;      // true  = NOERROR/empty for AAAA
    bool firewall_allow = false;    // true  = install inbound allow rule
    // Diagnostics are opt-in; abnormal flows are always logged.
    bool flow_log = false;          // true = verbose per-flow lifecycle
    int  stats_interval_s = 60;     // aggregate line cadence (seconds)
    // relay_mode: 0 = all via SOCKS5 (the only route with Internet on a
    // Wi-Fi Direct P2P group, which does not NAT forwarded packets); 1/2 =
    // opt-in partial-native modes. Denylist kept for config compatibility.
    int  relay_mode = 0;
    // Pipelined handshake measured ~1ms on the real phone (near Wi-Fi-Direct
    // hop) — pure risk, no benefit; re-enable only on a peer that handles
    // coalesced requests correctly.
    // Probe observes endpoint reachability; only the manager may execute Stop.
    bool phone_liveness = true;     // read-only probe
    bool stop_on_link_loss = true; // confirmed loss: manager stop, never reconnect
    int  probe_interval_s = 10;     // 10s x 3 strikes = 30s to declare loss
    int  probe_strikes = 3;
    // v1.0.0: data plane is dial_pool + WSAPoll lanes ONLY. LH-Mux (v0.6.x),
    // the per-session pump threads (v0.5.x) and the pipelined Fast handshake
    // are all gone; this field set is the one live policy surface.
};

// Single global read-only switch, published once from Start(). Every log
// site consults it: no policy object has to be threaded through detached
// workers (they must never touch Impl after Stop).
static std::atomic<bool> g_flow_log{false};
static std::atomic<int>  g_stats_interval_s{60};
// Published once from Start(); detached TcpWorkers read it so they never
// touch Impl after Stop. DNS upstream CONNECTs always use the serial handshake.
// AAAA suppression for the capture path; detached workers cannot read Impl.
static std::atomic<bool> g_aaaa_suppress{true};

// Per-category throttle: a busy TCP path must not suppress DNS/UDP warnings.
// The first event of each category is always emitted.
enum class WarnCat { kConnect, kTarget, kDns, kUdp, kInject, kPolicy, kNat, kOther, kHandoff, kCount };
static std::atomic<uint64_t> g_warn_cat_ms[static_cast<int>(WarnCat::kCount)]{};
static void WarnLog(const std::function<void(const std::wstring&)>& log,
                    const std::wstring& msg, WarnCat cat = WarnCat::kOther) {
    auto& last = g_warn_cat_ms[static_cast<int>(cat)];
    uint64_t now = GetTickCount64();
    uint64_t prev = last.load();
    if (prev != 0 && now - prev < 30000) return;
    if (!last.compare_exchange_strong(prev, now)) return;
    log(msg);
}

// v0.6.4: the hot dial-failure path formats its detailed text only after the
// 30 s per-category throttle has been won.
template <class Builder>
static void WarnLogLazy(const std::function<void(const std::wstring&)>& log,
                        Builder&& build, WarnCat cat = WarnCat::kOther) {
    auto& last = g_warn_cat_ms[static_cast<int>(cat)];
    uint64_t now = GetTickCount64();
    uint64_t prev = last.load();
    if (prev != 0 && now - prev < 30000) return;
    if (!last.compare_exchange_strong(prev, now)) return;
    log(build());
}

// Win32 profile API: wide paths, no exceptions (build uses -fno-exceptions),
// no std::filesystem / ifstream(wstring) portability traps. The file lives
ExpPolicy LoadPolicy() {
    ExpPolicy p;
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t sl = dir.rfind(L'\\');
    if (sl != std::wstring::npos) dir = dir.substr(0, sl);
    std::wstring path = dir + L"\\exp_policy.ini";
    const wchar_t* sec = L"LinkHelm-exp";
    wchar_t buf[64]{};
    auto read = [&](const wchar_t* key, const wchar_t* def) {
        buf[0] = 0;
        GetPrivateProfileStringW(sec, key, def, buf, 64, path.c_str());
    };
    // Exact-value flags. Each policy keeps its own accepted token ("drop",
    // "allow", "1"...) so "non-allow -> fallback" semantics stay explicit.
    auto is = [&](const wchar_t* key, const wchar_t* def, const wchar_t* val) {
        read(key, def);
        return _wcsicmp(buf, val) == 0;
    };
    // Range-checked ints: a missing key yields the INI default, an invalid
    // one leaves the struct initialiser untouched (e.g. StatsIntervalSec:
    // struct 60, INI-default 30, out-of-range -> 60).
    auto num = [&](const wchar_t* key, int def, int lo, int hi, int* out) {
        int v = GetPrivateProfileIntW(sec, key, def, path.c_str());
        if (v >= lo && v <= hi) *out = v;
    };
    p.udp443_drop = is(L"Udp443", L"proxy", L"drop");
    p.ipv6_allow = is(L"IPv6", L"block", L"allow");
    p.aaaa_suppress = !is(L"Aaaa", L"suppress", L"allow");
    p.firewall_allow = is(L"FirewallInboundAllow", L"0", L"1");
    p.flow_log = is(L"FlowLog", L"0", L"1");
    num(L"StatsIntervalSec", 60, 30, 300, &p.stats_interval_s);
    // relay_mode 1/2 caveat: the native route has NO Internet, so direct-
    // bypassed anti-cheat processes go offline there; mode 0 keeps them on
    // the SOCKS5 relay (higher RTT, online).
    read(L"RelayMode", L"0");
    int rm = _wtoi(buf);
    if (rm >= 0 && rm <= 2) p.relay_mode = rm;
    // v1.0.0: legacy TransportMode / MuxPort / TcpIoMux / FastHandshake keys
    // are accepted and ignored for backward compatibility — the dial+IO
    // data plane is the only backend.
    p.phone_liveness = !is(L"PhoneLiveness", L"1", L"0");
    p.stop_on_link_loss = is(L"StopOnLinkLoss", L"1", L"1");
    num(L"ProbeIntervalSec", 10, 2, 60, &p.probe_interval_s);
    num(L"ProbeStrikes", 3, 2, 10, &p.probe_strikes);
    return p;
}

// Single source of truth for the capture filter. Both ExpEngine::Start and
// the self-test use this function, so a filter change can never be "tested"
// against a stale hand-copied string again.
//   * outbound public IPv4 + IPv6, excluding loopback and impostor packets
//     (packets WE injected must never re-enter the engine)
//   * all directions on the listener's source port (loopback return path)
//     purpose. The phone's Wi-Fi Direct DHCP hands out its own address as
//     the DNS server, but it is a SOCKS5 proxy, not a resolver. Excluding
//     the whole phone IP made the "WinDivert intercepts DNS" fallback
//     unreachable by construction, so system resolution (and therefore NCSI,
//     and therefore the Wi-Fi "Internet" icon) depended entirely on the
//     local 127.0.0.1 proxy being configured. This clause gives the
//     fallback a real chance and lets the engine remap the query to a
//     public resolver.
std::string BuildCaptureFilter(const std::string& phone8, uint16_t local_port) {
    return BuildCaptureFilterText(phone8, local_port);
}

// WdInject verifies both the send call result and the actual sent length;
// skipping that check made an inbound injection with a wrong IfIdx/SubIfIdx
// silently vanish while the log happily said "captured". A capture is not a
// forward; this is the evidence line.
bool WdInject(HANDLE divert, const WD& wd, void* pkt, UINT len,
              const WINDIVERT_ADDRESS* addr,
              const wchar_t* what,
              uint64_t flow_id,
              const std::shared_ptr<EngineStats>& stats,
              const std::function<void(const std::wstring&)>& log) {
    UINT sent = 0;
    BOOL ok = wd.send(divert, pkt, len, &sent, addr);
    if (ok && sent == len) {
        stats->inject_ok.fetch_add(1);
        return true;
    }
    DWORD err = ok ? ERROR_WRITE_FAULT : GetLastError();
    uint64_t n = stats->inject_fail.fetch_add(1) + 1;
    // Low-frequency by design: first 5 failures are always logged (enough to
    // diagnose), then every 200th so a broken handle cannot flood the UI.
    if (log && (n <= 5 || n % 200 == 0)) {
        WarnLog(log, std::wstring(L"[exp] inject failed #") + std::to_wstring(flow_id) + L" " +
            what + L" err=" + std::to_wstring((unsigned long long)err) +
            L" dir=" + (addr && addr->Outbound ? L"outbound" : L"inbound") +
            L" IfIdx=" + std::to_wstring(addr ? addr->Network.IfIdx : 0) +
            L"/" + std::to_wstring(addr ? addr->Network.SubIfIdx : 0) +
            L" len=" + std::to_wstring(len) + L" sent=" +
            std::to_wstring(sent) + L" (cumulative failures " + std::to_wstring(n) + L")",
            WarnCat::kInject);
    }
    return false;
}

// ------------------------------------------------------------ DNS (in-app)
static bool DnsValidateReply(const std::vector<uint8_t>& r,
                             const std::vector<uint8_t>& q);

// One DNS-over-TCP exchange. The worker owns the existing socket. No new
// protocol or extra retry. A failed exchange retires this pool link.
struct DnsExchange {
    DnsEnd end;
    const wchar_t* stage;
    int code=0, bytes=0;
};
static DnsExchange DnsReadFailure(const deadline_io::Result& r, const wchar_t* stage) {
    DnsEnd end = DnsEnd::ReadError;
    if (r.kind==deadline_io::Kind::Timeout) end=DnsEnd::ReadTimeout;
    else if (r.kind==deadline_io::Kind::Eof) end=DnsEnd::ReadEof;
    else if (r.kind==deadline_io::Kind::Cancelled) end=DnsEnd::Cancelled;
    return {end,stage,r.code,r.bytes};
}
static DnsExchange ExchangeDnsTcp(SOCKET s, const std::vector<uint8_t>& query,
                           std::vector<uint8_t>& reply,
                           std::chrono::steady_clock::time_point deadline,
                           const std::atomic<bool>* running) {
    if (running && !running->load()) return {DnsEnd::Cancelled,L"before-send"};
    if (std::chrono::steady_clock::now() >= deadline) return {DnsEnd::ReadTimeout,L"before-send"};
    if (query.empty() || query.size() > 4096) return {DnsEnd::BadQuery,L"query"};
    std::vector<uint8_t> req(2 + query.size());
    req[0] = static_cast<uint8_t>(query.size() >> 8);
    req[1] = static_cast<uint8_t>(query.size());
    std::memcpy(req.data() + 2, query.data(), query.size());
    int code=0;
    if (!ExpSendAll(s, req.data(), (int)req.size(), &code)) return {DnsEnd::Send,L"send",code};
    uint8_t lenb[2];
    deadline_io::Result rr;
    if (!ExpRecvAllUntil(s, lenb, 2, deadline, &rr, running)) return DnsReadFailure(rr,L"length");
    int rlen = (lenb[0] << 8) | lenb[1];
    if (rlen < 12 || rlen > 65535) return {DnsEnd::Protocol,L"length"};
    reply.resize((size_t)rlen);
    if (!ExpRecvAllUntil(s, reply.data(), rlen, deadline, &rr, running)) return DnsReadFailure(rr,L"body");
    if (!DnsValidateReply(reply, query)) return {DnsEnd::Protocol,L"validate"};
    return {DnsEnd::Forwarded,L"complete"};
}


// Shared IPv4 UDP reply builder + injector (DNS reply, AAAA suppression and
// the UDP recv path). src/dst are network order. Returns the WdInject result;
// each caller keeps its own statistics and policy.
static bool InjectUdpReply(HANDLE divert, const WD& wd,
                           uint32_t src_ip_net, uint16_t src_port_net,
                           uint32_t dst_ip_net, uint16_t dst_port_net,
                           const uint8_t* payload, size_t plen,
                           uint32_t if_idx, uint32_t sub_if_idx,
                           const std::shared_ptr<EngineStats>& stats,
                           const std::function<void(const std::wstring&)>& log,
                           const wchar_t* tag) {
    if (payload == nullptr || plen == 0 || plen > 65535 - 28) return false;
    size_t psz = sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) + plen;
    std::vector<uint8_t> pkt(psz, 0);
    auto* iph = reinterpret_cast<WINDIVERT_IPHDR*>(pkt.data());
    auto* udph = reinterpret_cast<WINDIVERT_UDPHDR*>(
        pkt.data() + sizeof(WINDIVERT_IPHDR));
    iph->Version = 4;
    iph->HdrLength = sizeof(WINDIVERT_IPHDR) / 4;
    iph->Length = htons(static_cast<uint16_t>(psz));
    iph->TTL = 64;
    iph->Protocol = IPPROTO_UDP;
    iph->SrcAddr = src_ip_net;
    iph->DstAddr = dst_ip_net;
    udph->SrcPort = src_port_net;
    udph->DstPort = dst_port_net;
    udph->Length = htons(static_cast<uint16_t>(sizeof(WINDIVERT_UDPHDR) + plen));
    std::memcpy(pkt.data() + sizeof(WINDIVERT_IPHDR) +
                    sizeof(WINDIVERT_UDPHDR), payload, plen);
    WINDIVERT_ADDRESS addr{};
    addr.Outbound = FALSE;
    addr.Loopback = FALSE;
    addr.Network.IfIdx = if_idx;
    addr.Network.SubIfIdx = sub_if_idx;
    wd.checksums(pkt.data(), (UINT)psz, &addr, 0);
    return WdInject(divert, wd, pkt.data(), (UINT)psz, &addr, tag, 0, stats, log);
}

#include "exp_dns.inc"

// ------------------------------------------------- DNS over TCP (RFC 7766)
// Application-level DNS: WinDivert captures the app's UDP:53 query and
// relays it over SOCKS5 TCP DNS (RFC 7766) to a public resolver, then
// synthesises a reply from the queried server's address.
// The single default public resolver: the in-app fallback, the G0 egress
// check and the first diagnostic candidate on both UIs read this constant.
// Default resolver is defined once in dns_shared.h.

// The resolver may be the phone gateway; redirect that case to a public
// resolver while keeping the original address as the reply source.
uint32_t PickDnsUpstream(uint32_t dst_net, uint32_t phone_net) {
    if (dst_net == phone_net || IsBypassDst(dst_net))
        return IpToNet(dns::kDefaultResolver);
    return dst_net;
}

void DnsWorker(HANDLE divert, WD wd, std::string phone8, uint16_t phone_port,
               ExpAuth auth, std::shared_ptr<EngineStats> stats,
               const std::function<void(const std::wstring&)>& log,
               std::vector<uint8_t> query, uint32_t upstream_ip_net,
               uint32_t reply_src_ip_net, uint16_t dns_port_net,
               uint32_t app_ip_net,
               uint16_t app_port_net, uint32_t if_idx, uint32_t sub_if_idx,
               coord::SessionLease lease,
               std::atomic<uint64_t>* verified_io_ms = nullptr,
               const std::atomic<bool>* running = nullptr) {
    const cancel_io::Scope cancellation({running,nullptr});
    const auto started=std::chrono::steady_clock::now();
    const auto dns_deadline=started + std::chrono::seconds(20);
    const cancel_io::DeadlineScope total_budget(dns_deadline);
    const auto qid=stats->dns_next_id.fetch_add(1);
    auto alive=[&]{return !running || running->load();};
    DnsEnd terminal=DnsEnd::BadQuery;
    std::vector<uint8_t> reply;
    if (alive() && !query.empty() && query.size()<=4096) {
        SOCKET sock=DnsPoolTake(g_app_dns_pool.links, g_app_dns_pool.mtx,
                                upstream_ip_net, dns_port_net);
        const bool first_was_pooled=sock!=INVALID_SOCKET;
        // v0.8.1: link-side dial failures (phone RST the connection before
        // any SOCKS5 verdict — field log: CONNECT_REPLY_IO WSA 10054 after
        // 14 s) get ONE fresh re-dial while the 20 s budget still has room.
        // Target-side verdicts (REP codes) are never retried.
        bool dial_retry_ok=first_was_pooled;
        bool redialed=false;
        for (int attempt=0;attempt<2;++attempt) {
            const bool pooled=attempt==0 && first_was_pooled;
            if (!alive()) { terminal=DnsEnd::Cancelled; break; }
            if (std::chrono::steady_clock::now()>=dns_deadline) { terminal=DnsEnd::ReadTimeout; break; }
            if (sock==INVALID_SOCKET) {
                if (attempt>0 && !dial_retry_ok) break;
                std::string err;
                ExpConnectFail cfail=ExpConnectFail::None;
                sock=ExpSocks5TcpConnect(phone8,phone_port,auth,upstream_ip_net,dns_port_net,&err,nullptr,nullptr,&cfail);
                if (sock==INVALID_SOCKET) {
                    terminal=alive()?DnsEnd::Dial:DnsEnd::Cancelled;
                    if (terminal==DnsEnd::Dial) {
                        stats->dns_up_connect_fail.fetch_add(1);
                        auto text=[&]{return L"[dns] gen=" + std::to_wstring(stats->generation) + L" lease=" + std::to_wstring(lease.Id()) + L" qid=" + std::to_wstring(qid) +
                            L" resolver=" + IpW(upstream_ip_net) + L" attempt=" + std::to_wstring(attempt+1) + L" fresh dial failed: " + FromUtf8(err);};
                        if (g_flow_log.load()) log(text()); else WarnLogLazy(log,text,WarnCat::kDns);
                        const bool link_side = cfail==ExpConnectFail::Dial ||
                            cfail==ExpConnectFail::Io ||
                            cfail==ExpConnectFail::ReplyTimeout ||
                            cfail==ExpConnectFail::ReplyEof;
                        if (attempt==0 && link_side && !first_was_pooled &&
                            std::chrono::steady_clock::now() + std::chrono::seconds(4) < dns_deadline) {
                            dial_retry_ok=true;
                            continue;   // one fresh re-dial (v0.8.1)
                        }
                    }
                    break;
                }
                if (attempt>0) { stats->dns_pool_redial_connected.fetch_add(1); redialed=true; }
            }
            DWORD tmo=1000;
            setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&tmo),sizeof(tmo));
            setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&tmo),sizeof(tmo));
            std::vector<uint8_t> rbuf;
            const auto response_deadline=deadline_io::ResponseDeadline(dns_deadline,
                std::chrono::steady_clock::now(),pooled);
            const auto exchange=ExchangeDnsTcp(sock,query,rbuf,response_deadline,running);
            terminal=exchange.end;
            if (terminal!=DnsEnd::Forwarded) {
                if (!alive()) terminal=DnsEnd::Cancelled;
                if (terminal!=DnsEnd::Cancelled) {
                    if (terminal==DnsEnd::Send) stats->dns_up_send_fail.fetch_add(1);
                    else if (terminal==DnsEnd::Protocol || terminal==DnsEnd::BadQuery) stats->dns_up_proto_fail.fetch_add(1);
                    else stats->dns_up_recv_fail.fetch_add(1);
                    if (pooled) stats->dns_pool_reuse_fail.fetch_add(1);
                    auto text=[&]{return L"[dns] gen=" + std::to_wstring(stats->generation) + L" lease=" + std::to_wstring(lease.Id()) + L" qid=" + std::to_wstring(qid) +
                        L" resolver=" + IpW(upstream_ip_net) + L" attempt=" + std::to_wstring(attempt+1) +
                        (pooled?L" pooled":L" fresh") + L" reason=" + DnsEndName(terminal) + L" stage=" + exchange.stage +
                        L" WSA=" + std::to_wstring(exchange.code) + L" read=" + std::to_wstring(exchange.bytes) +
                        L" elapsed=" + std::to_wstring(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-started).count()) + L"ms";};
                    if (g_flow_log.load()) log(text()); else WarnLogLazy(log,text,WarnCat::kDns);
                }
                closesocket(sock); sock=INVALID_SOCKET;
                if (terminal==DnsEnd::Cancelled || !pooled) break;
                continue; // same pre-existing single stale-pool compensation
            }
            if (!alive()) { terminal=DnsEnd::Cancelled; break; }
            DnsPoolReturn(g_app_dns_pool.links,g_app_dns_pool.mtx,g_app_dns_pool.cap,
                          sock,upstream_ip_net,dns_port_net);
            sock=INVALID_SOCKET;
            reply=std::move(rbuf);
            if (redialed) stats->dns_pool_redial_query_ok.fetch_add(1);
            break;
        }
        if (sock!=INVALID_SOCKET) closesocket(sock);
        if (terminal==DnsEnd::Forwarded) {
            if (!alive()) terminal=DnsEnd::Cancelled;
            else {
                DnsCacheStore(&g_app_dns_cache,query,reply,upstream_ip_net);
                if (!InjectUdpReply(divert,wd,reply_src_ip_net,dns_port_net,
                       app_ip_net,app_port_net,reply.data(),reply.size(),if_idx,sub_if_idx,stats,log,L"DNS reply"))
                    terminal=DnsEnd::Inject;
            }
        }
    } else if (!alive()) terminal=DnsEnd::Cancelled;
    else if (query.size()>12) {
        // v0.8.1: oversized (>4096 B) or malformed queries were dropped
        // silently, leaving the stub resolver to its own multi-second
        // timeout. Answer SERVFAIL immediately (same as admission overload).
        const auto err=MakeDnsErrorResponse(query.data(),query.size(),2);
        if (!err.empty())
            InjectUdpReply(divert,wd,reply_src_ip_net,dns_port_net,
                           app_ip_net,app_port_net,err.data(),err.size(),
                           if_idx,sub_if_idx,stats,log,L"DNS servfail");
    }
    stats->RecordDns(terminal,&reply);
    if (terminal==DnsEnd::Forwarded && verified_io_ms) coord::RecordPeerRx(*verified_io_ms,GetTickCount64());
    lease.Release(); // final shared-Impl access
}

#include "exp_sessions.inc"

// still own a default route and pollute EXP's baseline. Report it READ-ONLY —
// EXP must never disable, rename or re-route the user's adapters.
std::wstring FindLegacyTunAdapter() {
    ULONG sz = 32 * 1024;
    std::vector<uint8_t> buf(sz);
    auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    // v0.8.1: ERROR_BUFFER_OVERFLOW ("too many adapters") used to silently
    // kill the legacy-adapter baseline warning — retry once with the size
    // Windows asked for.
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, first, &sz) != NO_ERROR) {
        buf.assign(sz, 0);
        first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, first, &sz) != NO_ERROR)
            return L"";
    }
    for (auto* ad = first; ad; ad = ad->Next) {
        if (!ad->FriendlyName) continue;
        std::wstring name(ad->FriendlyName), low(name);
        for (auto& ch : low) ch = static_cast<wchar_t>(std::towlower(ch));
        if (low.find(L"iwip") != std::wstring::npos ||
            low.find(L"wintun") != std::wstring::npos ||
            low.find(L"linkhelm") != std::wstring::npos)
            return name;
    }
    return L"";
}


// explicit — a WinDivert NETWORK-layer redirector does NOT need
// WinDivert still captured 30+ flows (two default routes already existed).
// Installing them only risked the very "路由黑洞" the EXP branch set out to
// eliminate. Nothing in this file mutates the system route table now.

// F05: engine life-cycle names for the 10s statistics line.
const wchar_t* StateName(int s) {
    switch (s) {
        case 0: return L"starting";
        case 1: return L"running";
        case 2: return L"FAULTED";
        case 4: return L"draining";
        default: return L"stopped";
    }
}

}  // namespace

// ------------------------------------------------------------------- Impl
struct ExpEngine::Impl {
    ExpConfig cfg;
    std::function<void(const std::wstring&)> log;
    std::function<void(const std::wstring&)> status;

    WD wd;
    std::atomic<bool> running{false};
    HANDLE divert = INVALID_HANDLE_VALUE;
    SOCKET listener = INVALID_SOCKET;
    uint16_t local_port = 0;

    std::mutex nat_mtx;
    std::map<NatKey, NatEntry> nat;

    std::mutex udp_mtx;
    std::map<uint64_t, std::shared_ptr<UdpSession>> udp;  // key: ip<<16|port

    coord::SessionCoordinator sessions;
    std::atomic<uint64_t> next_flow{1};
    std::shared_ptr<EngineStats> stats{new EngineStats()};
    TcpRegistry tcp_reg;
    tcpio::Pool tcp_pool;
    dial::Pool dial_pool;
    // v1.0.0 (review W04): bounded DNS executor. A cache miss used to spawn
    // (and detach) one std::thread per query — 64 concurrent lease slots
    // meant up to 64 fresh stacks. 4 persistent workers, growth to 8, a
    // 64-deep queue (kDnsWorkerCap == 64, so overflow is defensive only)
    // and an 8 s queue lifetime replace that churn.
    dial::Pool dns_pool{8, 64, std::chrono::milliseconds(8000)};

    // Set before publishing workers; read only by maintenance.
    std::chrono::steady_clock::time_point stats_origin =
        std::chrono::steady_clock::now();

    // Each engine instance owns its workers; the gate only manages admission
    // during explicit start/stop. LinkCoord diagnostics cannot close it.
    uint64_t generation = 0;
    std::atomic<uint64_t> link_stop_requested{0}; // last confirming probe tick; zero=no request
    std::atomic<uint64_t> last_verified_phone_io_ms{0};
    std::atomic<bool> drained{true};
    bool stop_started=false; // serialized Start/Stop only
    bool stop_wait_logged=false;
    bool stop_was_running=false;
    std::atomic<coord::Health> health{coord::Health::Healthy};
    std::atomic<bool> probe_sampled{false};

    ExpPolicy policy;

    // F05: STARTING → RUNNING → FAULTED / STOPPED. "UI says 已连接" must never
    enum EngineState { kStarting = 0, kRunning = 1, kFaulted = 2, kStopped = 3, kDraining = 4 };
    std::atomic<int> state{kStarting};
    std::atomic<bool> dns_remap_logged{false};

    void SetFault(const std::wstring& why) {
        state.store(kFaulted);
        log(L"[exp] ENGINE_FAULT state=FAULTED reason=" + why +
            L"(capture thread stopped, cleanup requested)");
        status(L"FAULTED: " + why + L"(disconnect and reconnect)");
    }

    // anti-cheat direct denylist. Verdict is cached per (proto, local port)
    // with a short TTL so the OS table is not enumerated on every packet.
    // Returns true if the flow's owning process is on the ACE/Guard denylist.
    // Pure name lookup now: the ROUTING decision (relay vs native) is made by
    bool IsListedProcess(bool is_tcp, uint32_t src_ip, uint16_t sport,
                         uint32_t dst_ip, uint16_t dport,
                         std::wstring* hit_name) {
        uint16_t sp = ntohs(sport);
        uint32_t key = (static_cast<uint32_t>(is_tcp ? 1 : 0) << 16) | sp;
        uint64_t now = GetTickCount64();
        {
            std::lock_guard<std::mutex> lk(direct_mtx);
            auto it = direct_cache.find(key);
            if (it != direct_cache.end() && it->second.expire_ms > now) {
                // On a cache hit leave hit_name empty: the caller logs only
                // on a fresh (first) decision, so one line per process/flow.
                return it->second.direct;
            }
        }
        // Enumerate outside the cache lock (the OS-table walk can be slow).
        DWORD pid = is_tcp ? anticheat::PidByTcp(src_ip, sport, dst_ip, dport)
                           : anticheat::PidByUdp(src_ip, sport);
        bool direct = anticheat::IsDirectProcess(pid);
        if (direct) {
            std::wstring nm = anticheat::ProcessName(pid);
            if (hit_name) *hit_name = nm.empty() ? L"unknown" : nm;
        }
        {
            std::lock_guard<std::mutex> lk(direct_mtx);
            // Bound the cache so a long session with many ephemeral ports
            // cannot grow without limit: prune expired entries occasionally.
            if (direct_cache.size() > 4096) {
                for (auto it = direct_cache.begin(); it != direct_cache.end(); )
                    if (it->second.expire_ms <= now) it = direct_cache.erase(it);
                    else ++it;
            }
            // Positive verdicts are stable (10s). A negative verdict may be a
            // race — the OS TCP row for a brand-new SYN may not be published
            // yet — so retry sooner (1.5s, before the typical SYN retransmit).
            direct_cache[key] = DirectVerdict{direct, now + (direct ? 10000 : 1500)};
        }
        return direct;
    }

    ExpAuth auth;
    std::string phone8;
    uint16_t phone_port_h = 8080;  // host order, for the liveness watchdog probe
    uint32_t phone_net = 0;   // network order, for precise loop avoidance

    // TCP/UDP table per packet is expensive; cache the verdict per local port
    // for a short TTL. Key = (protocol<<16 | local_port host order).
    struct DirectVerdict { bool direct = false; uint64_t expire_ms = 0; };
    std::mutex direct_mtx;
    std::unordered_map<uint32_t, DirectVerdict> direct_cache;

    std::thread main_thr, accept_thr, expire_thr, liveness_thr;
    void MainLoop();
    void AcceptLoop();
    void ExpireLoop();
    void LivenessLoop();
    void AuditTcpTakeover();
};

#include "exp_loop.inc"
bool ExpEngine::IsDrained() const {
    return impl_ ? impl_->drained.load() : true;
}

bool ExpEngine::ConsumeLinkStopRequest() {
    if(!impl_) return false;
    auto& i=*impl_;
    if(i.state.load()==Impl::kFaulted && !i.drained.load()) return true;
    const auto requested=i.link_stop_requested.exchange(0);
    const auto peer=i.last_verified_phone_io_ms.load();
    const auto now=GetTickCount64();
    return i.running.load() && requested && now>=requested &&
        now-requested<=static_cast<uint64_t>(i.policy.probe_interval_s)*3000+15000 &&
        i.health.load()==coord::Health::LinkLost &&
        peer<=now && !coord::HasRecentIo(now,peer,relay::kVerifiedIoWindowMs);
}

bool ExpEngine::Start(const ExpConfig& cfg, std::wstring* error, const std::atomic<bool>* cancel_start) {
    const cancel_io::Scope cancellation({nullptr,cancel_start});
    Impl* I = impl_.get();
    if (I->running.load() || !I->drained.load()) {
        if (error) *error = L"engine already running or not drained";
        return false;
    }
    if (cancel_io::current.Stopped()) {if(error)*error=L"start cancelled";return false;}
    I->stop_started=false; I->stop_wait_logged=false; I->stop_was_running=false;
    I->cfg = cfg;
    I->state.store(Impl::kStarting);
    // Diagnostic identity is process-wide, including separate Impl objects.
    static std::atomic<uint64_t> next_generation{0};
    I->generation = next_generation.fetch_add(1) + 1;
    I->stats = std::make_shared<EngineStats>(); // old workers are fully drained
    I->stats->generation = I->generation;
    for (auto& last : g_warn_cat_ms) last.store(0);
    I->drained.store(false);
    I->health.store(coord::Health::Healthy);
    I->probe_sampled.store(false);
    I->link_stop_requested.store(0);
    I->last_verified_phone_io_ms.store(0);
    I->stats_origin = std::chrono::steady_clock::now();
    I->policy = LoadPolicy();
    // Publish detached-worker switches. Workers must never read Impl after
    // Stop(), so every global is copied out here exactly once.
    g_flow_log.store(I->policy.flow_log);
    g_stats_interval_s.store(I->policy.stats_interval_s);
    g_aaaa_suppress.store(I->policy.aaaa_suppress);
    anticheat::InitNames();   // beta0.4.1: built-in + file-based direct list
    if(g_flow_log.load()) I->log(L"[exp] policy: UDP443=" +
           std::wstring(I->policy.udp443_drop ? L"drop" : L"proxy") +
           L" IPv6=" +
           (I->policy.ipv6_allow ? L"allow (test)" : L"block") +
           L" AAAA=" +
           (I->policy.aaaa_suppress ? L"suppress" : L"allow (test)") +
           L" firewall inbound=" +
           (I->policy.firewall_allow ? L"allow add" : L"detect only") +
           L" DNS=app-level (WinDivert UDP:53, system DNS untouched)" +
           L" relay-mode=" + std::to_wstring(I->policy.relay_mode) +
           L" (" + (I->policy.relay_mode == 1
                       ? L"OPT-IN: ACE/Guard->SOCKS5, others->native(no net here)"
                       : I->policy.relay_mode == 2
                         ? L"OPT-IN legacy: ACE/Guard->native, others->SOCKS5"
                         : L"A++: all->SOCKS5, equal path") + L")" +
           L" handshake=standard");
    if (I->policy.firewall_allow) {
        std::wstring fw;
        EnsureFirewallInboundRule(&fw);
        I->log(L"[exp] ENGINE_FIREWALL " + fw);
    }
    I->phone8 = ToUtf8(cfg.phone_ip);
    I->phone_port_h = static_cast<uint16_t>(cfg.phone_port);
    I->auth.user = ToUtf8(cfg.socks_user);
    I->auth.pass = ToUtf8(cfg.socks_pass);
    I->log(L"[exp] TRANSPORT active=SOCKS5 (SOCKS5 only: TCP CONNECT + "
           L"DNS pool + UDP ASSOCIATE; no auxiliary handshake)");
    if (I->phone8.empty() || cfg.phone_port <= 0) {
        if (error) *error = L"invalid phone IP/port";
        Stop();   // v0.8.1: uniform failure contract (reset drained state)
        return false;
    }

    I->status(L"Loading WinDivert...");
    if (!LoadWinDivert(&I->wd, error)) { Stop(); return false; }

    // v0.6.4: precheck and G0 share ONE dial + auth. Local owner closes the
    // socket on every early return; it is released to the DNS pool only after
    // capture is live. No authenticated socket is cached across sessions.
    struct SocketOwner {
        SOCKET s = INVALID_SOCKET;
        ~SocketOwner() { if (s != INVALID_SOCKET) closesocket(s); }
        SOCKET release() { SOCKET out = s; s = INVALID_SOCKET; return out; }
    };
    const uint32_t g0_dns_ip = IpToNet(dns::kDefaultResolver);
    const uint16_t g0_dns_port = htons(53);
    SocketOwner g0;

    I->status(L"Checking phone SOCKS5 auth...");
    std::string perr;
    int g0_tcp_ms = 0, g0_auth_ms = 0;
    g0.s = ExpSocks5DialAndAuth(I->phone8,
                                static_cast<uint16_t>(cfg.phone_port), I->auth,
                                &perr, &g0_tcp_ms, &g0_auth_ms);
    if (g0.s == INVALID_SOCKET) {
        if (error) *error = L"phone SOCKS5 preflight failed: " + FromUtf8(perr);
        Stop();   // v0.8.1: uniform failure contract
        return false;
    }
    I->log(L"[exp] SOCKS5 auth ok " + cfg.phone_ip + L":" +
           std::to_wstring(cfg.phone_port));

    // WinDivert capture would only create a soft black hole.
    I->status(L"Verifying phone egress (G0)...");
    {
        auto t0 = std::chrono::steady_clock::now();
        std::string gerr;
        if (!ExpSocks5ConnectAuthed(g0.s, g0_dns_ip, g0_dns_port, &gerr)) {
            if (error)
                *error = L"G0 egress check FAILED: phone cannot reach public net via SOCKS5 (" +
                         FromUtf8(gerr) +
                         L") Verify phone data/uplink before starting the transparent proxy.";
            Stop();  // v0.8.1: uniform failure contract
            return false;  // owner closes the authenticated socket
        }
        int ms = static_cast<int>(std::chrono::duration_cast<
            std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count());
        I->log(L"[exp] G0 egress check passed (CONNECT " +
               std::wstring(dns::kDefaultResolver, dns::kDefaultResolver + 9) +
               L":53, " + std::to_wstring(ms) +
               L"ms; dial " + std::to_wstring(g0_tcp_ms + g0_auth_ms) +
               L"ms) - phone can reach public net");
    }

    // --- Route DIAGNOSTICS ONLY — the route table is NEVER mutated. ---
    // we only need to REPORT the uplink, never seize it. This also removes
    {
        MIB_IPFORWARDROW phone_row{};
        uint32_t phone_net = IpToNet(I->phone8);
        I->phone_net = phone_net;
        if (GetBestRoute(phone_net, 0, &phone_row) != NO_ERROR) {
            I->log(L"[exp] no route to phone - connect Wi-Fi Direct first");
            if (error) *error = L"no route to phone " + cfg.phone_ip +
                                L" route (Wi-Fi Direct not connected?)";
            Stop();   // v0.8.1: uniform failure contract
            return false;
        }
        MIB_IPFORWARDROW inet_row{};
        uint32_t probe = htonl(0x01010101);  // 1.1.1.1
        DWORD e = GetBestRoute(probe, 0, &inet_row);
        // Diagnostic-only snapshot state: one read per Start, never consumed
        // elsewhere, so plain locals instead of Impl storage.
        const bool phone_only_uplink =
            (e != NO_ERROR) ||
            (inet_row.dwForwardIfIndex == phone_row.dwForwardIfIndex);
        const DWORD uplink_if = (e == NO_ERROR) ? inet_row.dwForwardIfIndex : 0;
        std::wstring legacy = FindLegacyTunAdapter();
        I->log(L"[exp] ENGINE_ROUTE_SNAPSHOT internet egress ifIndex=" +
               std::to_wstring(uplink_if) +
               L" / phone link ifIndex=" +
               std::to_wstring(phone_row.dwForwardIfIndex) +
               (phone_only_uplink
                    ? L" - same interface"
                    : L" - another default uplink exists") +
               L" / legacy virtual adapter=" +
               (legacy.empty() ? L"not detected" : L"'" + legacy + L"'") +
               L"; all public traffic taken over by WinDivert, never direct-egress, routing table untouched");
        if (!legacy.empty())
            I->log(L"[exp] ENGINE_BASELINE_WARN legacy virtual adapter '" + legacy +
                   L"' still present, may affect routing; EXP reports read-only, never modifies, "
                   L"verify its default route manually before acceptance");
    }

    // DNS is fully application-level: WinDivert intercepts UDP:53 and
    // DnsWorker relays it over SOCKS5 TCP DNS. No loopback listener, no
    // netsh change, no restore needed on Stop.
    I->log(L"[exp] DNS app-level ACTIVE: system DNS UNTOUCHED (no netsh, no "
           L"127.0.0.1 override); UDP:53 intercepted by WinDivert and relayed "
           L"over SOCKS5 TCP DNS to public resolver");
    {
        std::lock_guard<std::mutex> lk(g_app_dns_cache.mtx);
        g_app_dns_cache.map.clear();   // never serve stale answers across reconnects
    }
    AppDnsPoolDrain();   // beta0.4.3: drop stale pooled links from any prior session

    // --- local TCP listener (reflection target) ---
    I->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (I->listener == INVALID_SOCKET) {
        if (error) *error = L"local listener creation failed";
        Stop();   // v0.8.1: uniform failure contract
        return false;
    }
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = INADDR_ANY;
    la.sin_port = 0;
    if (bind(I->listener, reinterpret_cast<sockaddr*>(&la), sizeof(la)) ==
            SOCKET_ERROR ||
        listen(I->listener, SOMAXCONN) == SOCKET_ERROR ||
        !tcpio::SetNonblocking(I->listener, true)) {
        if (error) *error = L"local listener bind/listen failed";
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
        Stop();   // v0.8.1: uniform failure contract
        return false;
    }
    int ll = sizeof(la);
    getsockname(I->listener, reinterpret_cast<sockaddr*>(&la), &ll);
    I->local_port = ntohs(la.sin_port);

    // --- capture filter: outbound public traffic + the listener's own
    // driver level so the underlay never loops back into the engine.
    std::string filter = BuildCaptureFilter(I->phone8, I->local_port);

    I->status(L"Opening WinDivert capture...");
    HANDLE h = I->wd.open(filter.c_str(), WINDIVERT_LAYER_NETWORK, 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        std::wstring m;
        if (e == ERROR_ACCESS_DENIED)
            m = L"administrator required (WinDivertOpen ERROR_ACCESS_DENIED)";
        else if (e == ERROR_SERVICE_EXISTS)
            m = L"another WinDivert instance is running (priority conflict)";
        else if (e == ERROR_INVALID_PARAMETER)
            m = L"invalid filter expression";
        else
            m = L"WinDivertOpen failed err=" + std::to_wstring(e) +
                L"(conflict with other WFP/VPN software?)";
        if (error) *error = m;
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
        Stop();   // v0.8.1: uniform failure contract
        return false;
    }
    I->divert = h;
    if (!I->tcp_pool.Start()) {
        if(error)*error=L"TCP/UDP I/O pool start failed (no fallback backend)";
        Stop();return false;
    }
    if(!I->dial_pool.Start()){if(error)*error=L"dial pool start failed";Stop();return false;}
    if(!I->dns_pool.Start()){if(error)*error=L"DNS executor start failed";Stop();return false;}
    const auto io=I->tcp_pool.Observe();
    I->log(L"[coord] TCP+UDP IO workers="+std::to_wstring(io.workers)+L" cap="+
           std::to_wstring(io.capacity)+L"; dial max=32 queue=128; DNS exec 4/8 queue=64; SOCKS5 unchanged");
    // Only explicit engine startup opens the generation-stamped lease gate.
    if (!I->sessions.Open(I->generation)) {
        if (error) *error = L"session coordinator not drained";
        Stop(); return false;
    }
    if(g_flow_log.load()) I->log(L"[coord] SessionLease enabled gen=" + std::to_wstring(I->generation) + L" protocols=TCP/DNS/UDP");
    // v0.8.1: cancellation AFTER WinDivertOpen must release the capture
    // handle — the v0.8.0 path returned with the filter live and no MainLoop,
    // black-holing every matching outbound packet until someone called Stop.
    if(cancel_io::current.Stopped()){if(error)*error=L"start cancelled";Stop();return false;}
    I->running.store(true);
    I->state.store(Impl::kRunning);
    // The G0 connection is healthy and targets the default resolver: hand it
    // to THIS generation's DNS pool now that capture is live. Any earlier
    // failure path closed it through SocketOwner; later failures are not
    // possible before the workers are published.
    DnsPoolReturn(g_app_dns_pool.links, g_app_dns_pool.mtx, g_app_dns_pool.cap,
                  g0.release(), g0_dns_ip, g0_dns_port);
    if(g_flow_log.load()) I->log(L"[exp] DNS pool seeded with G0 connection (0 extra handshake)");
    I->log(L"[exp] ENGINE_START phone=" + cfg.phone_ip + L":" +
           std::to_wstring(cfg.phone_port) + L" local reflector port=" +
           std::to_wstring(I->local_port) + L" state=STARTING->RUNNING");

    I->accept_thr = std::thread([I] { I->AcceptLoop(); });
    I->main_thr = std::thread([I] { I->MainLoop(); });
    I->expire_thr = std::thread([I] { I->ExpireLoop(); });
    // the phone-liveness thread (no-op if disabled in exp_policy.ini).
    if (I->policy.phone_liveness) {
        I->liveness_thr = std::thread([I] { I->LivenessLoop(); });
        I->log(L"[coord] phone endpoint probe interval=" +
               std::to_wstring(I->policy.probe_interval_s) + L"s strikes=" +
               std::to_wstring(I->policy.probe_strikes) + L" stop-on-loss=" +
               std::to_wstring(I->policy.stop_on_link_loss ? 1 : 0));
    }

    I->log(L"[exp] ENGINE_RUNNING data plane up: WinDivert capture -> local reflection:" +
           std::to_wstring(I->local_port) + L" -> SOCKS5 " +
           cfg.phone_ip + L":" + std::to_wstring(cfg.phone_port) +
           L" (TCP+DNS+UDP; coordinator local-only)");
    I->status(L"connected (transparent proxy running, no virtual adapter)");
    return true;
}

void ExpEngine::Stop() {
    Impl* I = impl_.get();
    if (!I || I->drained.load()) return;
    const uint64_t gen = I->generation;
    if (!I->stop_started) {
    I->stop_started=true;
    // Explicit stop only; close admission before draining producers/workers.
    I->sessions.Close();
    I->link_stop_requested.store(0);
    I->stop_was_running = I->running.exchange(false);
    I->state.store(Impl::kDraining);
    I->status(L"disconnecting...");
    // Wake only the receive side. Keep the handle (and DLL) valid while
    // DNS/UDP workers can still inject. No handle-field mutation during I/O.
    if (I->divert != INVALID_HANDLE_VALUE) {
        if (!I->wd.shutdown_recv(I->divert, WINDIVERT_SHUTDOWN_RECV)) {
            I->log(L"[exp] WinDivertShutdown(RECV) failed; attempting CancelIoEx");
            CancelIoEx(I->divert, nullptr);
        }
    }
    // Cancel dial owners before waiting for the I/O workers.
    // Only the current owner closes socket pairs.
    {
        std::lock_guard<std::mutex> lk(I->tcp_reg.mtx);
        for (auto& ts : I->tcp_reg.live) if(ts->phase.load()==coord::TcpPhase::Dialing) ts->AbortIo();
    }
    I->dial_pool.RequestStop();
    I->dns_pool.RequestStop();
    I->tcp_pool.Stop();
    if (I->main_thr.joinable()) I->main_thr.join();
    if (I->accept_thr.joinable()) I->accept_thr.join();
    if (I->listener != INVALID_SOCKET) {
        closesocket(I->listener); I->listener = INVALID_SOCKET;
    }
    if (I->expire_thr.joinable()) I->expire_thr.join();
    if (I->liveness_thr.joinable()) I->liveness_thr.join();
    I->dial_pool.Join();
    I->dns_pool.Join();
    {
        std::lock_guard<std::mutex> lk(I->udp_mtx);
        for (auto& kv : I->udp) kv.second->retired.store(true);
        I->udp.clear();
    }
    } // end one-time cancellation/join phase
    // Later calls only observe outstanding owners. Never force-release a lease.
    const auto all_zero=[&]{return I->sessions.Drained();};
    if (!I->stop_wait_logged) {
        const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        while (!all_zero() && std::chrono::steady_clock::now()<until) Sleep(25);
    }
    const bool all_drained=all_zero();
    if(!all_drained){
        if(!I->stop_wait_logged){
            I->stop_wait_logged=true;
            I->log(L"[exp] STOP awaiting live leases TCP/DNS/UDP="+
                std::to_wstring(I->sessions.Slots(coord::Protocol::Tcp).load())+L"/"+
                std::to_wstring(I->sessions.Slots(coord::Protocol::Dns).load())+L"/"+
                std::to_wstring(I->sessions.Slots(coord::Protocol::Udp).load())+
                L"; cancellation already requested, resources retained");
        }
        return;
    }
    // v0.7.4: ONLY clear the registry / free the DLL when every budget proves
    // zero. v0.7.3 cleared tcp_reg.live unconditionally after a 5s timeout —
    // detached tasks still held &tcp_reg / &budget / &running of this Impl.
    // Keeping them alive is the safe outcome; the UI must not reset/destroy
    // the engine until drained (exposed via ExpEngine::IsDrained()).
    AppDnsPoolDrain();
    if (I->divert != INVALID_HANDLE_VALUE) {
        I->wd.close(I->divert); I->divert = INVALID_HANDLE_VALUE;
    }
    I->state.store(Impl::kStopped);
    {
        std::lock_guard<std::mutex> lk(I->tcp_reg.mtx);
        I->tcp_reg.live.clear();
    }
    if (I->wd.dll) { FreeLibrary(I->wd.dll); I->wd=WD{}; }
    I->drained.store(true);
    I->log(L"[exp] ENGINE_STOP state=STOPPED; capture handle cleaned (system DNS and routing table untouched) was_running=" +
           std::wstring(I->stop_was_running?L"1":L"0"));
    static const StatField kFinal[] = {
        {L"", &EngineStats::recv_ok},
        {L" / recv-err ", &EngineStats::recv_err},
        {L" / inject-ok ", &EngineStats::inject_ok},
        {L" / inject-fail ", &EngineStats::inject_fail},
        {L" / NAT collision ", &EngineStats::nat_collision},
        {L" / leak ", &EngineStats::leak},
        {L" / DNS ok ", &EngineStats::dns_ok},
        {L" fail ", &EngineStats::dns_fail},
        {L" / DNS upstream unreachable ", &EngineStats::dns_up_connect_fail},
        {L" send-fail ", &EngineStats::dns_up_send_fail},
        {L" recv-fail ", &EngineStats::dns_up_recv_fail},
    };
    // v0.8.1: dump the full final block only for a generation that really
    // ran. Failed preflight attempts (was_running=0) used to print six
    // all-zero lines per 2 s retry and buried the useful log (field log
    // v0.8.0: ~90% repeated stats noise while the phone was not up yet).
    if (I->stop_was_running) {
    I->log(L"[exp] engine final stats: recv " +
           AppendFields(L"", *I->stats, kFinal, std::size(kFinal)) + TerminalSummary(*I->stats));
    DrainTcpEvents(*I->stats,I->log,g_flow_log.load());
    I->log(L"[coord] SessionLease final gen=" + std::to_wstring(gen) +
        L" live TCP/DNS/UDP=" + std::to_wstring(I->sessions.Slots(coord::Protocol::Tcp).load()) + L"/" +
        std::to_wstring(I->sessions.Slots(coord::Protocol::Dns).load()) + L"/" +
        std::to_wstring(I->sessions.Slots(coord::Protocol::Udp).load()) +
        L" drained=" + std::to_wstring(all_drained ? 1 : 0));
    {
        const auto io = I->tcp_pool.Observe();
        I->log(L"[coord] TCP+UDP I/O final active=" + std::to_wstring(io.active) +
               L" accepted=" + std::to_wstring(io.accepted) + L" rejected=" +
               std::to_wstring(io.rejected) + L" errors=" + std::to_wstring(io.errors) +
               L" clean=" + std::to_wstring(io.completed) + L" cancelled=" + std::to_wstring(io.cancelled) +
               L" rejected closed/full/setup=" + std::to_wstring(io.reject_closed) + L"/" +
               std::to_wstring(io.reject_full) + L"/" + std::to_wstring(io.reject_setup) +
               L" reserved=" + std::to_wstring(io.reserved));
    }
    }  // end stop_was_running final dump
    I->status(all_drained ? L"not connected" : L"disconnecting (draining)");
}

}  // namespace linkhelm
