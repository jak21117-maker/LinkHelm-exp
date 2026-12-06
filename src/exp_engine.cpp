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

#include "exp_socks5.h"
#include "net_control.h"
#include "capture_filter.h"
#include "lh_mux_net.h"
#include "lh_mux.h"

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
#include <unordered_map>
#include <unordered_set>
#include <vector>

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

std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(),
                                nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), n,
                        nullptr, nullptr);
    return out;
}

std::wstring FromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(),
                                nullptr, 0);
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}


namespace {

// ---------------------------------------------------------------- WinDivert
// Function pointer table, resolved at Start from WinDivert.dll next to the
// exe. Keeping this dynamic avoids MinGW/MSVC import-lib friction entirely.
typedef HANDLE (*WD_Open)(const char*, WINDIVERT_LAYER, INT16, UINT64);
typedef BOOL (*WD_Close)(HANDLE);
typedef BOOL (*WD_Recv)(HANDLE, PVOID, UINT, UINT*, WINDIVERT_ADDRESS*);
typedef BOOL (*WD_Send)(HANDLE, const PVOID, UINT, UINT*,
                        const WINDIVERT_ADDRESS*);
typedef void (*WD_Parse)(const PVOID, UINT, WINDIVERT_IPHDR**,
                         WINDIVERT_IPV6HDR**, UINT8*, WINDIVERT_ICMPHDR**,
                         WINDIVERT_ICMPV6HDR**, WINDIVERT_TCPHDR**,
                         WINDIVERT_UDPHDR**, PVOID*, UINT*, PVOID*, UINT*);
typedef UINT (*WD_Checksums)(PVOID, UINT, WINDIVERT_ADDRESS*, UINT64);

struct WD {
    HMODULE dll = nullptr;
    WD_Open open = nullptr;
    WD_Close close = nullptr;
    WD_Recv recv = nullptr;
    WD_Send send = nullptr;
    WD_Parse parse = nullptr;
    WD_Checksums checksums = nullptr;
    bool ok() const { return dll && open && close && recv && send &&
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
// (SessionFinalize / worker fetch_sub) — no second release site allowed.
namespace relay {

constexpr int kTcpSessionCap = 400;      // unchanged from v0.5.0
constexpr int kDnsWorkerCap = 64;        // concurrent DNS exchanges
constexpr int kRelayBudgetUnbounded = 1 << 30;  // no cap today (UDP)

inline bool TryAcquireBudget(std::atomic<int>& budget, int limit) {
    int cur = budget.load(std::memory_order_relaxed);
    for (;;) {
        if (cur >= limit) return false;
        if (budget.compare_exchange_weak(cur, cur + 1,
                std::memory_order_acq_rel, std::memory_order_relaxed))
            return true;
    }
}

}  // namespace relay

// -------------------------------------------------------------- TCP session

// Defined with the socket helpers below; declared here so CloseOnce() can
// emit an RST on a failed proxy handshake (ProxyBridge pb_relay.c:686).
void ResetClose(SOCKET& s);

struct TcpSession {
    // v0.6.6 P0: publishing the remote leg and closing it must be one
    // serialized decision. Previously Stop could slip between the running
    // check and remote.store() and leave a dead handle published.
    std::mutex life_mtx;
    // Handles are atomics: Stop() and the owning worker may both decide to
    // close, and exactly one of them must win (see CloseOnce).
    std::atomic<SOCKET> client{INVALID_SOCKET};  // accepted (reflected) socket
    std::atomic<SOCKET> remote{INVALID_SOCKET};  // SOCKS5 socket to the phone
    std::atomic<bool> finalized{false};
    std::atomic<uint64_t> up{0};     // app -> phone bytes
    std::atomic<uint64_t> down{0};   // phone -> app bytes
    // mapping whose relay session is still alive (ProxyBridge pb_conntrack
    // keeps conntrack entries for the lifetime of the CONNECTION, not a
    // fixed idle clock). Set by AcceptLoop at accept time.
    uint64_t flow_id = 0;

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
        if (!still_alive || finalized.load() ||
            client.load() == INVALID_SOCKET) return false;
        remote.store(r);
        return true;
    }
};

// One direction of a session. A clean EOF (peer FIN) propagates a HALF-close
// a server that closes its upload side while still downloading must keep
void Pump(TcpSession* s, int from) {
    SOCKET a = s->client.load();
    SOCKET b = s->remote.load();
    SOCKET src = from == 0 ? a : b;
    SOCKET dst = from == 0 ? b : a;
    if (src == INVALID_SOCKET || dst == INVALID_SOCKET) return;
    auto* counter = from == 0 ? &s->up : &s->down;
    // ProxyBridge pb_relay.c:760 runs 128 KB per-direction buffers; our old
    // 16 KB copy buffer throttled the download path — over Wi-Fi Direct the
    // bandwidth-delay product easily exceeds 16 KB, so the pump spent most
    // of its time waiting for the receive window instead of moving data
    // (field symptom: tiny ↓byte counts while connections stay open).
    // thread_local keeps 128 KB out of the thread stack.
    static thread_local char buf[131072];
    for (;;) {
        // Termination relies purely on socket closure (Stop closes both
        // ends) — detached pumps never touch Impl members, so they cannot
        // race a later ExpEngine destruction.
        int n = recv(src, buf, sizeof(buf), 0);
        if (n > 0) {
            counter->fetch_add(static_cast<uint64_t>(n));
            int sent = 0;
            bool broken = false;
            while (sent < n) {
                int r = send(dst, buf + sent, n - sent, 0);
                if (r <= 0) { broken = true; break; }
                sent += r;
            }
            if (broken) {
                // hard failure in this direction: tear down BOTH ends so
                // the sibling pump unblocks immediately
                s->CloseOnce();
                break;
            }
        } else if (n == 0) {
            shutdown(dst, SD_SEND);  // clean EOF: half-close only
            break;
        } else {
            int e = WSAGetLastError();  // only meaningful after a real error
            if (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK) continue;
            break;  // hard failure: CloseOnce / Stop unwinds the other leg
        }
    }
}

struct TcpRegistry {
    std::mutex mtx;
    std::vector<std::shared_ptr<TcpSession>> live;
};

struct EngineStats {
    std::atomic<uint64_t> bytes_up{0};
    std::atomic<uint64_t> bytes_down{0};
    std::atomic<uint64_t> socks_ok{0};
    std::atomic<uint64_t> socks_fail{0};
    std::atomic<uint64_t> dns_ok{0};
    std::atomic<uint64_t> dns_fail{0};
    std::atomic<uint64_t> udp_drop{0};   // fail-closed drops (QUIC etc.)
    std::atomic<uint64_t> udp_cancel{0}; // normal Stop during ASSOCIATE
    std::atomic<uint64_t> ipv6_drop{0};  // IPv6 egress denied (no IPv6 SOCKS5)
    std::atomic<uint64_t> blocked{0};    // deliberately dropped, never leaked
    // Proof of full capture: anything neither proxied nor deliberately
    // exempted (LAN) increments this; it must stay 0.
    std::atomic<uint64_t> leak{0};

    // F02/F05 observability: "captured" is not "forwarded".
    std::atomic<uint64_t> recv_ok{0};
    std::atomic<uint64_t> recv_err{0};
    std::atomic<uint64_t> inject_ok{0};
    std::atomic<uint64_t> inject_fail{0};
    std::atomic<uint64_t> dns_cache_hit{0};
    std::atomic<uint64_t> dns_admit_reject{0};
    std::atomic<uint64_t> udp_capture{0};    // all UDP packets captured
    std::atomic<uint64_t> udp_lan_pass{0};   // LAN/multicast, intentionally not proxied
    std::atomic<uint64_t> udp_proxy{0};      // handed to SOCKS5 UDP ASSOCIATE
    // Outside-the-engine evidence of full TCP takeover (OS TCP table audit):
    // leak==0 only counts packets the engine saw.
    std::atomic<uint64_t> audit_total{0};
    std::atomic<uint64_t> audit_managed{0};
    std::atomic<uint64_t> audit_unmanaged{0};
    std::atomic<uint64_t> udp_assoc_ok{0};
    std::atomic<uint64_t> udp_assoc_fail{0};
    std::atomic<uint64_t> udp_sent{0};
    std::atomic<uint64_t> udp_reply{0};
    // A malformed relay datagram must never end the receive thread.
    std::atomic<uint64_t> udp_reply_bad{0};   // skipped datagrams (thread lives)
    std::atomic<uint64_t> udp_assoc_dead{0};  // control conn died -> rebuilt
    // Rolling dial-latency window (512): p50/p95 track the current period.
    mutable std::mutex dial_mtx;
    std::vector<int> dial_samples;
    size_t dial_next = 0;
    static constexpr size_t kDialWindow = 512;
    void AddDial(int ms) {
        std::lock_guard<std::mutex> lk(dial_mtx);
        if (dial_samples.size() < kDialWindow) dial_samples.push_back(ms);
        else { dial_samples[dial_next] = ms; dial_next = (dial_next + 1) % kDialWindow; }
    }
    std::vector<int> CopyDial() const {
        std::lock_guard<std::mutex> lk(dial_mtx);
        return dial_samples;  // sort outside the lock
    }
    // Cancelled/admission-refused flows never enter the failure denominator.
    std::atomic<uint64_t> dial_cancel{0};
    std::atomic<uint64_t> dial_reject{0};
    std::atomic<uint64_t> fail_timeout{0};
    std::atomic<uint64_t> fail_eof{0};
    std::atomic<uint64_t> fail_protocol{0};
    std::atomic<uint64_t> fail_io{0};
    std::atomic<uint64_t> fail_dial{0};       // LAN dial, not generic I/O
    std::atomic<uint64_t> fail_internal{0};   // unknown/internal classification
    // v0.6.0: target-side failures are NOT link failures. A single slow
    // destination must never inflate the phone/link outage counters.
    std::atomic<uint64_t> fail_upstream_timeout{0};
    std::atomic<uint64_t> fail_upstream_refused{0};
    std::atomic<uint64_t> fail_upstream_unreachable{0};
    // v0.6.4: no duplicate "other REP" bucket is stored. The legacy
    // upstream_fail figure is DERIVED from these leaf buckets when logged.
    std::atomic<uint64_t> fail_reply_unknown{0};      // REP=0x01
    std::atomic<uint64_t> fail_reply_protocol{0};     // REP=0x02/0x07/0x08
    std::atomic<uint64_t> fail_reply_invalid{0};      // undefined REP
    std::atomic<uint64_t> fail_auth{0};
    std::atomic<uint64_t> fail_admission{0};   // mux flow/quota limit (NOT target)
    std::atomic<uint64_t> fail_ack_timeout{0}; // mux open-verdict wait expired
    std::atomic<uint64_t> nat_collision{0};
    // A pooled SOCKS5 link closed by the peer: first reuse fails, one redial.
    std::atomic<uint64_t> dns_pool_reuse_fail{0};
    std::atomic<uint64_t> dns_pool_redial_connected{0};
    std::atomic<uint64_t> dns_pool_redial_query_ok{0};
    std::atomic<uint64_t> dns_up_connect_fail{0};
    std::atomic<uint64_t> dns_up_send_fail{0};
    std::atomic<uint64_t> dns_up_recv_fail{0};
    std::atomic<uint64_t> dns_up_proto_fail{0};
    std::atomic<uint64_t> udp443_seen{0};

    // Conntrack: fresh SYN kills stale per-port state, FIN/RST retires it,
    // retransmitted SYNs are dropped (never reflected twice).
    std::atomic<uint64_t> nat_syn_reset{0};
    std::atomic<uint64_t> nat_syn_retransmit{0};
    std::atomic<uint64_t> nat_fin_retire{0};
    std::atomic<uint64_t> nat_orphan_drop{0};
    // ProxyBridge is_proxy_server_endpoint / is_proxy_udp_endpoint: the
    // relay's OWN traffic must never re-enter the redirector.
    std::atomic<uint64_t> endpoint_bypass{0};
    // because their owning process is on the anti-cheat direct denylist.
    std::atomic<uint64_t> anticheat_direct_packets{0};
    std::atomic<uint64_t> anticheat_direct_flows{0};
    // UDP reply injection, split out of the global inject counters.
    std::atomic<uint64_t> udp_inject_fail{0};
    // Close-reason census: which side actually terminated the flow.
};

std::wstring HUMAN_BYTES(uint64_t b) {
    wchar_t buf[32];
    if (b >= 1024 * 1024)
        swprintf(buf, 32, L"%.1fMB", (double)b / (1024 * 1024));
    else if (b >= 1024)
        swprintf(buf, 32, L"%.1fKB", (double)b / 1024);
    else
        swprintf(buf, 32, L"%lluB", (unsigned long long)b);
    return buf;
}

// Field descriptor for the low-frequency diagnostics lines (periodic stats
// and the Stop summary). The label carries its own separator so the original
// wording is preserved verbatim; each atomic is loaded exactly once. Fixed
// arrays only — no map/std::function — and NEVER used in the capture path.
struct StatField {
    const wchar_t* label;
    std::atomic<uint64_t> EngineStats::* value;
};
static std::wstring AppendFields(std::wstring line, const EngineStats& s,
                                 const StatField* fs, size_t n) {
    for (size_t i = 0; i < n; ++i)
        line += std::wstring(fs[i].label) +
                std::to_wstring((s.*fs[i].value).load());
    return line;
}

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
    bool fast_handshake = false;
    // Phone loss (app closed / out of range / cellular down) otherwise leaves
    // a UI-"connected" black hole; a CONNECT probe every probe_interval_s
    // FAULTs the engine after probe_strikes failures (no auto-reconnect).
    bool phone_liveness = true;     // master switch
    int  probe_interval_s = 10;     // 10s x 3 strikes = 30s to declare loss
    int  probe_strikes = 3;
    // v0.6.6: explicit mux selection activates the real 3-channel backend;
    // legacy remains the default and auto never silently switches.
    mux::TransportMode transport_mode = mux::TransportMode::Legacy;
    // HostMuxServer listener on the phone. Single authenticated TCP session.
    int  mux_port = 1084;
};

// Single global read-only switch, published once from Start(). Every log
// site consults it: no policy object has to be threaded through detached
// workers (they must never touch Impl after Stop).
static std::atomic<bool> g_flow_log{false};
static std::atomic<int>  g_stats_interval_s{60};
// Published once from Start(); detached TcpWorkers read it so they never
// touch Impl after Stop. DNS upstream CONNECTs always use the serial handshake.
static std::atomic<bool> g_fast_handshake{false};
// AAAA suppression for the capture path; detached workers cannot read Impl.
static std::atomic<bool> g_aaaa_suppress{true};

// Per-category throttle: a busy TCP path must not suppress DNS/UDP warnings.
// The first event of each category is always emitted.
enum class WarnCat { kConnect, kDns, kUdp, kInject, kPolicy, kNat, kOther, kCount };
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
    num(L"StatsIntervalSec", 30, 5, 300, &p.stats_interval_s);
    // relay_mode 1/2 caveat: the native route has NO Internet, so direct-
    // bypassed anti-cheat processes go offline there; mode 0 keeps them on
    // the SOCKS5 relay (higher RTT, online).
    read(L"RelayMode", L"0");
    int rm = _wtoi(buf);
    if (rm >= 0 && rm <= 2) p.relay_mode = rm;
    // (CONNECT_REPLY_MISSING on the real phone; ~1ms gain only). Opt-in via 1.
    p.fast_handshake = is(L"FastHandshake", L"0", L"1");
    read(L"TransportMode", L"legacy");
    p.transport_mode = mux::ParseTransportMode(buf);
    num(L"MuxPort", 1084, 1024, 65535, &p.mux_port);
    p.phone_liveness = !is(L"PhoneLiveness", L"1", L"0");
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

// One DNS-over-TCP exchange on an already-connected socket with timeouts
// configured: 2-byte length prefix + query, then read the framed reply.
// fail_stage: 1 = send failed, 2 = recv/length failed. Caller owns the socket
// and closes it on failure.
static bool ExchangeDnsTcp(SOCKET s, const std::vector<uint8_t>& query,
                           std::vector<uint8_t>& reply, int* fail_stage,
                           std::chrono::steady_clock::time_point deadline) {
    *fail_stage = 0;
    if (query.empty() || query.size() > 4096) { *fail_stage = 2; return false; }
    std::vector<uint8_t> req(2 + query.size());
    req[0] = static_cast<uint8_t>(query.size() >> 8);
    req[1] = static_cast<uint8_t>(query.size());
    std::memcpy(req.data() + 2, query.data(), query.size());
    if (!ExpSendAll(s, req.data(), (int)req.size())) {
        *fail_stage = 1; return false;
    }
    uint8_t lenb[2];
    if (!ExpRecvAllUntil(s, lenb, 2, deadline)) { *fail_stage = 2; return false; }
    int rlen = (lenb[0] << 8) | lenb[1];
    if (rlen < 12 || rlen > 65535) { *fail_stage = 2; return false; }  // DNS msg >= 12B
    reply.resize((size_t)rlen);
    if (!ExpRecvAllUntil(s, reply.data(), rlen, deadline)) {
        *fail_stage = 2; return false;
    }
    if (!DnsValidateReply(reply, query)) { *fail_stage = 3; return false; }  // protocol
    return true;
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

// A small positive-answer cache keeps pages resolving without paying a full
// SOCKS5 TCP dial + exchange per query. Fresh entries only — expired answers
// are deleted on sight and never served.
struct DnsCacheEntry {
    std::vector<uint8_t> reply;  // stored as sent; ID patched at serve time
    int64_t fetched_ms = 0;      // steady_clock epoch ms
    int64_t ttl_ms = 0;
};

struct DnsCache {
    std::mutex mtx;
    std::map<std::string, DnsCacheEntry> map;
};

static int64_t DnsCacheNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Bounded walk over one (possibly compressed) domain name starting at off.
// Returns the offset AFTER the name in the stream, or -1 on malformed input:
// out-of-range data, a pointer that does not point strictly backwards inside
// the frame, reserved label types (top bits 01/10), or an over-nested name.
// Pointers are validated, never followed — the walk only needs where the
// name ends.
static int DnsSkipName(const uint8_t* d, size_t len, int off) {
    int guard = 0;
    while (off < (int)len) {
        uint8_t l = d[off];
        if (l == 0) return off + 1;
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= (int)len) return -1;
            int target = ((l & 0x3F) << 8) | d[off + 1];
            if (target >= off) return -1;   // must point strictly backwards
            return off + 2;
        }
        if ((l & 0xC0) != 0x00) return -1;  // 0x40/0x80: reserved label types
        if (off + 1 + l > (int)len) return -1;
        off += 1 + l;
        if (++guard > 128) return -1;
    }
    return -1;
}

// Read one (possibly compressed) domain name into canonical form: labels
// joined by '.', lowercased per RFC 1035 sec 2.3.3 (0x20 case semantics are
// not significant in DNS comparisons). next_off receives the stream position
// after the name — where the following fixed-size field starts. Returns
// false on malformed input (same rules as DnsSkipName, plus jump caps).
static bool DnsReadName(const uint8_t* d, size_t len, int off,
                        std::string* out, int* next_off) {
    std::string name;
    int pos = off;
    int end = -1;   // stream position after the whole name
    for (int jumps = 0, labels = 0;;) {
        if (pos < 0 || pos >= (int)len) return false;
        uint8_t l = d[pos];
        if (l == 0) {
            if (end < 0) end = pos + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= (int)len) return false;
            int target = ((l & 0x3F) << 8) | d[pos + 1];
            if (target >= pos) return false;   // must point strictly backwards
            if (end < 0) end = pos + 2;
            if (++jumps > 128) return false;   // pointer loop / over-nested
            pos = target;
            continue;
        }
        if ((l & 0xC0) != 0x00) return false;  // reserved label types
        if (pos + 1 + l > (int)len) return false;
        if (!name.empty()) name += '.';
        for (int i = 1; i <= l; ++i) {
            char c = static_cast<char>(d[pos + i]);
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            name += c;
        }
        pos += 1 + l;
        if (++labels > 128 || name.size() > 255) return false;  // RFC 1035 caps
    }
    if (out) *out = std::move(name);
    if (next_off) *next_off = end;
    return true;
}

// --------------------------- shared DNS wire helpers (dns_shared.h) -------
}  // namespace (leave the private helper scope; dns_shared.h owns linkhelm::dns)
namespace dns {

std::vector<uint8_t> BuildAQuery(uint16_t id, const char* name) {
    std::vector<uint8_t> q;
    if (name == nullptr) return q;
    const size_t len = std::strlen(name);
    if (len > 253) return q;
    q.reserve(12 + len + 6);
    q.push_back(static_cast<uint8_t>(id >> 8));
    q.push_back(static_cast<uint8_t>(id & 0xFF));
    q.push_back(0x01); q.push_back(0x00);   // RD=1, opcode=QUERY
    q.push_back(0x00); q.push_back(0x01);   // QDCOUNT=1
    for (int i = 0; i < 6; ++i) q.push_back(0x00);
    size_t begin = 0;
    while (begin < len) {
        size_t dot = std::strlen(name + begin);
        const char* p = std::strchr(name + begin, '.');
        size_t label = p ? static_cast<size_t>(p - (name + begin)) : dot;
        if (label == 0 || label > 63) return {};
        q.push_back(static_cast<uint8_t>(label));
        q.insert(q.end(), name + begin, name + begin + label);
        begin += label;
        if (!p) break;
        ++begin;
    }
    q.push_back(0x00);                      // root label
    q.push_back(0x00); q.push_back(0x01);   // QTYPE=A
    q.push_back(0x00); q.push_back(0x01);   // QCLASS=IN
    return q;
}

MatchResult MatchReply(const uint8_t* r, size_t rn,
                       const uint8_t* q, size_t qn) {
    MatchResult out;
    if (r == nullptr || q == nullptr || rn < 12 || qn < 12) return out;
    if (r[0] != q[0] || r[1] != q[1]) {
        out.verdict = Verdict::Unmatched;
        return out;
    }
    const uint16_t rf = ReadU16(r + 2), qf = ReadU16(q + 2);
    if ((rf & 0x8000) == 0 || (rf & 0x7800) != (qf & 0x7800)) return out;
    const uint16_t rqd = ReadU16(r + 4), qqd = ReadU16(q + 4);
    if (rqd != qqd || qqd < 1) return out;
    int roff = 12, qoff = 12;
    std::string rname, qname;
    for (uint16_t i = 0; i < qqd; ++i) {
        if (!DnsReadName(r, rn, roff, &rname, &roff) ||
            roff < 0 || roff + 4 > static_cast<int>(rn)) return out;
        if (!DnsReadName(q, qn, qoff, &qname, &qoff) ||
            qoff < 0 || qoff + 4 > static_cast<int>(qn)) return out;
        if (rname != qname || ReadU16(r + roff) != ReadU16(q + qoff) ||
            ReadU16(r + roff + 2) != ReadU16(q + qoff + 2)) {
            out.verdict = Verdict::Unmatched;
            return out;
        }
        roff += 4;
        qoff += 4;
    }
    out.rcode = rf & 0x0F;
    out.verdict = out.rcode == 0 ? Verdict::Ok : Verdict::Refused;
    return out;
}

ProbeOutcome ProbeUdp(const std::vector<std::string>& servers, uint16_t id,
                      int total_timeout_ms) {
    ProbeOutcome out;
    if (servers.empty()) { out.reason = "no_candidates"; return out; }
    const auto query = BuildAQuery(id);
    if (query.empty()) { out.reason = "bad_query"; return out; }
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(total_timeout_ms);
    for (size_t i = 0; i < servers.size(); ++i) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) { out.reason = "timeout"; break; }
        int budget = static_cast<int>(std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now).count()) /
            static_cast<int>(servers.size() - i);
        if (budget < 1500) budget = 1500;
        const auto stop = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(budget);
        SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { out.reason = "socket_error"; continue; }
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_port = htons(dns::kPort);
        if (inet_pton(AF_INET, servers[i].c_str(), &target.sin_addr) != 1) {
            closesocket(s); out.reason = "bad_candidate"; continue;
        }
        out.server = servers[i];
        if (sendto(s, reinterpret_cast<const char*>(query.data()),
                   static_cast<int>(query.size()), 0,
                   reinterpret_cast<sockaddr*>(&target), sizeof(target)) !=
            static_cast<int>(query.size())) {
            closesocket(s); out.reason = "send_error"; continue;
        }
        uint8_t buf[2048];
        for (;;) {
            const auto left_ms = std::chrono::duration_cast<
                std::chrono::milliseconds>(stop - std::chrono::steady_clock::now()).count();
            if (left_ms <= 0) { out.reason = "timeout"; break; }
            fd_set rd;
            FD_ZERO(&rd); FD_SET(s, &rd);
            timeval tv{static_cast<long>(left_ms / 1000),
                       static_cast<long>((left_ms % 1000) * 1000)};
            const int n = select(0, &rd, nullptr, nullptr, &tv);
            if (n <= 0) { out.reason = "timeout"; break; }
            sockaddr_in from{};
            int fl = sizeof(from);
            const int got = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&from), &fl);
            if (got < 12) { out.reason = "short_reply"; continue; }
            if (from.sin_addr.S_un.S_addr != target.sin_addr.S_un.S_addr ||
                from.sin_port != target.sin_port) { out.reason = "unexpected_source"; continue; }
            const MatchResult m = MatchReply(buf, static_cast<size_t>(got),
                                             query.data(), query.size());
            if (m.verdict == Verdict::Ok) {
                out.ok = true;
                out.reason = "ok";
                out.rcode = 0;
                out.latency_ms = static_cast<int>(std::chrono::duration_cast<
                    std::chrono::milliseconds>(std::chrono::steady_clock::now() - now).count());
                closesocket(s);
                return out;
            }
            out.reason = m.verdict == Verdict::Refused ? "refused" :
                         m.verdict == Verdict::Unmatched ? "unmatched" : "invalid";
            out.rcode = m.rcode;
        }
        closesocket(s);
        // (out.ok is never true here: the success path returned directly)
    }
    return out;
}

}  // namespace dns
namespace {

// Validate a DNS reply frame against the query we sent: transaction ID must
// match, QR must be 1, the opcode must be echoed, and EVERY question must
// repeat the query's name (case-insensitive per DNS semantics), QTYPE and
// QCLASS. A reply for a different domain carrying the same ID/type/class —
// or a frame whose compression pointers run out of bounds — means the link
// returned garbage: the caller must retire the connection, not pool it.
static bool DnsValidateReply(const std::vector<uint8_t>& r,
                             const std::vector<uint8_t>& q) {
    if (r.empty() || q.empty()) return false;
    // A SERVFAIL/NXDOMAIN is a valid forwarded answer: it must still reach the
    // application. Only the diagnostic path requires Verdict::Ok.
    const dns::MatchResult m = dns::MatchReply(r.data(), r.size(),
                                               q.data(), q.size());
    return m.verdict == dns::Verdict::Ok || m.verdict == dns::Verdict::Refused;
}

// Only plain single-question IN queries without EDNS are cacheable; anything
// else (EDNS/DNSSEC options, multi-question frames) bypasses the cache and
// goes straight upstream.
static bool DnsCacheableQuery(const std::vector<uint8_t>& q) {
    if (q.size() < 12) return false;
    uint16_t qd = (uint16_t)((q[4] << 8) | q[5]);
    uint16_t ar = (uint16_t)((q[10] << 8) | q[11]);
    if (qd != 1 || ar != 0) return false;
    int off = DnsSkipName(q.data(), q.size(), 12);
    if (off < 0 || off + 4 > (int)q.size()) return false;
    uint16_t qclass = (uint16_t)((q[off + 2] << 8) | q[off + 3]);
    return qclass == 1;  // IN
}

// Key = resolver + full query bytes minus the transaction ID. Every semantic
// difference (RD/CD flags, EDNS options, QNAME case, QTYPE) lands in the key,
// so two queries can never collide across meaning.
static std::string DnsCacheKey(const std::vector<uint8_t>& q,
                               uint32_t resolver_ip_net) {
    if (!DnsCacheableQuery(q)) return "";
    std::string key;
    key.reserve((size_t)q.size() + 16);
    key += std::to_string(resolver_ip_net);
    key += '|';
    key.append(reinterpret_cast<const char*>(q.data()) + 2, q.size() - 2);
    return key;
}

// Minimum TTL across ALL answer records, clamped to [1s, 300s]. -1 when the
// message is malformed, not a response (QR=0), truncated (TC=1), carries an
// error RCODE, declares answers it does not actually carry (truncation), or
// has only TTL=0 records — none of those may ever be cached.
static int64_t DnsReplyMinTtlMs(const std::vector<uint8_t>& r) {
    if (r.size() < 12) return -1;
    uint16_t flags = (uint16_t)((r[2] << 8) | r[3]);
    if ((flags & 0x8000) == 0) return -1;      // QR=0: not a response
    if ((flags & 0x0200) != 0) return -1;      // TC=1: truncated
    if ((flags & 0x000F) != 0) return -1;      // error RCODE
    uint16_t an = (uint16_t)((r[6] << 8) | r[7]);
    if (an == 0) return -1;
    int off = 12;
    int qd = (uint16_t)((r[4] << 8) | r[5]);
    for (int i = 0; i < qd; ++i) {  // skip the question section
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 4 > (int)r.size()) return -1;
        off = o + 4;
    }
    int64_t min_ttl = -1;
    for (int i = 0; i < an; ++i) {  // must consume exactly ANCOUNT records
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 10 > (int)r.size()) return -1;
        uint32_t ttl = ((uint32_t)r[o + 4] << 24) | ((uint32_t)r[o + 5] << 16) |
                       ((uint32_t)r[o + 6] << 8) | (uint32_t)r[o + 7];
        uint16_t rdlen = (uint16_t)((r[o + 8] << 8) | r[o + 9]);
        off = o + 10 + rdlen;
        if (off > (int)r.size()) return -1;
        int64_t t = (int64_t)ttl * 1000;
        if (t == 0) return -1;                 // TTL=0: not cacheable
        if (min_ttl < 0 || t < min_ttl) min_ttl = t;
    }
    if (min_ttl < 0) return -1;
    if (min_ttl > 300000) min_ttl = 300000;    // hard cap only, never raised
    return min_ttl;
}

static void DnsCacheStore(DnsCache* c, const std::vector<uint8_t>& q,
                          const std::vector<uint8_t>& reply,
                          uint32_t resolver_ip_net) {
    std::string key = DnsCacheKey(q, resolver_ip_net);
    if (key.empty()) return;
    int64_t ttl = DnsReplyMinTtlMs(reply);
    if (ttl <= 0) return;
    DnsCacheEntry e;
    e.reply = reply;
    e.fetched_ms = DnsCacheNowMs();
    e.ttl_ms = ttl;
    std::lock_guard<std::mutex> lk(c->mtx);
    if (c->map.size() >= 512) {
        // bounded eviction: drop only the single oldest entry. Wiping the
        // whole table would burst-miss every lookup at the cap.
        auto oldest = c->map.begin();
        for (auto it = c->map.begin(); it != c->map.end(); ++it)
            if (it->second.fetched_ms < oldest->second.fetched_ms) oldest = it;
        c->map.erase(oldest);
    }
    c->map[key] = std::move(e);
}

// Subtract elapsed seconds from every answer/authority RR TTL in a stored
// reply. The additional section is left alone: an OPT pseudo-record stores
// control flags in its "TTL" field, not a TTL. Returns records patched.
static int DnsAgeReply(std::vector<uint8_t>& r, int64_t seconds) {
    if (r.size() < 12 || seconds <= 0) return 0;
    int qd = (uint16_t)((r[4] << 8) | r[5]);
    int total = (uint16_t)((r[6] << 8) | r[7]) +   // ANCOUNT
                (uint16_t)((r[8] << 8) | r[9]);    // NSCOUNT
    int off = 12;
    for (int i = 0; i < qd; ++i) {                 // skip the question section
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 4 > (int)r.size()) return 0;
        off = o + 4;
    }
    int patched = 0;
    for (int i = 0; i < total; ++i) {
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 10 > (int)r.size()) return patched;
        uint16_t rdlen = (uint16_t)((r[o + 8] << 8) | r[o + 9]);
        off = o + 10 + rdlen;
        if (off > (int)r.size()) return patched;
        uint32_t ttl = ((uint32_t)r[o + 4] << 24) | ((uint32_t)r[o + 5] << 16) |
                       ((uint32_t)r[o + 6] << 8) | (uint32_t)r[o + 7];
        int64_t aged = (int64_t)ttl - seconds;
        if (aged < 0) aged = 0;
        r[o + 4] = (uint8_t)(aged >> 24);
        r[o + 5] = (uint8_t)(aged >> 16);
        r[o + 6] = (uint8_t)(aged >> 8);
        r[o + 7] = (uint8_t)aged;
        ++patched;
    }
    return patched;
}

// Fresh-only lookup: false when the entry is missing or expired; expired
// entries are deleted on sight and never served. The lock only copies the
// entry; TTL ageing and the ID patch run on the copy outside the lock, so
// the served TTLs reflect the time already spent in the cache (a 120s entry
// read 2s later answers with 118s). The transaction ID is patched to the NEW
// query's ID — stub resolvers match on it.
static bool DnsCacheLookup(DnsCache* c, const std::vector<uint8_t>& q,
                           std::vector<uint8_t>* reply_out,
                           uint32_t resolver_ip_net) {
    std::string key = DnsCacheKey(q, resolver_ip_net);
    if (key.empty()) return false;
    int64_t now = DnsCacheNowMs();
    std::vector<uint8_t> copy;
    int64_t age = 0;
    {
        std::lock_guard<std::mutex> lk(c->mtx);
        auto it = c->map.find(key);
        if (it == c->map.end()) return false;
        age = now - it->second.fetched_ms;
        if (age < 0) age = 0;
        if (age >= it->second.ttl_ms) {
            c->map.erase(it);   // expired on read: drop it, never serve stale
            return false;
        }
        copy = it->second.reply;
    }
    DnsAgeReply(copy, age / 1000);
    if (copy.size() >= 2 && q.size() >= 2) {
        copy[0] = q[0];
        copy[1] = q[1];
    }
    *reply_out = std::move(copy);
    return true;
}

// One endpoint-keyed pool link shared by both DNS paths: a link dialed to
// resolver A is never handed to a query addressed to resolver B.
struct DnsPoolLink {
    SOCKET s = INVALID_SOCKET;
    uint32_t ip_net = 0;
    uint16_t port_net = 0;
};


// The app-level path runs detached, so its pool is global. Both paths share
// the same endpoint-keyed take/return logic; only the instances differ.
struct AppDnsPool {
    std::mutex mtx;
    std::vector<DnsPoolLink> links;
    size_t cap = 8;
};
// Cache for application-level DNS (shared by all DnsWorkers).
static DnsCache g_app_dns_cache;

static AppDnsPool g_app_dns_pool;

static SOCKET DnsPoolTake(std::vector<DnsPoolLink>& links, std::mutex& mtx,
                          uint32_t ip_net, uint16_t port_net) {
    std::lock_guard<std::mutex> lk(mtx);
    for (auto it = links.begin(); it != links.end(); ++it) {
        if (it->ip_net == ip_net && it->port_net == port_net) {
            SOCKET s = it->s;
            links.erase(it);
            return s;
        }
    }
    return INVALID_SOCKET;
}
static void DnsPoolReturn(std::vector<DnsPoolLink>& links, std::mutex& mtx,
                          size_t cap, SOCKET s, uint32_t ip_net, uint16_t port_net) {
    bool keep = false;
    {
        std::lock_guard<std::mutex> lk(mtx);
        if (links.size() < cap) { links.push_back({s, ip_net, port_net}); keep = true; }
    }
    if (!keep) closesocket(s);  // close outside the lock
}
static void AppDnsPoolDrain() {
    std::lock_guard<std::mutex> lk(g_app_dns_pool.mtx);
    for (auto& l : g_app_dns_pool.links) closesocket(l.s);
    g_app_dns_pool.links.clear();
}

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
               std::atomic<int>* dns_budget) {
    int qlen = static_cast<int>(query.size());
    bool ok = false;
    std::vector<uint8_t> reply;
    do {
        if (qlen <= 0 || qlen > 4096) break;  // absurd query — drop
        // (cache hits are answered in the capture thread before this worker
        // starts — see the DNS branch of MainLoop.)
        // v0.6.6: the mux backend issues each cache miss as one short
        // transaction on the already authenticated session. No per-query
        // SOCKS dial, no TCP/53 pool on the PC side; the phone owns the pool.
        if (mux::g_mux_active.load() && mux::g_mux_session) {
            std::string mux_err;
            if (mux::g_mux_session->QueryDns(upstream_ip_net, dns_port_net,
                                             query.data(), query.size(),
                                             &reply, &mux_err) &&
                !reply.empty()) {
                DnsCacheStore(&g_app_dns_cache, query, reply, upstream_ip_net);
                ok = InjectUdpReply(divert, wd, reply_src_ip_net, dns_port_net,
                                    app_ip_net, app_port_net, reply.data(),
                                    reply.size(), if_idx, sub_if_idx, stats,
                                    log, L"DNS reply (mux)");
            } else {
                WarnLog(log, L"[exp] Mux DNS query failed (" +
                    FromUtf8(mux_err) + L") - fail-closed, no direct DNS",
                    WarnCat::kDns);
            }
            dns_budget->fetch_sub(1);
            if (ok) stats->dns_ok.fetch_add(1);
            else stats->dns_fail.fetch_add(1);
            return;
        }
        // Pooled links are endpoint-keyed: a link dialed to resolver A is
        // never handed to a query addressed to resolver B. A link the phone
        // closed while idle fails its first use, so retire it and redial ONCE
        // — and only when the failed attempt actually reused a pooled link.
        // One cache miss costs at most one fresh dial, never two.
        SOCKET s = DnsPoolTake(g_app_dns_pool.links, g_app_dns_pool.mtx,
                               upstream_ip_net, dns_port_net);
        // Attribution is per attempt: a pooled link can fail once, the
        // redial is a separate fact (connected + query ok), and a fresh dial
        // failure must never be charged as a pool reuse failure.
        const bool first_was_pooled = (s != INVALID_SOCKET);
        bool redialed = false;
        const auto dns_deadline = std::chrono::steady_clock::now() +
                                  std::chrono::seconds(20);
        for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
            if (s == INVALID_SOCKET) {
                if (attempt > 0 && !first_was_pooled) break;  // fresh dial failed once
                std::string err;
                s = ExpSocks5TcpConnect(phone8, phone_port, auth,
                                        upstream_ip_net, dns_port_net, &err);
                if (s == INVALID_SOCKET) {
                    stats->dns_up_connect_fail.fetch_add(1);
                    break;
                }
                if (attempt > 0) {
                    stats->dns_pool_redial_connected.fetch_add(1);
                    redialed = true;
                }
            }
            DWORD tmo = 1000;  // bound a single recv; the loop owns the deadline
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&tmo), sizeof(tmo));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
                       reinterpret_cast<const char*>(&tmo), sizeof(tmo));
            int fail_stage = 0;
            std::vector<uint8_t> rbuf;
            if (!ExchangeDnsTcp(s, query, rbuf, &fail_stage, dns_deadline)) {
                if (fail_stage == 1) stats->dns_up_send_fail.fetch_add(1);
                else if (fail_stage == 3) stats->dns_up_proto_fail.fetch_add(1);
                else stats->dns_up_recv_fail.fetch_add(1);
                if (attempt == 0 && first_was_pooled)
                    stats->dns_pool_reuse_fail.fetch_add(1);
                closesocket(s);
                s = INVALID_SOCKET;
                continue;  // one redial, only after a pooled-link failure
            }
            // healthy link: hand it back to the pool for reuse
            DnsPoolReturn(g_app_dns_pool.links, g_app_dns_pool.mtx, g_app_dns_pool.cap,
                          s, upstream_ip_net, dns_port_net);
            reply = std::move(rbuf);
            if (redialed) stats->dns_pool_redial_query_ok.fetch_add(1);
            ok = true;   // reply ready; the enclosing do{} injects it below
        }
        if (ok) DnsCacheStore(&g_app_dns_cache, query, reply, upstream_ip_net);
        // a non-empty reply. If every dial/retry failed, do NOT inject an
        // empty datagram - drop the query and let the app's own resolver
        // retry (it will re-send the UDP query on its normal timer).
        if (reply.empty()) break;
        // rebuild the UDP datagram: it looks like it came from the DNS
        // server straight to the app's socket
        ok = InjectUdpReply(divert, wd, reply_src_ip_net, dns_port_net,
                            app_ip_net, app_port_net, reply.data(),
                            reply.size(), if_idx, sub_if_idx, stats, log,
                            L"DNS reply");
    } while (false);
    if (ok) stats->dns_ok.fetch_add(1);
    else stats->dns_fail.fetch_add(1);
    dns_budget->fetch_sub(1);
}

// One mutually exclusive classification of a COMPLETED failed dial.
// No running check, no socket close, no logging: the caller commits the
// terminal state once, after all lifecycle checks are done (review P0).
void CountDialFailure(EngineStats& stats, ExpConnectFail reason) {
    switch (reason) {
        case ExpConnectFail::UpstreamTimeout:
            stats.fail_upstream_timeout.fetch_add(1); break;
        case ExpConnectFail::UpstreamRefused:
            stats.fail_upstream_refused.fetch_add(1); break;
        case ExpConnectFail::UpstreamUnreachable:
            stats.fail_upstream_unreachable.fetch_add(1); break;
        case ExpConnectFail::ReplyUnknown:
            stats.fail_reply_unknown.fetch_add(1); break;
        case ExpConnectFail::ReplyProtocol:
            stats.fail_reply_protocol.fetch_add(1); break;
        case ExpConnectFail::ReplyInvalidRep:
            stats.fail_reply_invalid.fetch_add(1); break;
        case ExpConnectFail::Auth:          stats.fail_auth.fetch_add(1); break;
        case ExpConnectFail::Admission:
            stats.fail_admission.fetch_add(1); break;
        case ExpConnectFail::AckTimeout:
            stats.fail_ack_timeout.fetch_add(1); break;
        case ExpConnectFail::ReplyTimeout:  stats.fail_timeout.fetch_add(1); break;
        case ExpConnectFail::ReplyEof:      stats.fail_eof.fetch_add(1); break;
        case ExpConnectFail::Protocol:      stats.fail_protocol.fetch_add(1); break;
        case ExpConnectFail::Dial:          stats.fail_dial.fetch_add(1); break;
        case ExpConnectFail::Io:            stats.fail_io.fetch_add(1); break;
        case ExpConnectFail::None:
        default:                            stats.fail_internal.fetch_add(1); break;
    }
}

// Detailed failure text is built ONLY when a log will actually emit it.
// The actual RST decision belongs to CloseOnce, not to this text.
std::wstring DialFailDetail(uint64_t flow_id, const std::string& err,
                            int dial_ms, const ExpSocks5Timing& tm,
                            uint32_t local_ip, const std::wstring& dstw) {
    return L"[exp] #" + std::to_wstring(flow_id) + L" dial failed (" +
           FromUtf8(err) + L", total " + std::to_wstring(dial_ms) +
           L"ms | tcp " + std::to_wstring(tm.tcp_ms) + L"ms / auth " +
           std::to_wstring(tm.auth_ms) + L"ms / CONNECT " +
           std::to_wstring(tm.connect_ms) + L"ms | local src " +
           IpW(local_ip) + L") -> " + dstw;
}

// decrement because Stop waits for budget==0 and only then tears down shared
void SessionFinalize(const std::shared_ptr<TcpSession>& s, TcpRegistry* reg,
                     const std::shared_ptr<EngineStats>& stats,
                     std::atomic<int>* budget) {
    if (s->finalized.exchange(true)) return;
    // free the slot BEFORE anything else: a queued handshake may be waiting
    {
        std::lock_guard<std::mutex> lk(reg->mtx);
        for (auto it = reg->live.begin(); it != reg->live.end(); ++it) {
            if (it->get() == s.get()) { reg->live.erase(it); break; }
        }
    }
    s->CloseOnce();
    stats->bytes_up.fetch_add(s->up.load());
    stats->bytes_down.fetch_add(s->down.load());
    if (budget) budget->fetch_sub(1);
}

// Loopback bridge: existing Pump threads keep their socket-based code while
// the remote leg is a logical mux flow on one authenticated session.
static bool MakeLoopbackPair(SOCKET* app_side, SOCKET* mux_side) {
    *app_side = *mux_side = INVALID_SOCKET;
    SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
            SOCKET_ERROR || listen(listener, 1) == SOCKET_ERROR) {
        closesocket(listener); return false;
    }
    int len = sizeof(addr);
    getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len);
    SOCKET a = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (a == INVALID_SOCKET) { closesocket(listener); return false; }
    if (::connect(a, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
        SOCKET_ERROR) {
        closesocket(a); closesocket(listener); return false;
    }
    SOCKET b = ::accept(listener, nullptr, nullptr);
    closesocket(listener);
    if (b == INVALID_SOCKET) { closesocket(a); return false; }
    *app_side = a; *mux_side = b;
    return true;
}

static void MuxTcpBridge(std::shared_ptr<mux::MuxFlow> flow, SOCKET leg,
                         uint64_t fid) {
    static thread_local char buf[65536];
    // v0.6.7 P0 (review 10): half-close correct. One direction finishing
    // retires ONLY that direction; the bridge lives until both end. The old
    // 30 s idle cap killed long-lived idle connections.
    bool up_done = false, down_done = false;
    while (!up_done || !down_done) {
        if (!up_done) {
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(leg, &rd);
            timeval tv{0, 100000};
            const int r = ::select(0, &rd, nullptr, nullptr, &tv);
            if (r > 0 && FD_ISSET(leg, &rd)) {
                const int n = ::recv(leg, buf, sizeof(buf), 0);
                if (n > 0) {
                    // MuxFlow::Send chunks internally (frame cap 65528), so a
                    // 65536-byte pump read can no longer fail silently.
                    if (!flow->Send(reinterpret_cast<const uint8_t*>(buf),
                                    static_cast<size_t>(n))) up_done = true;
                } else {
                    // Local app closed its write side -> propagate a FIN and
                    // keep draining downstream until the peer FIN arrives.
                    flow->SendFin();
                    up_done = true;
                }
            }
        }
        const int n = flow->Recv(reinterpret_cast<uint8_t*>(buf),
                                 sizeof(buf), up_done ? 100 : 0);
        if (n > 0) {
            int off = 0;
            bool wfail = false;
            while (off < n) {
                const int w = ::send(leg, buf + off, n - off, 0);
                if (w <= 0) { wfail = true; break; }
                off += w;
            }
            if (wfail) down_done = true;
        } else if (n == 0) {
            ::shutdown(leg, SD_SEND);  // peer FIN: half-close toward the app
            down_done = true;
        } else if (n == -1) {
            ::shutdown(leg, SD_BOTH);  // stream reset / session lost
            down_done = true;
        }
        // n == -2 (recv timeout) just paces the loop.
    }
    (void)fid;
    flow->Release();
    ::shutdown(leg, SD_BOTH);
    closesocket(leg);
}

void TcpWorker(std::shared_ptr<TcpSession> s, NatEntry entry,
               std::string phone_ip, uint16_t phone_port, ExpAuth auth,
               uint64_t flow_id,
               std::function<void(const std::wstring&)> log,
               TcpRegistry* reg, std::shared_ptr<EngineStats> stats,
               std::atomic<bool>* running,
               std::atomic<int>* budget) {
    std::wstring dstw = IpW(htonl(entry.orig_dst_ip)) + L":" +
                        std::to_wstring(entry.orig_dst_port);
    if (!running->load()) {
        stats->dial_cancel.fetch_add(1);
        WarnLog(log, L"[exp] #" + std::to_wstring(flow_id) +
            L" cancelled before dial (engine stopped) -> " + dstw, WarnCat::kConnect);
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats, budget);
        return;
    }
    // a new SYN starts a fresh flow. Failure = immediate RST to the app
    // own schedule instead of waiting out its 5s business timeout.
    auto t0 = std::chrono::steady_clock::now();
    std::string err;
    ExpSocks5Timing tm{};
    uint32_t local_ip = 0;
    SOCKET r = INVALID_SOCKET;
    ExpConnectFail reason = ExpConnectFail::None;
    // reply budget is kConnectReplyMs = 18 s (exp_socks5.cpp), above the
    // phone's 15 s upstream dial budget, so a slow-but-winnable dial is no
    // longer RST before the phone answers. A
    std::shared_ptr<mux::MuxFlow> mux_flow;
    if (running->load() && mux::g_mux_active.load() && mux::g_mux_session) {
        mux_flow = mux::g_mux_session->OpenTcp(htonl(entry.orig_dst_ip),
                                               htons(entry.orig_dst_port),
                                               &reason, &err);
        if (!mux_flow && reason == ExpConnectFail::None)
            reason = ExpConnectFail::Io;
    } else if (running->load()) {
        if (g_fast_handshake.load()) {
            r = ExpSocks5TcpConnectFast(phone_ip, phone_port, auth,
                                        htonl(entry.orig_dst_ip),
                                        htons(entry.orig_dst_port), &err, &tm,
                                        &local_ip, &reason);
        } else {
            r = ExpSocks5TcpConnect(phone_ip, phone_port, auth,
                                    htonl(entry.orig_dst_ip),
                                    htons(entry.orig_dst_port), &err, &tm,
                                    &local_ip, &reason);
        }
        // Failed-dial accounting is committed ONCE in the terminal block
        // below, after `running` is sampled a single time (v0.6.3 P0).
    } else {
        stats->dial_cancel.fetch_add(1);
        // A normal Stop is not an error: keep this in the detailed log only.
        if (g_flow_log.load())
            log(L"[exp] #" + std::to_wstring(flow_id) +
                L" cancelled during dial (engine stopped) -> " + dstw);
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats, budget);
        return;
    }
    int dial_ms = static_cast<int>(std::chrono::duration_cast<
        std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
        .count());

    // v0.6.7 P0: the verdict must consider BOTH backends. A successful
    // Mux OpenTcp leaves r == INVALID_SOCKET on purpose - it is not a dial
    // failure (v0.6.6 shipped this branch dead: every mux TCP flow was
    // misclassified and reset before any byte flowed).
    const bool opened = (mux_flow != nullptr) || (r != INVALID_SOCKET);
    if (!opened) {
        // One terminal decision: success / failure / cancel are exclusive.
        const bool cancelled = !running->load();
        if (cancelled) {
            stats->dial_cancel.fetch_add(1);
            if (g_flow_log.load())
                log(L"[exp] #" + std::to_wstring(flow_id) +
                    L" cancelled during dial (engine stopped) -> " + dstw);
        } else {
            stats->socks_fail.fetch_add(1);
            CountDialFailure(*stats, reason);
            const bool target_failure =
                reason == ExpConnectFail::UpstreamTimeout ||
                reason == ExpConnectFail::UpstreamRefused ||
                reason == ExpConnectFail::UpstreamUnreachable ||
                reason == ExpConnectFail::ReplyUnknown ||
                reason == ExpConnectFail::ReplyProtocol ||
                reason == ExpConnectFail::ReplyInvalidRep;
            // Normal mode summarizes target failures only: do not even build
            // the full detail string when no log will emit it.
            if (g_flow_log.load()) {
                log(DialFailDetail(flow_id, err, dial_ms, tm, local_ip, dstw));
            } else if (!target_failure) {
                WarnLogLazy(log, [&] {
                    return DialFailDetail(flow_id, err, dial_ms, tm, local_ip, dstw);
                }, WarnCat::kConnect);
            }
        }
        // ProxyBridge reset_close: fail FAST so the app reconnects instead of
        // waiting out its own 5 s timeout.
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats, budget);
        return;
    }
    // A Stop that ran while the dial was in flight must never see this
    // session publish afterwards (it would start a second Pump pair against
    // an already-closed client leg). Re-check under the single finalize path.
    if (!running->load()) {
        if (mux_flow) mux_flow->Release();
        else closesocket(r);
        stats->dial_cancel.fetch_add(1);  // the dial succeeded; Stop cancelled it
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats, budget);
        return;
    }
    bool published = false;
    if (mux_flow) {
        SOCKET app_side = INVALID_SOCKET, mux_side = INVALID_SOCKET;
        if (!MakeLoopbackPair(&app_side, &mux_side)) {
            mux_flow->Release();
            reason = ExpConnectFail::Io;
            stats->socks_fail.fetch_add(1);
            CountDialFailure(*stats, reason);
            s->want_reset.store(true);
            SessionFinalize(s, reg, stats, budget);
            return;
        }
        published = s->PublishRemote(app_side, running->load());
        if (published)
            std::thread(MuxTcpBridge, mux_flow, mux_side, flow_id).detach();
        else { mux_flow->Release(); closesocket(app_side); closesocket(mux_side); }
    } else {
        published = s->PublishRemote(r, running->load());
        if (!published) closesocket(r);
    }
    if (!published) {
        stats->dial_cancel.fetch_add(1);
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats, budget);
        return;
    }
    stats->socks_ok.fetch_add(1);
    if (g_flow_log.load()) {
        stats->AddDial(dial_ms);
    }
    // ProxyBridge pb_relay.c:640-649, 704-718 / Tqk NoDelay: disable Nagle,
    // enlarge buffers, CLEAR the control-plane timeouts, enable keep-alive.
    ConfigureRelaySocket(s->client.load(), true);
    if (!mux_flow) ConfigureRelaySocket(r, true);
    if (g_flow_log.load())
        log(L"[exp] #" + std::to_wstring(flow_id) + L" phone connected -> " +
            dstw + L" (CONNECT " + std::to_wstring(dial_ms) + L"ms)");
    std::thread t1(Pump, s.get(), 0);
    std::thread t2(Pump, s.get(), 1);
    t1.join();
    t2.join();
    uint64_t total_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count());
    // Close report keeps the measurable facts only (who, when, how much) —
    // no app/phone close-blame classification.
    uint64_t up = s->up.load(), down = s->down.load();
    if (g_flow_log.load())
    log(L"[exp] #" + std::to_wstring(flow_id) + L" TCP closed dst=" + dstw +
        L" CONNECT=" + std::to_wstring(dial_ms) + L"ms duration=" +
        std::to_wstring(total_ms) + L"ms up=" + HUMAN_BYTES(up) +
        L" down=" + HUMAN_BYTES(down));
    SessionFinalize(s, reg, stats, budget);
}

// -------------------------------------------------------------- UDP session
// WinDivert capture loop: the first datagram from a new source port blocked
// every other packet — TCP SYNs, DNS, other UDP flows — for as long as the
// phone took to answer (3-5s on a loaded ProxyServer), and the whole engine
// looked dead. Now MainLoop only does lookup / enqueue / count; a worker
// performs the handshake and flushes the bounded queue afterwards.
enum UdpState { kUdpInit = 0, kUdpReady = 1, kUdpFailed = 2,
                kUdpFlushing = 3 };

struct UdpPending {
    uint32_t dst_ip = 0;    // network order
    uint16_t dst_port = 0;  // network order
    std::vector<uint8_t> data;
};

struct UdpSession {
    std::atomic<int> state{kUdpInit};
    std::atomic<int> fails{0};
    // by the associate worker and read by MainLoop WITHOUT a common lock —
    // a genuine C++ data race (torn read on the 64-bit tick count on
    // 32-bit builds, and undefined behaviour per the standard). It is now
    // an atomic millisecond tick, so the two sides never need the same lock.
    std::atomic<int64_t> retry_at_ms{0};
    ExpUdpAssoc assoc;
    uint32_t app_ip = 0;     // network order
    uint16_t app_port = 0;   // network order
    uint32_t if_idx = 0;
    uint32_t sub_if_idx = 0;
    std::chrono::steady_clock::time_point last;
    // Some relays put 0.0.0.0:0 in the reply's DST header. Remember the last
    // destination we sent to (port stored in NETWORK order, exactly as the
    // SOCKS5 header carries it) so the injected reply can still carry a
    // source endpoint the application socket will accept.
    std::atomic<uint32_t> last_dst_ip{0};
    std::atomic<uint32_t> last_dst_port_net{0};
    // v0.6.6: when the mux backend is active this datagram belongs to a
    // logical context on the single authenticated session, not an ASSOCIATE.
    uint64_t mux_ctx = 0;
    // first datagrams captured while the handshake is in flight (bounded)
    std::mutex q_mtx;
    std::vector<UdpPending> pending;
};

constexpr size_t kUdpPendingMax = 8;

// treated EVERY n<=0 as fatal, so one fragmented / domain-ATYP / wrong-port
// reply ended the session's receive thread permanently. Only a genuine
// socket failure (-1) may end it; everything else skips one datagram.
enum class UdpRecvDecision { kForward, kSkip, kExit };
UdpRecvDecision ClassifyUdpRecv(int n) {
    if (n == -1) return UdpRecvDecision::kExit;
    if (n <= 0) return UdpRecvDecision::kSkip;
    return UdpRecvDecision::kForward;
}

// Shared tail of the two UDP send paths (queued flush after READY and the
// direct send): relay one datagram, then on success record the last
// destination endpoint and count it. On failure only udp_drop moves; the
// endpoint is intentionally left untouched.
static bool UdpSendAndUpdate(const std::shared_ptr<UdpSession>& sess,
                             const std::shared_ptr<EngineStats>& stats,
                             uint32_t dst_ip, uint16_t dst_port_net,
                             const uint8_t* data, int len) {
    bool sent = false;
    if (mux::g_mux_active.load() && sess->mux_ctx != 0 &&
        mux::g_mux_session) {
        sent = mux::g_mux_session->SendUdp(sess->mux_ctx, dst_ip,
                                           dst_port_net, data,
                                           static_cast<size_t>(len));
    } else {
        sent = ExpSocks5UdpSend(sess->assoc, dst_ip, dst_port_net, data, len);
    }
    if (!sent) {
        stats->udp_drop.fetch_add(1);
        return false;
    }
    sess->last_dst_ip.store(dst_ip);
    sess->last_dst_port_net.store(dst_port_net);
    stats->udp_sent.fetch_add(1);
    return true;
}

// Queue one datagram into a session's bounded pending queue (8 packets).
// Returns false and counts one drop when the cap is reached; state selection
// stays at the call site.
static bool TryQueueUdpLocked(const std::shared_ptr<UdpSession>& sess,
                              uint32_t dst_ip, uint16_t dst_port,
                              const uint8_t* data, size_t dlen,
                              const std::shared_ptr<EngineStats>& stats) {
    std::lock_guard<std::mutex> plk(sess->q_mtx);
    if (sess->pending.size() >= kUdpPendingMax) {
        stats->udp_drop.fetch_add(1);
        return false;
    }
    sess->pending.push_back(UdpPending{
        dst_ip, dst_port,
        std::vector<uint8_t>(data, data + dlen)});
    return true;
}

void UdpRecvThread(HANDLE divert, WD wd, std::shared_ptr<UdpSession> sess,
                   std::atomic<int>* udp_budget,
                   std::shared_ptr<EngineStats> stats,
                   std::function<void(const std::wstring&)> log,
                   std::atomic<bool>* alive) {
    uint8_t payload[65535];
    // v0.6.6: mux datagrams arrive on the session read thread and are queued
    // per context. The injection path is identical: rebuild as if the packet
    // came from the real target and let the app socket accept it.
    if (mux::g_mux_active.load() && sess->mux_ctx != 0 &&
        mux::g_mux_session) {
        auto ctx = mux::g_mux_session->UdpContext(sess->mux_ctx);
        while (ctx && alive && alive->load()) {
            std::vector<uint8_t> wire;
            {
                std::unique_lock<std::mutex> lk(ctx->mtx);
                if (!ctx->cv.wait_for(lk, std::chrono::milliseconds(1000),
                                      [&] { return !ctx->inbound.empty() ||
                                                   ctx->closed; })) continue;
                if (ctx->closed) break;
                wire = std::move(ctx->inbound.front());
                ctx->inbound.pop_front();
            }
            uint64_t cid = 0;
            uint32_t sip = 0;
            uint16_t sport = 0;
            std::vector<uint8_t> body;
            if (!mux::ReadDatagram(wire.data(), wire.size(), &cid, &sip,
                                   &sport, &body) || body.empty()) {
                stats->udp_reply_bad.fetch_add(1);
                continue;
            }
            if (sip == 0) sip = sess->last_dst_ip.load();
            if (sport == 0)
                sport = static_cast<uint16_t>(sess->last_dst_port_net.load());
            if (InjectUdpReply(divert, wd, sip, sport, sess->app_ip,
                               sess->app_port, body.data(), body.size(),
                               sess->if_idx, sess->sub_if_idx, stats, log,
                               L"UDP reply (mux)"))
                stats->udp_reply.fetch_add(1);
            else
                stats->udp_inject_fail.fetch_add(1);
        }
        udp_budget->fetch_sub(1);
        return;
    }
    // SO_RCVTIMEO once per recv session (a rebuild creates a fresh socket):
    // re-issuing the setsockopt on every recv iteration was pure syscall
    // overhead on the hot path.
    DWORD tmo = 1000;
    setsockopt(sess->assoc.udp, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tmo), sizeof(tmo));
    for (;;) {
        // Exits only on a REAL socket error, a dead ASSOCIATE control
        // connection, or engine shutdown — never on one bad datagram.
        // RFC 1928: closing the TCP control connection terminates the UDP
        // kept growing. Detect it and let the next datagram rebuild.
        if (!ExpSocks5UdpCtrlAlive(sess->assoc)) {
            stats->udp_assoc_dead.fetch_add(1);
            WarnLog(log, L"[exp] UDP ASSOCIATE control connection closed -> session " +
                IpW(sess->app_ip) + L":" +
                std::to_wstring(ntohs(sess->app_port)) +
                L" will be rebuilt (no silent half-duplex)");
            break;
        }
        uint32_t sip = 0;
        uint16_t sport = 0;
        int n = ExpSocks5UdpRecv(sess->assoc, &sip, &sport, payload,
                                 sizeof(payload));
        UdpRecvDecision d = ClassifyUdpRecv(n);
        if (d == UdpRecvDecision::kExit) break;  // genuine socket failure
        if (d == UdpRecvDecision::kSkip) {
            // -2 short/empty, -3 foreign IP, -4 FRAG, -5 ATYP. Skip ONE
            if (n < -1) stats->udp_reply_bad.fetch_add(1);
            continue;
        }
        // A relay may answer with 0.0.0.0:0 in the DST header. Restore the
        // endpoint we last sent to, otherwise the app drops the reply.
        if (sip == 0) sip = sess->last_dst_ip.load();
        if (sport == 0)
            sport = static_cast<uint16_t>(sess->last_dst_port_net.load());
        // Rebuild the UDP packet as if it came from the ORIGINAL destination
        // and inject inbound so the app socket accepts it. udp_reply counts
        // only successful injections so "发送 N / 回包 N" stays a real
        // UDP round-trip census.
        if (InjectUdpReply(divert, wd, sip, sport, sess->app_ip,
                           sess->app_port, payload, (size_t)n,
                           sess->if_idx, sess->sub_if_idx, stats, log,
                           L"UDP reply")) {
            // One successful injection == one reply. No second counter.
            stats->udp_reply.fetch_add(1);
        } else {
            stats->udp_inject_fail.fetch_add(1);
        }
    }
    // Hand the session back to MainLoop for a fresh ASSOCIATE. Only while
    // the engine is alive — during Stop() a rebuild would outlive the driver.
    if (alive && alive->load()) {
        // Serialized under q_mtx: close the old generation BEFORE marking
        // Failed, so a rebuild started after the state flip can never race
        // this close. MainLoop blocks on q_mtx while enqueueing and only
        // then observes the new state.
        {
            std::lock_guard<std::mutex> plk(sess->q_mtx);
            ExpSocks5UdpClose(&sess->assoc);  // sole owner during a rebuild
            sess->state.store(kUdpFailed);
        }
        sess->retry_at_ms.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count() +
            200);
    }
    // During Stop() the engine already owns the close — never close twice.
    udp_budget->fetch_sub(1);
}

// Performs the SOCKS5 UDP ASSOCIATE for one session, then flushes whatever
// arrived while the handshake was in flight. Runs on its own thread so the
// capture loop is never blocked by the phone.
void UdpAssociateWorker(std::shared_ptr<UdpSession> sess, std::string phone8,
                        uint16_t phone_port, ExpAuth auth,
                        std::function<void(const std::wstring&)> log,
                        std::shared_ptr<EngineStats> stats,
                        std::atomic<int>* udp_budget, HANDLE divert, WD wd,
                        std::atomic<bool>* stop) {
    auto t0 = std::chrono::steady_clock::now();
    std::string err;
    bool ok = false;
    if (mux::g_mux_active.load() && mux::g_mux_session) {
        uint64_t ctx = 0;
        ok = mux::g_mux_session->OpenUdp(&ctx, &err);
        if (ok) sess->mux_ctx = ctx;
    } else {
        ok = ExpSocks5UdpAssociate(phone8, phone_port, auth, &sess->assoc,
                                   &err);
    }
    int ms = static_cast<int>(std::chrono::duration_cast<
        std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
        .count());
    const bool cancelled = (stop && !stop->load());
    if (!ok || cancelled) {
        if (ok && sess->mux_ctx && mux::g_mux_session)
            mux::g_mux_session->CloseUdp(sess->mux_ctx);
        else if (ok) ExpSocks5UdpClose(&sess->assoc);
        sess->mux_ctx = 0;
        sess->state.store(kUdpFailed);
        udp_budget->fetch_sub(1);  // release the submit-time slot
        if (cancelled) {
            // Normal Stop is not a failed association: one cancel, no retry,
            // no demand for a UDP drop that never happened.
            stats->udp_cancel.fetch_add(1);
            return;
        }
        int f = sess->fails.fetch_add(1) + 1;
        int backoff_ms = (f < 4 ? 3000 : 15000);
        sess->retry_at_ms.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count() +
            backoff_ms);
        stats->udp_assoc_fail.fetch_add(1);
        if (f <= 3 || f % 20 == 0) {
            WarnLog(log, L"[exp] UDP ASSOCIATE failed #" + std::to_wstring(f) + L" (" +
                FromUtf8(err) + L", " + std::to_wstring(ms) +
                L"ms) - fail-closed drop, never direct-egress;" +
                std::to_wstring(backoff_ms) + L"ms, retrying");
        }
        stats->udp_drop.fetch_add(1);
        return;
    }
    stats->udp_assoc_ok.fetch_add(1);
    // Publish READY and take the queued datagrams in ONE critical section:
    // a packet that arrives before this point is queued and flushed in order,
    // one that arrives after sees READY and is sent directly.
    std::vector<UdpPending> q;
    {
        std::lock_guard<std::mutex> plk(sess->q_mtx);
        // FLUSHING keeps the capture thread enqueueing until the same owner
        // has drained the pre-READY queue; no new packet can overtake it.
        sess->state.store(kUdpFlushing);
        q.swap(sess->pending);
    }
    // Same-owner ordering: the handshake worker flushes the queued datagrams
    // BEFORE the recv thread exists — queued packets can never race later
    // direct sends, and the recv thread cannot close the assoc mid-flush.
    int flushed = 0;
    for (auto& p : q) {
        if (UdpSendAndUpdate(sess, stats, p.dst_ip, p.dst_port,
                             p.data.data(),
                             static_cast<int>(p.data.size()))) {
            ++flushed;
        }
    }
    {
        std::lock_guard<std::mutex> plk(sess->q_mtx);
        if (sess->state.load() == kUdpFlushing)
            sess->state.store(kUdpReady);
    }
    // The submit-time slot transfers to the recv thread, which releases it
    // exactly once on exit — no re-acquire here.
    std::thread(UdpRecvThread, divert, wd, sess, udp_budget, stats, log, stop)
        .detach();
    if (g_flow_log.load())
    log(L"[exp] UDP session ready (" + std::to_wstring(ms) + L"ms) " +
        IpW(sess->app_ip) + L":" + std::to_wstring(ntohs(sess->app_port)) +
        L" first packet forwarded " + std::to_wstring(flushed) + L"/" +
        std::to_wstring(q.size()) + L"; capture thread not blocked");
}

// still own a default route and pollute EXP's baseline. Report it READ-ONLY —
// EXP must never disable, rename or re-route the user's adapters.
std::wstring FindLegacyTunAdapter() {
    ULONG sz = 32 * 1024;
    std::vector<uint8_t> buf(sz);
    auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, first, &sz) != NO_ERROR)
        return L"";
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

bool RunNetsh(const std::wstring& args) {
    // Shared non-core executor (net_control.cpp): 8s bounded drain, the
    // process is terminated on overrun so it cannot apply its change after
    // we reported failure, and the exit code decides success.
    DWORD code = 1;
    if (!RunChild(L"netsh.exe " + args, false, 8000, nullptr, &code))
        return false;
    return code == 0;
}

// Reference: ProxyBridge Windows/src/ProxyBridge.c:1153-1215 (fw_ensure_thread).
// Redirected connections reach the local listener as INBOUND traffic on the
// app's original interface. Windows only auto-prompts for the Private profile,
// so on a Public-classified adapter (Wi-Fi Direct / VPN often are) the
// firewall silently drops the redirected SYN — the capture log looks normal
// but the app times out. Best effort, elevation required, opt-in via
// exp_policy.ini FirewallInboundAllow=1; the rule is scoped to this exe only.
bool EnsureFirewallInboundRule(std::wstring* detail) {
    BOOL elevated = FALSE;
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_ELEVATION te{};
        DWORD n = 0;
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &n))
            elevated = te.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    if (!elevated) {
        *detail = L"not elevated -> skipped (Public profile may drop inbound SYN)";
        return false;
    }
    wchar_t exe[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        *detail = L"cannot resolve exe path";
        return false;
    }
    unsigned h = 2166136261u;
    for (const wchar_t* p = exe; *p; ++p) {
        wchar_t c = *p;
        if (c >= L'A' && c <= L'Z') c += 32;
        h = (h ^ static_cast<unsigned>(c)) * 16777619u;
    }
    wchar_t name[96];
    swprintf(name, 96, L"LinkHelm-exp relay %08x", h);
    std::wstring rname(name);
    if (RunNetsh(L"advfirewall firewall show rule name=\"" + rname + L"\"")) {
        *detail = L"rule already exists";
        return true;
    }
    bool ok = RunNetsh(
        L"advfirewall firewall add rule name=\"" + rname +
        L"\" dir=in action=allow program=\"" + std::wstring(exe) +
        L"\" enable=yes profile=any description=\"LinkHelm-exp local relay "
        L"inbound allow (all profiles)\"");
    *detail = ok ? L"inbound allow rule added for all profiles" : L"add failed (check privileges/firewall service)";
    return ok;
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

    std::atomic<int> tcp_budget{0};
    std::atomic<int> dns_budget{0};
    std::atomic<int> udp_budget{0};
    std::atomic<uint64_t> next_flow{1};
    std::shared_ptr<EngineStats> stats{new EngineStats()};
    TcpRegistry tcp_reg;

    ExpPolicy policy;

    // F05: STARTING → RUNNING → FAULTED / STOPPED. "UI says 已连接" must never
    enum EngineState { kStarting = 0, kRunning = 1, kFaulted = 2, kStopped = 3 };
    std::atomic<int> state{kStarting};
    std::atomic<bool> dns_remap_logged{false};

    void SetFault(const std::wstring& why) {
        state.store(kFaulted);
        log(L"[exp] ENGINE_FAULT state=FAULTED reason=" + why +
            L"(capture thread stopped, other threads exiting)");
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
    // writes strikes; the atomic flag makes the teardown decision one-shot.
    std::atomic<int> liveness_strikes{0};
    std::atomic<bool> phone_lost_reported{false};
    // UPSTREAM probe failure: phone LAN+auth alive, egress degraded only.
    std::atomic<bool> liveness_upstream_degraded{false};

    void MainLoop();
    void AcceptLoop();
    void ExpireLoop();
    void LivenessLoop();
    void AuditTcpTakeover();
};

void ExpEngine::Impl::AcceptLoop() {
    while (running.load()) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(listener, &r);
        timeval tv{0, 300 * 1000};
        int ret = select(0, &r, nullptr, nullptr, &tv);
        if (ret == 0) continue;                 // quiet timeout — normal
        if (ret < 0) {                          // real error: do not spin
            if (!running.load() || listener == INVALID_SOCKET)
                break;                          // Stop closed the listener
            WarnLog(log, L"[exp] listener select failed (WSA " +
                std::to_wstring(WSAGetLastError()) + L"), backing off",
                WarnCat::kConnect);
            Sleep(100);
            continue;
        }
        sockaddr_in ca{};
        int cl = sizeof(ca);
        SOCKET cs = accept(listener, reinterpret_cast<sockaddr*>(&ca), &cl);
        if (cs == INVALID_SOCKET) {
            if (!running.load() || listener == INVALID_SOCKET) break;
            continue;                           // transient accept error
        }
        // Validate the NAT mapping BEFORE admission (P0): acquiring a budget
        // slot for a flow we are about to refuse would leak the slot — each
        // NAT miss must never leave a permanently occupied slot behind.
        NatKey key{ntohl(ca.sin_addr.s_addr), ntohs(ca.sin_port)};
        NatEntry entry;
        bool nat_miss = false;
        {
            std::lock_guard<std::mutex> lk(nat_mtx);
            auto it = nat.find(key);
            if (it == nat.end()) {
                nat_miss = true;
            } else {
                entry = it->second;
                entry.last = std::chrono::steady_clock::now();
            }
        }
        if (nat_miss) {
            WarnLog(log, L"[exp] no NAT entry, connection refused (forged/stale reflected flow)", WarnCat::kNat);
            closesocket(cs);
            continue;
        }
        if (!relay::TryAcquireBudget(tcp_budget, relay::kTcpSessionCap)) {
            stats->dial_reject.fetch_add(1);
            WarnLog(log, L"[exp] TCP session cap 400 reached, refusing new flow (backpressure)", WarnCat::kConnect);
            closesocket(cs);
            continue;
        }
        auto s = std::make_shared<TcpSession>();
        s->client.store(cs);
        s->flow_id = entry.flow_id;   // NAT-mapping ownership
        uint64_t flow_id = entry.flow_id;
        {
            std::lock_guard<std::mutex> lk(tcp_reg.mtx);
            tcp_reg.live.push_back(s);
        }
        std::thread(TcpWorker, s, entry, phone8, cfg.phone_port, auth,
                    flow_id, log, &tcp_reg, stats, &running,
                    &tcp_budget).detach();
    }
    // The listener has exactly ONE close owner: Stop(). Closing it here as
    // well would double-close the handle value, which Windows may already
    // have reissued to an unrelated socket.
}

//
// The engine's own "未代理泄漏 0" is self-referential: it only counts packets
// WinDivert actually handed us. A packet that never matched the capture
// filter is invisible to EVERY internal counter, so leak==0 cannot prove
// "everything was proxied" — it merely proves "we handled what we saw".
// This audit reads a different data source (the OS TCP table) and matches
// every established public connection against our NAT table. Anything
// unmatched is a REAL unproxied egress and the physical cause of "IP 跳动".
void ExpEngine::Impl::AuditTcpTakeover() {
    ULONG sz = 0;
    if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) !=
            ERROR_INSUFFICIENT_BUFFER ||
        sz == 0)
        return;
    std::vector<uint8_t> buf(sz);
    auto* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    if (GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return;
    const DWORD self = GetCurrentProcessId();
    uint64_t total = 0, managed = 0, unmanaged = 0;
    // Mode 0 relays everyone: the process classification would never be
    // consumed, so skip the name query entirely on the default path.
    const bool classify = policy.relay_mode != 0;
    const bool want_detail = g_flow_log.load();
    std::wstring detail;
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID& r = tbl->table[i];
        if (r.dwState != MIB_TCP_STATE_ESTAB) continue;
        if (r.dwOwningPid == self) continue;   // our own relay/control sockets
        // NOT leaks. Under mode 1 (default) these are the NON-listed processes;
        // under legacy mode 2 they are the listed ones. Exclude them from the
        // audit so "unmanaged (expected 0)" stays meaningful.
        if (classify) {
            bool listed = anticheat::IsDirectProcess(r.dwOwningPid);
            bool native_direct = (policy.relay_mode == 1) ? !listed : listed;
            if (native_direct) continue;
        }
        uint32_t remote_net = static_cast<uint32_t>(r.dwRemoteAddr);
        if (IsBypassDst(remote_net)) continue;  // LAN / multicast / loopback
        ++total;
        NatKey key{ntohl(remote_net),
                   ntohs(static_cast<uint16_t>(r.dwLocalPort))};
        bool found = false;
        {
            std::lock_guard<std::mutex> lk(nat_mtx);
            found = nat.find(key) != nat.end();
        }
        if (found) { ++managed; continue; }
        ++unmanaged;
        if (want_detail && unmanaged <= 3) {
            in_addr a;
            a.s_addr = remote_net;
            char ip[32] = "";
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            detail += L" " + FromUtf8(ip) + L":" +
                std::to_wstring(ntohs(static_cast<uint16_t>(r.dwRemotePort))) +
                L"(pid " + std::to_wstring(r.dwOwningPid) + L")";
        }
    }
    stats->audit_total.store(total);
    stats->audit_managed.store(managed);
    stats->audit_unmanaged.store(unmanaged);
    if (!want_detail) return;
    std::wstring line = L"[exp] takeover audit: local public TCP established " +
        std::to_wstring(total) + L" flows | via engine " +
        std::to_wstring(managed) + L" flows | ";
    if (unmanaged > 0)
        log(line + L"unmanaged " + std::to_wstring(unmanaged) +
            L" flows -> direct egress, IP differs from phone: " + detail);
    else
        log(line + L"all via engine (unmanaged 0)");
}

void ExpEngine::Impl::ExpireLoop() {
    int ticks = 0;
    while (running.load()) {
        for (int i = 0; i < 10 && running.load(); ++i)
            Sleep(100);
        if (!running.load()) break;
        ++ticks;
        auto now = std::chrono::steady_clock::now();
        // mappings must never be erased by the idle clock: ProxyBridge
        // pb_conntrack keeps a conntrack entry for the lifetime of the
        // CONNECTION it backs, not for "30 seconds without packets".
        // live browser keep-alive connections: the audit reported
        // "未代理 5-7" with EXACTLY the targets of the 91-second proxied
        // flows, 87 packets were dropped fail-closed (their sockets stayed
        // ESTABLISHED but the next request found no mapping), and the
        // browser then killed the hung connections ("应用侧先关闭" — the
        // intermittent-connectivity symptom).
        std::set<uint64_t> live_flows;
        {
            std::lock_guard<std::mutex> lk(tcp_reg.mtx);
            for (auto& sp : tcp_reg.live)
                live_flows.insert(sp->flow_id);
        }
        {
            std::lock_guard<std::mutex> lk(nat_mtx);
            for (auto it = nat.begin(); it != nat.end();) {
                // ProxyBridge cleanup_worker: a mapping whose flow is gone
                // must not survive until the ephemeral port is recycled.
                // `last` is refreshed by EVERY packet of a live flow, so 30s
                // of silence is safe for mappings WITHOUT a live session.
                // FIN-marked entries retire after 5s (ProxyBridge
                // connection_fin) — but only once their session is gone too.
                auto age = std::chrono::duration_cast<std::chrono::seconds>(
                    now - it->second.last).count();
                bool retired = it->second.retire_at !=
                    std::chrono::steady_clock::time_point::max() &&
                    now >= it->second.retire_at;
                if ((age > 30 || retired) &&
                        !live_flows.count(it->second.flow_id))
                    it = nat.erase(it);
                else
                    ++it;
            }
        }
        std::vector<std::shared_ptr<UdpSession>> dead;
        {
            std::lock_guard<std::mutex> lk(udp_mtx);
            for (auto it = udp.begin(); it != udp.end();) {
                auto age = std::chrono::duration_cast<std::chrono::seconds>(
                    now - it->second->last).count();
                if (age > 120) { dead.push_back(it->second);
                                 it = udp.erase(it); }
                else ++it;
            }
        }
        for (auto& s : dead) {
            // Only a READY association owns live sockets; an INIT one may
            // still be inside ExpSocks5UdpAssociate on its own worker.
            if (s->state.load() == kUdpReady) ExpSocks5UdpClose(&s->assoc);
        }
        // plan §5.3: aggregate session-closure evidence every ~10s
        if (ticks % g_stats_interval_s.load() == 0) {
            AuditTcpTakeover();   // independent, OS-table-based proof
            const wchar_t* st = StateName(state.load());
            // One prefix for both log modes; detailed mode only appends fields.
            // v0.6.3: a target verdict is not a reply/protocol error.
            // `upstream_fail` survives only in detailed mode for reconcil-
            // iation with older logs; it is not a link-health verdict.
            // v0.6.4: load every leaf ONCE, derive all totals locally. No
            // mixed counters inside a single stats line; no duplicate store.
            const uint64_t up_timeout = stats->fail_upstream_timeout.load();
            const uint64_t up_refused = stats->fail_upstream_refused.load();
            const uint64_t up_unreach = stats->fail_upstream_unreachable.load();
            const uint64_t reply_unknown = stats->fail_reply_unknown.load();
            const uint64_t reply_protocol = stats->fail_reply_protocol.load();
            const uint64_t reply_invalid = stats->fail_reply_invalid.load();
            const uint64_t proxy_auth = stats->fail_auth.load();
            const uint64_t proxy_timeout = stats->fail_timeout.load();
            const uint64_t proxy_eof = stats->fail_eof.load();
            const uint64_t proxy_protocol = stats->fail_protocol.load();
            const uint64_t proxy_io = stats->fail_io.load();
            const uint64_t proxy_dial = stats->fail_dial.load();
            const uint64_t proxy_internal = stats->fail_internal.load();
            const uint64_t target_fail = up_timeout + up_refused + up_unreach;
            const uint64_t reply_other =
                reply_unknown + reply_protocol + reply_invalid;
            const uint64_t upstream_fail = target_fail + reply_other;  // derived
            const uint64_t proxy_admission = stats->fail_admission.load();
            const uint64_t proxy_ack = stats->fail_ack_timeout.load();
            const uint64_t proxy_error =
                proxy_auth + proxy_timeout + proxy_eof + proxy_protocol +
                proxy_io + proxy_dial + proxy_internal +
                proxy_admission + proxy_ack;
            std::wstring line = L"[exp] stats[" + std::wstring(st) +
                L"]: TCP slots=" + std::to_wstring(tcp_budget.load()) +
                L" | connected=" + std::to_wstring(stats->socks_ok.load()) +
                L" | target_fail=" + std::to_wstring(target_fail) +
                L" | reply_other=" + std::to_wstring(reply_other) +
                L" | cancelled=" + std::to_wstring(stats->dial_cancel.load()) +
                L" | proxy_error=" + std::to_wstring(proxy_error) +
                L" | admission_reject=" +
                std::to_wstring(stats->dial_reject.load() + proxy_admission) +
                L" | DNS ok=" + std::to_wstring(stats->dns_ok.load()) +
                L" fail=" + std::to_wstring(stats->dns_fail.load());
            if (!g_flow_log.load()) {
                static const StatField kBrief[] = {
                    {L" | UDP ready ", &EngineStats::udp_assoc_ok},
                    {L" fail ", &EngineStats::udp_assoc_fail},
                    {L" | leak ", &EngineStats::leak},
                    {L" orphan-drop ", &EngineStats::nat_orphan_drop},
                };
                log(AppendFields(std::move(line), *stats, kBrief,
                                 std::size(kBrief)));
            } else {
                // Handshake percentiles are detailed-only: do not copy/sort
                // the 512-sample window on every normal stats tick.
                int p50 = 0, p95 = 0, cmax = 0;
                {
                    std::vector<int> v = stats->CopyDial();
                    if (!v.empty()) {
                        std::sort(v.begin(), v.end());
                        p50 = v[v.size() / 2];
                        p95 = v[(v.size() * 95) / 100];
                        cmax = v.back();
                    }
                }
                line += L" | reasons: up-timeout=" + std::to_wstring(up_timeout) +
                    L" up-refused=" + std::to_wstring(up_refused) +
                    L" up-unreachable=" + std::to_wstring(up_unreach) +
                    L" reply-other=" + std::to_wstring(reply_other) +
                    L" reply-unknown=" + std::to_wstring(reply_unknown) +
                    L" reply-protocol=" + std::to_wstring(reply_protocol) +
                    L" reply-invalid=" + std::to_wstring(reply_invalid) +
                    L" auth=" + std::to_wstring(proxy_auth) +
                    L" mux-admission=" + std::to_wstring(proxy_admission) +
                    L" mux-ack-timeout=" + std::to_wstring(proxy_ack) +
                    L" timeout=" + std::to_wstring(proxy_timeout) +
                    L" eof=" + std::to_wstring(proxy_eof) +
                    L" protocol=" + std::to_wstring(proxy_protocol) +
                    L" io=" + std::to_wstring(proxy_io) +
                    L" dial=" + std::to_wstring(proxy_dial) +
                    L" internal=" + std::to_wstring(proxy_internal) +
                    L" | dial p50=" + std::to_wstring(p50) +
                    L"ms p95=" + std::to_wstring(p95) +
                    L"ms | legacy upstream_fail=" +
                    std::to_wstring(upstream_fail) +
                    L" socks-fail=" + std::to_wstring(stats->socks_fail.load());
                static const StatField kV1[] = {
                    {L" | captured ", &EngineStats::recv_ok},
                    {L" recv-err ", &EngineStats::recv_err},
                    {L" | inject ok ", &EngineStats::inject_ok},
                    {L" fail ", &EngineStats::inject_fail},
                    {L" | UDP ready ", &EngineStats::udp_assoc_ok},
                    {L" handshake-fail ", &EngineStats::udp_assoc_fail},
                    {L" sent ", &EngineStats::udp_sent},
                    {L" replies ", &EngineStats::udp_reply},
                    {L" dropped ", &EngineStats::udp_drop},
                    {L" malformed-skip ", &EngineStats::udp_reply_bad},
                    {L" ctrl dead ", &EngineStats::udp_assoc_dead},
                    {L" | UDP443 proxied ", &EngineStats::udp443_seen},
                    {L" | NAT collision ", &EngineStats::nat_collision},
                    {L" | DNS pool reuse fail ", &EngineStats::dns_pool_reuse_fail},
                    {L" redial connected ", &EngineStats::dns_pool_redial_connected},
                    {L" redial query ok ", &EngineStats::dns_pool_redial_query_ok},
                    {L" cache hit ", &EngineStats::dns_cache_hit},
                    {L" admit-reject ", &EngineStats::dns_admit_reject},
                    {L" | DNS upstream unreachable ", &EngineStats::dns_up_connect_fail},
                    {L" send-fail ", &EngineStats::dns_up_send_fail},
                    {L" recv-fail ", &EngineStats::dns_up_recv_fail},
                    {L" proto-fail ", &EngineStats::dns_up_proto_fail},
                    {L" | IPv6 blocked ", &EngineStats::ipv6_drop},
                    {L" | UDP captured ", &EngineStats::udp_capture},
                    {L" LAN ", &EngineStats::udp_lan_pass},
                    {L" proxied ", &EngineStats::udp_proxy},
                };
                static const StatField kV2[] = {
                    {L" | UDP inject fail ", &EngineStats::udp_inject_fail},
                    {L" | SYN reset ", &EngineStats::nat_syn_reset},
                    {L" SYN retransmit ", &EngineStats::nat_syn_retransmit},
                    {L" FIN/RST retired ", &EngineStats::nat_fin_retire},
                    {L" orphan-drop ", &EngineStats::nat_orphan_drop},
                    {L" proxy endpoint bypass ", &EngineStats::endpoint_bypass},
                    {L" | blocked ", &EngineStats::blocked},
                    {L" | anti-cheat direct ", &EngineStats::anticheat_direct_flows},
                    {L" flows/", &EngineStats::anticheat_direct_packets},
                    {L" | leak ", &EngineStats::leak},
                    {L" (expected 0) | takeover audit via engine ",
                        &EngineStats::audit_managed},
                    {L"/", &EngineStats::audit_total},
                    {L" unmanaged ", &EngineStats::audit_unmanaged},
                };
                line += L" | tx" + HUMAN_BYTES(stats->bytes_up.load()) +
                        L" rx" + HUMAN_BYTES(stats->bytes_down.load());
                line = AppendFields(std::move(line), *stats, kV1,
                                    std::size(kV1));
                line += L" | dial max " + std::to_wstring(cmax) + L"ms";
                log(AppendFields(std::move(line), *stats, kV2,
                                 std::size(kV2)) + L"(expected 0)");
            }
        }
    }
}

//
// The PC has NO second Internet egress — everything rides the phone. When the
// phone app is killed, the phone walks out of range, or its cellular uplink
// drops, WinDivert keeps capturing outbound packets and the SOCKS5 CONNECTs
// just fail, so the UI stubbornly reads "connected" while nothing gets
// through and app-closed/CONNECT_REPLY_MISSING flood the log.
//
// This watchdog runs on its OWN thread and probes the full phone -> public
// DNS path regardless of how many TCP flows are active (so it also works when
// tcp=0, idle). After `probe_strikes` consecutive failures it tears the engine
// down itself: stop capture, fault the state, and emit a dedicated status
// token the UI uses to reset to "not connected" WITHOUT auto-reconnecting.
// A single success resets the strike counter (a transient wobble is tolerated).
void ExpEngine::Impl::LivenessLoop() {
    // Give the data plane a moment to come up before the first probe.
    for (int i = 0; i < 20 && running.load(); ++i) Sleep(100);
    while (running.load()) {
        std::string perr;
        LivenessStage stage = LivenessStage::Ok;
        bool ok = ExpSocks5Liveness(phone8,
                                    static_cast<uint16_t>(phone_port_h), auth,
                                    &perr, &stage);
        if (ok) {
            if (liveness_strikes.exchange(0) > 0)
                log(L"[exp] phone liveness RECOVERED (probe ok)");
            if (liveness_upstream_degraded.exchange(false))
                log(L"[exp] upstream degraded CLEARED (egress probe ok)");
        } else if (stage == LivenessStage::Upstream) {
            // Phone is reachable and authenticates fine on the LAN; only the
            // public-resolver CONNECT failed. That is an upstream degradation
            // (weak cellular, target outage), NOT phone loss — never count it
            // as a strike (report section 7.2). Rate-limited one-shot log.
            // LAN+auth both passed, so earlier LAN strikes were a
            // transient, not a persistent loss: clear them (report 06:
            // "LAN+auth success clears the LAN strike count").
            if (liveness_strikes.exchange(0) > 0)
                log(L"[exp] phone liveness RECOVERED (LAN+auth ok)");
            if (liveness_upstream_degraded.exchange(true) == false)
                log(L"[exp] phone alive (LAN+auth ok) - upstream degraded: " +
                    FromUtf8(perr));
        } else {
            // Lan or Auth: the phone link itself failed. Both count as
            // strikes; the log names the stage so triage is direct.
            int strikes = liveness_strikes.fetch_add(1) + 1;
            const wchar_t* stage_tag =
                (stage == LivenessStage::Auth) ? L"AUTH_FAIL" : L"LAN_DIAL_FAIL";
            log(L"[exp] phone liveness probe failed " +
                std::to_wstring(strikes) + L"/" +
                std::to_wstring(policy.probe_strikes) +
                L" [" + stage_tag + L"]: " + FromUtf8(perr));
            if (strikes >= policy.probe_strikes &&
                !phone_lost_reported.exchange(true)) {
                // Tear down from inside the engine. Stop() (called later by
                // the UI) is idempotent and will join us; we must NOT call it
                // here or we would join our own thread. Close divert so the
                // blocked MainLoop recv returns and all loops wind down.
                log(L"[exp] PHONE LOST - auto-disconnect (no auto-reconnect)");
                SetFault(L"phone unreachable (app closed / out of range / no signal)");
                status(L"PHONE_LOST_AUTO_DISCONNECT");
                running.store(false);
                if (divert != INVALID_HANDLE_VALUE) {
                    wd.close(divert);
                    divert = INVALID_HANDLE_VALUE;
                }
                break;
            }
        }
        // Interruptible sleep in 1 s slices so Stop() is always prompt.
        for (int s = 0; s < policy.probe_interval_s && running.load(); ++s)
            Sleep(1000);
    }
}

void ExpEngine::Impl::MainLoop() {
    constexpr UINT kBuf = 65535 + 40;
    std::vector<uint8_t> pkt(kBuf);
    WINDIVERT_ADDRESS addr{};
    UINT len = 0;
    while (running.load()) {
        if (!wd.recv(divert, pkt.data(), kBuf, &len, &addr)) {
            DWORD e = GetLastError();
            stats->recv_err.fetch_add(1);
            if (running.load()) {
                running.store(false);
                SetFault(L"WinDivert capture stopped (err=" +
                         std::to_wstring((unsigned long long)e) +
                         L") - data plane no longer forwarding");
            }
            break;
        }
        stats->recv_ok.fetch_add(1);
        // Defence in depth: an injected packet that somehow still reaches
        // this handle must be released EXACTLY ONCE and never re-processed
        // (otherwise a LAN-bypass reinjection loops forever). Reinjecting
        // here with the same address lets it continue up the stack; the
        // !impostor filter branch above normally prevents this entirely.
        if (addr.Impostor) {
                    UINT sent = 0;
            BOOL ok = wd.send(divert, pkt.data(), len, &sent, &addr);
            if (ok && sent == len) stats->inject_ok.fetch_add(1);
            else stats->inject_fail.fetch_add(1);
            continue;
        }
        WINDIVERT_IPHDR* iph = nullptr;
        WINDIVERT_IPV6HDR* ip6 = nullptr;
        WINDIVERT_TCPHDR* tcph = nullptr;
        WINDIVERT_UDPHDR* udph = nullptr;
        UINT8 proto = 0;
        PVOID data = nullptr;
        UINT dlen = 0;
        PVOID next = nullptr;
        UINT nlen = 0;
        wd.parse(pkt.data(), len, &iph, &ip6, &proto, nullptr, nullptr,
                 &tcph, &udph, &data, &dlen, &next, &nlen);
        if (!iph) {
            // filter was "ip", so EVERY IPv6 packet bypassed the engine and
            // went out natively — that is the egress-IP flap. The phone's
            // SOCKS5 only speaks ATYP=IPv4, so keep LAN-scope IPv6 and drop
            // global IPv6 to force a clean IPv4 fallback (AAAA is also
            // suppressed in the local DNS proxy).
            if (!ip6 || !addr.Outbound || IsIpv6Local(ip6->DstAddr)) {
                WdInject(divert, wd, pkt.data(), len, &addr, L"IPv6 local pass", 0,
                         stats, log);
                continue;
            }
            if (policy.ipv6_allow) {
                // Explicit opt-in compatibility test ONLY. The phone's SOCKS5
                // speaks ATYP=IPv4, so this is a DIRECT pass-through and will
                // show up as an unproxied egress — that is the experiment.
                WdInject(divert, wd, pkt.data(), len, &addr,
                         L"IPv6 policy pass (test)", 0, stats, log);
                continue;
            }
            stats->ipv6_drop.fetch_add(1);
            continue;  // fail-closed: never leak
        }
        uint32_t dst_ip = iph->DstAddr;          // network order
        uint16_t sport = tcph ? tcph->SrcPort : (udph ? udph->SrcPort : 0);
        uint16_t dport = tcph ? tcph->DstPort : (udph ? udph->DstPort : 0);
        if (udph) stats->udp_capture.fetch_add(1);

        // DNS is handled by its own branch below and MUST stay on the A route
        // (SOCKS5 TCP DNS) regardless of process — the phone is a proxy, not a
        // resolver, so native-route DNS would fail. Never B-route UDP:53.
        //
        // — LOL client, browser, ACE/Guard/Vanguard — falls through to the
        // WinDivert local-reflection -> phone SOCKS5 route below. Equal
        // treatment is the point: no process gets a distinguishable path,
        // which is the lowest-fingerprint option for anti-cheat.
        //
        // The B route (verbatim native reinjection) is OFF by default because
        // it has NO Internet on this host. Modes 1/2 are kept ONLY as explicit
        // opt-in for a machine that really has a native default route.
        bool is_dns = (udph && ntohs(dport) == 53);
        if (addr.Outbound && (tcph || udph) && !is_dns &&
            policy.relay_mode != 0) {
            std::wstring hit_name;
            bool listed = IsListedProcess(tcph != nullptr, iph->SrcAddr,
                                          sport, dst_ip, dport, &hit_name);
            // mode 1 (opt-in): listed -> A (SOCKS5 relay), others -> B (native)
            // mode 2 (legacy):  listed -> B (native),    others -> A (SOCKS5)
            bool go_native = (policy.relay_mode == 1) ? !listed : listed;
            if (go_native) {
                stats->anticheat_direct_packets.fetch_add(1);
                WarnLog(log, L"[exp] NATIVE DIRECT " + hit_name +
                    L" -> " + IpW(dst_ip) + L":" +
                    std::to_wstring(ntohs(dport)) +
                    L" (" + (tcph ? L"TCP" : L"UDP") +
                    L") bypassing SOCKS5, native route (opt-in mode "
                    + std::to_wstring(policy.relay_mode) + L")");
                stats->anticheat_direct_flows.fetch_add(1);
                WdInject(divert, wd, pkt.data(), len, &addr,
                         L"native direct (opt-in)", 0, stats, log);
                continue;
            }
            if (listed && !hit_name.empty())
                WarnLog(log, L"[exp] RELAY " + hit_name +
                    L" via SOCKS5 (opt-in redirect back to A route)");
        }

        // ---- DNS (UDP:53) BEFORE the underlay exclusion ----
        // "phone endpoint bypass" test, so a query addressed to the phone's
        // own DHCP-offered resolver (192.168.49.1:53) was classified as
        // underlay traffic and released verbatim — it never reached the DNS
        // relay. Combined with the filter excluding the phone IP, the
        // "WinDivert intercepts DNS" fallback was unreachable by
        // construction and the Wi-Fi "Internet" icon (NCSI) flickered.
        // DNS is now handled BEFORE any underlay decision, and the filter
        // lets UDP/53 to the phone through (BuildCaptureFilter).
        if (udph && ntohs(dport) == 53 && data && dlen > 0) {
            stats->udp_proxy.fetch_add(1);  // relayed over SOCKS5 TCP DNS
            // vector is copied into the thread — the packet buffer itself
            // must never be referenced after MainLoop moves on
            std::vector<uint8_t> q(static_cast<const uint8_t*>(data),
                                   static_cast<const uint8_t*>(data) + dlen);
            // the (now default-disabled) loopback proxy did. Without this,
            // browsers get real AAAA answers for IPv6 we then block, causing
            // Happy-Eyeballs stalls. Answer NOERROR/0 locally, no phone hop.
            if (g_aaaa_suppress.load() &&
                IsAaaaOnlyQuery(q.data(), q.size())) {
                std::vector<uint8_t> r = MakeEmptyDnsReply(q.data(), q.size());
                if (!r.empty() &&
                    InjectUdpReply(divert, wd, dst_ip, dport, iph->SrcAddr,
                                   sport, r.data(), r.size(),
                                   addr.Network.IfIdx, addr.Network.SubIfIdx,
                                   stats, log, L"AAAA suppress")) {
                    stats->dns_ok.fetch_add(1);
                    continue;
                }
            }
            // to its own :53 and never answers. Send the query to a public
            // resolver instead, but keep the original address as the reply
            uint32_t up = PickDnsUpstream(dst_ip, phone_net);
            if (up != dst_ip && !dns_remap_logged.exchange(true)) {
                WarnLog(log, L"[exp] DNS upstream redirect: " + IpW(dst_ip) +
                    L":53 is phone/private, using " + IpW(up) + L":53 (reply still sourced from " +
                    IpW(dst_ip) + L" as source)");
            }
            // Fast path: a fresh cache hit is answered right here in the
            // capture thread — no worker thread, no phone round trip.
            {
                std::vector<uint8_t> creply;
                if (DnsCacheLookup(&g_app_dns_cache, q, &creply, up) &&
                    !creply.empty()) {
                    if (InjectUdpReply(divert, wd, dst_ip, dport, iph->SrcAddr,
                                       sport, creply.data(), creply.size(),
                                       addr.Network.IfIdx, addr.Network.SubIfIdx,
                                       stats, log, L"DNS reply")) {
                        stats->dns_cache_hit.fetch_add(1);
                        stats->dns_ok.fetch_add(1);
                    } else {
                        stats->dns_fail.fetch_add(1);
                    }
                    continue;
                }
            }
            // Bounded admission: the slot is taken BEFORE the worker exists
            // and released on the worker's single exit path. At the cap the
            // phone link is saturated — answer SERVFAIL (explainable) instead
            // of queueing unboundedly; the app's resolver retries on its own.
            if (!relay::TryAcquireBudget(dns_budget, relay::kDnsWorkerCap)) {
                std::vector<uint8_t> r = MakeDnsErrorResponse(q.data(), q.size(), 2);
                if (!r.empty())
                    InjectUdpReply(divert, wd, dst_ip, dport, iph->SrcAddr,
                                   sport, r.data(), r.size(),
                                   addr.Network.IfIdx, addr.Network.SubIfIdx,
                                   stats, log, L"DNS servfail");
                stats->dns_admit_reject.fetch_add(1);
                continue;
            }
            std::atomic<int>* db = &dns_budget;
            auto st = stats;
            auto logfn = log;
            std::string ph = phone8;
            uint16_t pp = cfg.phone_port;
            ExpAuth au = auth;
            std::thread(DnsWorker, divert, wd, ph, pp, au, st, logfn,
                        std::move(q), up, dst_ip, dport, iph->SrcAddr,
                        sport, addr.Network.IfIdx, addr.Network.SubIfIdx, db)
                .detach();
            continue;  // captured packet consumed; reply is synthesized
        }

        // The underlay exclusion must therefore be an ENDPOINT match:
        bool socks_ctrl = (dst_ip == phone_net && tcph &&
                           ntohs(dport) == cfg.phone_port);
        bool socks_ctrl_rev = (iph->SrcAddr == phone_net && tcph &&
                               ntohs(sport) == cfg.phone_port);
        bool socks_udp = false;
        if (udph) {
            // The UDP relay endpoint is discovered per session (BND.ADDR /
            // BND.PORT). Match it exactly; when the phone answered
            // BND.ADDR=0.0.0.0 the relay lives on the phone IP itself.
            std::lock_guard<std::mutex> lk(udp_mtx);
            for (auto& kv : udp) {
                const ExpUdpAssoc& a = kv.second->assoc;
                if (a.udp == INVALID_SOCKET) continue;
                if (dst_ip == a.relay_ip &&
                    ntohs(dport) == ntohs(a.relay_port)) {
                    socks_udp = true;
                    break;
                }
            }
            // Fallback for the (rare) case where the session table is empty
            // but the phone's own UDP port is the destination: only when the
            // IP matches the phone too.
            if (!socks_udp && dst_ip == phone_net &&
                ntohs(dport) == cfg.phone_port)
                socks_udp = true;
        }
        if (socks_ctrl || socks_ctrl_rev || socks_udp) {
            stats->endpoint_bypass.fetch_add(1);
            WdInject(divert, wd, pkt.data(), len, &addr, L"proxy endpoint bypass", 0,
                     stats, log);
            continue;
        }

        // ---- listener return path (loopback, SrcPort == local_port) ----
        if (tcph && ntohs(sport) == local_port) {
            NatKey key{ntohl(dst_ip), ntohs(dport)};
            NatEntry entry;
            {
                std::lock_guard<std::mutex> lk(nat_mtx);
                auto it = nat.find(key);
                if (it == nat.end()) {
                    // Fail-closed: a reflected packet whose mapping is gone
                    // must never be reinjected unproxied. TCP retransmits recover.
                    uint64_t n = stats->nat_orphan_drop.fetch_add(1) + 1;
                    if (n <= 3)
                        WarnLog(log, L"[exp] orphan reflected packet dropped (mapping gone)" +
                            IpW(dst_ip) + L":" +
                            std::to_wstring(ntohs(dport)));
                    continue;
                }
                it->second.last = std::chrono::steady_clock::now();
                entry = it->second;
            }
            // Pin the reply's destination to the app address captured on the
            // first SYN. Previously this used iph->SrcAddr — whatever source
            // INADDR_ANY picked for the listener's reply. With two default
            // routes that address drifts between 192.168.49.74 and 10.0.0.2,
            // so the app got a SYN-ACK addressed to the wrong local IP and
            // immediately reset the connection ("IP 跳动").
            tcph->SrcPort = htons(entry.orig_dst_port);
            iph->DstAddr = entry.app_ip;             // pinned
            iph->SrcAddr = htonl(entry.orig_dst_ip);  // pretend orig server
            addr.Outbound = FALSE;
            addr.Loopback = FALSE;
            addr.Network.IfIdx = entry.if_idx;
            addr.Network.SubIfIdx = entry.sub_if_idx;
            wd.checksums(pkt.data(), len, &addr, 0);
            WdInject(divert, wd, pkt.data(), len, &addr, L"loopback reflection", 0, stats,
                     log);
            continue;
        }

        // ---- policy: never capture LAN/multicast/broadcast ----
        if (IsBypassDst(dst_ip)) {
            if (udph) stats->udp_lan_pass.fetch_add(1);
            WdInject(divert, wd, pkt.data(), len, &addr, L"LAN pass", 0, stats,
                     log);
            continue;
        }

        if (tcph) {
            NatKey key{ntohl(dst_ip), ntohs(sport)};
            bool have = false;
            bool collision = false;
            NatEntry entry;
            bool syn = tcph->Syn && !tcph->Ack;
            bool fin_or_rst = tcph->Fin || tcph->Rst;
            auto nat_now = std::chrono::steady_clock::now();
            {
                std::lock_guard<std::mutex> lk(nat_mtx);
                auto it = nat.find(key);
                if (syn && it != nat.end()) {
                    // mapping on EVERY fresh SYN. A TCP SYN RETRANSMIT also
                    // satisfies "syn && !ack", so a retransmission could
                    // replace the flow_id and the mapping generation while
                    // the reflected connection was still being set up.
                    //
                    // The TCP initial sequence number tells the two apart:
                    //   * same ISN  -> the SAME connection retransmitting
                    //     -> KEEP the mapping, refresh the observation time
                    //   * different ISN -> a NEW connection that reused the
                    //     ephemeral port -> replace the mapping (the old one
                    //     belongs to a dead flow; splicing them would mix
                    //     two destinations).
                    uint32_t isn = ntohl(tcph->SeqNum);
                    if (it->second.isn == isn && !it->second.retired) {
                        stats->nat_syn_retransmit.fetch_add(1);
                        it->second.last = nat_now;
                    } else {
                        nat.erase(it);
                        stats->nat_syn_reset.fetch_add(1);
                        it = nat.end();
                    }
                }
                if (it != nat.end()) {
                    // A non-SYN packet may only reuse a mapping that belongs
                    // to the SAME flow (local address + destination port).
                    // Otherwise two TCP flows would be spliced together.
                    bool clash = NatEntryClashes(it->second, iph->SrcAddr,
                                                 ntohs(dport));
                    it->second.last = nat_now;
                    entry = it->second;
                    if (!clash) {
                        have = true;
                        if (fin_or_rst) {
                            // ProxyBridge :856-871 remove_connection (RST)
                            // / connection_fin (FIN). Copy the entry first:
                            // THIS packet still has to be reflected.
                            stats->nat_fin_retire.fetch_add(1);
                            if (tcph->Rst) {
                                it->second.retired = true;
                                nat.erase(it);
                            } else {
                                it->second.retire_at = nat_now +
                                 std::chrono::seconds(5);
                                it->second.retired = true;
                            }
                        }
                    } else {
                        collision = true;
                    }
                }
            }
            if (collision) {
                uint64_t n = stats->nat_collision.fetch_add(1) + 1;
                if (n <= 3)
                    WarnLog(log, L"[exp] NAT key collision: reuse refused local=" +
                        IpW(iph->SrcAddr) + L":" +
                        std::to_wstring(ntohs(sport)) + L" -> dst=" +
                        IpW(dst_ip) + L":" +
                        std::to_wstring(ntohs(dport)) +
                        L"; existing mapping dst=" + IpW(htonl(entry.orig_dst_ip)) +
                        L":" + std::to_wstring(entry.orig_dst_port) +
                        L" local=" + IpW(entry.app_ip) +
                        L"(full 5-tuple mismatch), packet dropped");
                stats->blocked.fetch_add(1);
                continue;
            }
            if (!have && !syn) {
                // An already-established flow whose SYN we never saw CANNOT
                stats->blocked.fetch_add(1);
                continue;
            }
            if (!have) {
                entry.orig_dst_ip = ntohl(dst_ip);
                entry.orig_dst_port = ntohs(dport);
                entry.app_ip = iph->SrcAddr;
                entry.if_idx = addr.Network.IfIdx;
                entry.sub_if_idx = addr.Network.SubIfIdx;
                entry.flow_id = next_flow.fetch_add(1);
                entry.last = nat_now;
                entry.isn = ntohl(tcph->SeqNum);   // §07: remember the ISN
                entry.retire_at = std::chrono::steady_clock::time_point::max();
                uint64_t flow_id = entry.flow_id;
                {
                    std::lock_guard<std::mutex> lk(nat_mtx);
                    nat[key] = entry;
                }
                if (g_flow_log.load())
                log(L"[exp] #" + std::to_wstring(flow_id) + L" TCP captured " +
                    IpW(iph->SrcAddr) + L":" +
                    std::to_wstring(ntohs(sport)) + L" -> " +
                    IpW(dst_ip) + L":" + std::to_wstring(ntohs(dport)));
            }
            // Address reflection: the packet becomes INBOUND from the orig
            // server to the app itself, dst port = our local listener.
            // Every packet of the flow is normalised onto the pinned app_ip,
            // so a later OS route change cannot re-address this connection.
            tcph->DstPort = htons(local_port);
            iph->DstAddr = entry.app_ip;             // pinned local address
            iph->SrcAddr = htonl(entry.orig_dst_ip);  // pretend orig server
            addr.Outbound = FALSE;
            addr.Loopback = FALSE;
            addr.Network.IfIdx = entry.if_idx;
            addr.Network.SubIfIdx = entry.sub_if_idx;
            wd.checksums(pkt.data(), len, &addr, 0);
            WdInject(divert, wd, pkt.data(), len, &addr, L"TCP reflection", entry.flow_id,
                     stats, log);
            continue;
        }

        if (udph && data && dlen > 0) {
            stats->udp_proxy.fetch_add(1);  // handed to UDP ASSOCIATE
            // fail-closed path drops it — visibly, via udp_assoc_fail /
            if (IsQuicPort(ntohs(dport))) {
                uint64_t n = stats->udp443_seen.fetch_add(1) + 1;
                if (n == 1)
                    WarnLog(log, L"[exp] policy: UDP/443 seen (QUIC or game traffic) - " +
                        std::wstring(policy.udp443_drop
                            ? L"exp_policy.ini Udp443=drop -> explicit discard"
                            : L"handed to SOCKS5 UDP ASSOCIATE;"
                              L"fail-closed drop and count if phone does not support it"));
                if (policy.udp443_drop) {
                    stats->udp_drop.fetch_add(1);
                    continue;   // opt-in compatibility switch, never default
                }
            }
            uint64_t key = (static_cast<uint64_t>(ntohl(iph->SrcAddr)) << 16) |
                           ntohs(sport);
            std::shared_ptr<UdpSession> sess;
            bool spawn = false;
            bool send_now = false;
            {
                std::lock_guard<std::mutex> lk(udp_mtx);
                auto it = udp.find(key);
                if (it == udp.end()) {
                    // Create the session in INITIALIZING and hand the
                    // handshake to a worker — the capture loop NEVER blocks
                    // on the phone (an inline ASSOCIATE stalled every TCP
                    // SYN / DNS / UDP flow for as long as the phone took).
                    auto ns = std::make_shared<UdpSession>();
                    ns->app_ip = iph->SrcAddr;
                    ns->app_port = sport;
                    ns->if_idx = addr.Network.IfIdx;
                    ns->sub_if_idx = addr.Network.SubIfIdx;
                    ns->last = std::chrono::steady_clock::now();
                    ns->state.store(kUdpInit);
                    TryQueueUdpLocked(ns, dst_ip, dport,
                                      static_cast<const uint8_t*>(data), dlen,
                                      stats);
                    udp[key] = ns;
                    sess = ns;
                    spawn = true;
                } else {
                    sess = it->second;
                    sess->last = std::chrono::steady_clock::now();
                    int st = sess->state.load();
                    if (st == kUdpReady) {
                        send_now = true;
                    } else if (st == kUdpFailed) {
                        int64_t now_ms =
                            std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count();
                        if (now_ms >= sess->retry_at_ms.load()) {
                            // backoff expired: retry the handshake once more
                            sess->state.store(kUdpInit);
                            spawn = true;
                        }
                        // queued either way: packets captured during the
                        // backoff window must not be dropped silently
                        TryQueueUdpLocked(sess, dst_ip, dport,
                                          static_cast<const uint8_t*>(data),
                                          dlen, stats);
                    } else {
                        // still handshaking: bounded queue
                        TryQueueUdpLocked(sess, dst_ip, dport,
                                          static_cast<const uint8_t*>(data),
                                          dlen, stats);
                    }
                }
            }
            if (spawn) {
                // Unified admission: the slot is held from BEFORE the
                // handshake thread exists until the recv thread's single
                // fetch_sub on exit — no budget blind zone during handshake.
                relay::TryAcquireBudget(udp_budget,
                                        relay::kRelayBudgetUnbounded);
                std::thread(UdpAssociateWorker, sess, phone8, cfg.phone_port,
                            auth, log, stats, &udp_budget, divert, wd, &running)
                    .detach();
            } else if (send_now) {
                // UdpSendAndUpdate fails closed: never reinject, the relay
                // is the only path.
                UdpSendAndUpdate(sess, stats, dst_ip, dport,
                                 static_cast<const uint8_t*>(data),
                                 static_cast<int>(dlen));
            }
            // captured packet is NOT reinjected outbound — it travels via
            // the SOCKS5 relay now
            continue;
        }

        // public-destination packet must have been consumed by one of the
        // branches above (TCP reflection / DNS relay / UDP relay). Passing
        // it through would be an unproxied egress — the IP flap. Count it as
        // an unhandled packet so the 10s statistics can prove "0 leaks".
        if (!IsBypassDst(dst_ip)) stats->leak.fetch_add(1);
        stats->blocked.fetch_add(1);
        // fail-closed: drop, never reinject
    }
}

// ------------------------------------------------------------ engine API
ExpEngine::ExpEngine(LogFn log, StateFn status)
    : impl_(new Impl()) {
    impl_->log = std::move(log);
    impl_->status = std::move(status);
}

ExpEngine::~ExpEngine() { Stop(); }

bool ExpEngine::Start(const ExpConfig& cfg, std::wstring* error) {
    Impl* I = impl_.get();
    if (I->running.load()) {
        if (error) *error = L"engine already running";
        return false;
    }
    I->cfg = cfg;
    I->state.store(Impl::kStarting);
    I->policy = LoadPolicy();
    // Publish detached-worker switches. Workers must never read Impl after
    // Stop(), so every global is copied out here exactly once.
    g_flow_log.store(I->policy.flow_log);
    g_stats_interval_s.store(I->policy.stats_interval_s);
    g_fast_handshake.store(I->policy.fast_handshake);
    g_aaaa_suppress.store(I->policy.aaaa_suppress);
    anticheat::InitNames();   // beta0.4.1: built-in + file-based direct list
    I->log(L"[exp] policy: UDP443=" +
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
           L" fast-handshake=" + (I->policy.fast_handshake ? L"on" : L"off"));
    if (I->policy.firewall_allow) {
        std::wstring fw;
        EnsureFirewallInboundRule(&fw);
        I->log(L"[exp] ENGINE_FIREWALL " + fw);
    }
    I->phone8 = ToUtf8(cfg.phone_ip);
    I->phone_port_h = static_cast<uint16_t>(cfg.phone_port);
    I->auth.user = ToUtf8(cfg.socks_user);
    I->auth.pass = ToUtf8(cfg.socks_pass);
    mux::g_mux_active.store(false);
    mux::g_mux_session.reset();
    if (I->policy.transport_mode == mux::TransportMode::Mux) {
        mux::MuxClientConfig mc;
        mc.host = I->phone8;
        mc.port = static_cast<uint16_t>(I->policy.mux_port);
        mc.user = I->auth.user;
        mc.pass = I->auth.pass;
        auto session = std::make_shared<mux::MuxSessionNet>(mc);
        std::string mux_err;
        I->status(L"Authenticating LH-Mux session...");
        if (!session->Start(&mux_err)) {
            if (error) *error = L"LH-Mux handshake failed: " + FromUtf8(mux_err);
            return false;
        }
        mux::g_mux_session = std::move(session);
        mux::g_mux_active.store(true);
        I->log(L"[exp] TRANSPORT requested=mux active=mux session=1 " +
               cfg.phone_ip + L":" + std::to_wstring(I->policy.mux_port) +
               L" (TCP streams + DNS streams + UDP datagrams)");
    } else {
        I->log(L"[exp] TRANSPORT requested=" +
               std::wstring(FromUtf8(mux::TransportModeText(
                   I->policy.transport_mode))) +
               L" active=legacy (one session; no Mux listener negotiated)");
    }
    if (I->phone8.empty() || cfg.phone_port <= 0) {
        if (error) *error = L"invalid phone IP/port";
        return false;
    }

    I->status(L"Loading WinDivert...");
    if (!LoadWinDivert(&I->wd, error)) return false;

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
        return false;
    }
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = INADDR_ANY;
    la.sin_port = 0;
    if (bind(I->listener, reinterpret_cast<sockaddr*>(&la), sizeof(la)) ==
            SOCKET_ERROR ||
        listen(I->listener, SOMAXCONN) == SOCKET_ERROR) {
        if (error) *error = L"local listener bind/listen failed";
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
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
        return false;
    }
    I->divert = h;
    I->running.store(true);
    I->state.store(Impl::kRunning);
    // The G0 connection is healthy and targets the default resolver: hand it
    // to THIS generation's DNS pool now that capture is live. Any earlier
    // failure path closed it through SocketOwner; later failures are not
    // possible before the workers are published.
    DnsPoolReturn(g_app_dns_pool.links, g_app_dns_pool.mtx, g_app_dns_pool.cap,
                  g0.release(), g0_dns_ip, g0_dns_port);
    I->log(L"[exp] DNS pool seeded with G0 connection (0 extra handshake)");
    I->log(L"[exp] ENGINE_START phone=" + cfg.phone_ip + L":" +
           std::to_wstring(cfg.phone_port) + L" local reflector port=" +
           std::to_wstring(I->local_port) + L" state=STARTING->RUNNING");

    I->accept_thr = std::thread([I] { I->AcceptLoop(); });
    I->main_thr = std::thread([I] { I->MainLoop(); });
    I->expire_thr = std::thread([I] { I->ExpireLoop(); });
    // the phone-liveness thread (no-op if disabled in exp_policy.ini).
    I->liveness_strikes.store(0);
    I->phone_lost_reported.store(false);
    if (I->policy.phone_liveness) {
        I->liveness_thr = std::thread([I] { I->LivenessLoop(); });
        I->log(L"[exp] phone-liveness watchdog ARMED interval=" +
               std::to_wstring(I->policy.probe_interval_s) + L"s strikes=" +
               std::to_wstring(I->policy.probe_strikes));
    }

    I->log(L"[exp] ENGINE_RUNNING data plane up: WinDivert capture -> local reflection:" +
           std::to_wstring(I->local_port) + L" -> " +
           (mux::g_mux_active.load() ? std::wstring(L"LH-Mux/1 session") :
                                       std::wstring(L"SOCKS5 " + cfg.phone_ip +
                                                    L":" + std::to_wstring(cfg.phone_port))) +
           L" (TCP+DNS+UDP)");
    I->status(L"connected (transparent proxy running, no virtual adapter)");
    return true;
}

void ExpEngine::Stop() {
    Impl* I = impl_.get();
    if (!I) return;
    // Every cleanup step below is idempotent, so always run it (a Start
    // failure must never leave half-cleaned state).
    I->running.exchange(false);
    I->state.store(Impl::kStopped);
    I->status(L"disconnecting...");
    // Mux owns one physical session: closing it wakes every TCP/DNS/UDP
    // waiter before the per-generation budget drain begins.
    mux::g_mux_active.store(false);
    if (mux::g_mux_session) { mux::g_mux_session->Stop(); mux::g_mux_session.reset(); }
    if (I->divert != INVALID_HANDLE_VALUE) {
        I->wd.close(I->divert);
        I->divert = INVALID_HANDLE_VALUE;
    }
    if (I->listener != INVALID_SOCKET) {
        closesocket(I->listener);
        I->listener = INVALID_SOCKET;
    }
    // Close READY UDP associations (recv threads exit on socket error); an
    // INITIALIZING one belongs to its handshake worker, which honours the
    // stop flag itself.
    {
        std::lock_guard<std::mutex> lk(I->udp_mtx);
        for (auto& kv : I->udp)
            if (kv.second->state.load() == kUdpReady)
                ExpSocks5UdpClose(&kv.second->assoc);
        I->udp.clear();
    }
    // join the structural threads (liveness watchdog included)
    if (I->main_thr.joinable()) I->main_thr.join();
    if (I->accept_thr.joinable()) I->accept_thr.join();
    if (I->expire_thr.joinable()) I->expire_thr.join();
    if (I->liveness_thr.joinable()) I->liveness_thr.join();
    // Close every live TCP session so detached pumps exit; CloseOnce is the
    // single handle owner (no second closesocket on a recycled number).
    {
        std::lock_guard<std::mutex> lk(I->tcp_reg.mtx);
        for (auto& ts : I->tcp_reg.live) ts->CloseOnce();
    }
    // A bounded wait is not proof (P0): verify each budget reached zero.
    // Residue keeps the WinDivert DLL loaded — never call into a freed DLL.
    auto drain_budget = [&](const wchar_t* name, std::atomic<int>& b) {
        for (int i = 0; i < 50 && b.load() > 0; ++i) Sleep(100);
        int left = b.load();
        if (left > 0)
            I->log(L"[exp] STOP: " + std::wstring(name) +
                   L" budget NOT drained: " + std::to_wstring(left) +
                   L" task(s) still live after the 5s wait");
        return left == 0;
    };
    bool tcp_drained = drain_budget(L"TCP", I->tcp_budget);
    {
        std::lock_guard<std::mutex> lk(I->tcp_reg.mtx);
        I->tcp_reg.live.clear();
    }
    // DNS/UDP detached threads hold only copied state + stats shared_ptr.
    bool dns_drained = drain_budget(L"DNS", I->dns_budget);
    bool udp_drained = drain_budget(L"UDP", I->udp_budget);
    AppDnsPoolDrain();   // close app-level DNS pooled links on stop
    if (tcp_drained && dns_drained && udp_drained) {
        if (I->wd.dll) { FreeLibrary(I->wd.dll); I->wd = WD{}; }
    } else {
        I->log(L"[exp] STOP: residual tasks detected -> WinDivert DLL kept "
               L"loaded (safe shutdown, no freed-DLL calls)");
    }
    I->log(L"[exp] ENGINE_STOP state=STOPPED; capture handle cleaned"
           L"(system DNS and routing table untouched)");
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
    I->log(L"[exp] engine final stats: recv " +
           AppendFields(L"", *I->stats, kFinal, std::size(kFinal)));
    I->status(L"not connected");
}

}  // namespace linkhelm
