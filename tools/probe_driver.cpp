// LinkHelmProbe `driver` — real WinDivert capture + inbound injection.
// Requires explicit opt-in and elevation; never run implicitly by `all`.
// libstdc++ headers MUST precede Windows/SAL headers (sal.h poisons STL).
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "probe_common.h"
#include "capture_filter.h"

#include <windows.h>
#include <iphlpapi.h>
#include "windivert.h"

namespace probe {

namespace {

typedef HANDLE (*WD_Open)(const char*, WINDIVERT_LAYER, INT16, UINT64);
typedef BOOL (*WD_Close)(HANDLE);
typedef BOOL (*WD_Recv)(HANDLE, PVOID, UINT, UINT*, WINDIVERT_ADDRESS*);
typedef BOOL (*WD_Send)(HANDLE, const PVOID, UINT, UINT*,
                        const WINDIVERT_ADDRESS*);
typedef UINT (*WD_Checksums)(PVOID, UINT, WINDIVERT_ADDRESS*, UINT64);
typedef BOOL (*CompileFn)(const char*, WINDIVERT_LAYER, char*, UINT,
                          const char**, UINT*);
typedef BOOL (*EvalFn)(const char*, const VOID*, UINT,
                       const WINDIVERT_ADDRESS*);

std::string IpText(uint32_t net) {
    char b[64] = {};
    in_addr a{};
    a.s_addr = net;
    inet_ntop(AF_INET, &a, b, sizeof(b));
    return b;
}

}  // namespace

void RunDriver(const Context& ctx, Reporter* rep) {
    if (!IsElevated()) {
        rep->Add("driver elevation", Verdict::Skip,
                 "run as Administrator; nothing was proven");
        return;
    }
    rep->Add("driver elevation", Verdict::Pass, "elevated");

    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t sl = dir.rfind(L'\\');
    dir = (sl == std::wstring::npos) ? L"." : dir.substr(0, sl);
    HMODULE dll = nullptr;
    for (const wchar_t* suffix : {L"", L"\\.."}) {
        HMODULE candidate = LoadLibraryW((dir + suffix + L"\\WinDivert.dll").c_str());
        if (candidate) { dll = candidate; dir += suffix; break; }
    }
    if (!dll) {
        rep->Add("driver WinDivert.dll", Verdict::Skip,
                 "DLL not found next to the probe");
        return;
    }
    auto wopen = reinterpret_cast<WD_Open>(GetProcAddress(dll, "WinDivertOpen"));
    auto wclose = reinterpret_cast<WD_Close>(GetProcAddress(dll, "WinDivertClose"));
    auto wrecv = reinterpret_cast<WD_Recv>(GetProcAddress(dll, "WinDivertRecv"));
    auto wsend = reinterpret_cast<WD_Send>(GetProcAddress(dll, "WinDivertSend"));
    auto wsum = reinterpret_cast<WD_Checksums>(
        GetProcAddress(dll, "WinDivertHelperCalcChecksums"));
    auto compile_fn = reinterpret_cast<CompileFn>(
        GetProcAddress(dll, "WinDivertHelperCompileFilter"));
    auto eval_fn = reinterpret_cast<EvalFn>(
        GetProcAddress(dll, "WinDivertHelperEvalFilter"));
    if (!wopen || !wclose || !wrecv || !wsend || !wsum) {
        rep->Add("driver WinDivert exports", Verdict::Fail,
                 "required exports missing");
        FreeLibrary(dll);
        return;
    }
    rep->Add("driver WinDivert.dll", Verdict::Pass, "loaded");

    // Documentation address parsed correctly (the old code wrote a host-order
    // constant into a network-order field). Random port + nonce prevents
    // catching an unrelated process datagram.
    uint32_t doc_net = 0;
    inet_pton(AF_INET, "203.0.113.7", &doc_net);
    std::random_device rd;
    uint16_t port = static_cast<uint16_t>(40000 + rd() % 20000);
    uint32_t nonce = rd();
    std::string ip = IpText(doc_net);
    char narrow[256];
    std::snprintf(narrow, sizeof(narrow),
                  "outbound and !loopback and !impostor and udp and "
                  "ip.DstAddr == %s and udp.DstPort == %u",
                  ip.c_str(), static_cast<unsigned>(port));
    HANDLE h = wopen(narrow, WINDIVERT_LAYER_NETWORK, 1000, 0);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        rep->Add("driver open", Verdict::Fail,
                 "WinDivertOpen err=" + std::to_string(e));
        FreeLibrary(dll);
        return;
    }
    rep->Add("driver open", Verdict::Pass, narrow);

    // One close owner; watchdog is joinable and cannot race FreeLibrary.
    std::atomic<bool> closed{false};
    std::atomic<bool> done{false};
    std::atomic<bool> timed_out{false};
    std::mutex close_mtx;
    auto close_once = [&]() {
        std::lock_guard<std::mutex> lk(close_mtx);
        if (closed.exchange(true)) return;
        wclose(h);
    };
    std::thread watchdog([&]() {
        for (int i = 0; i < 100 && !done.load(); ++i) Sleep(100);
        if (!done.load()) { timed_out.store(true); close_once(); }
    });

    SOCKET app = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_ANY);
    la.sin_port = 0;
    bool bound = app != INVALID_SOCKET &&
                 bind(app, reinterpret_cast<sockaddr*>(&la), sizeof(la)) == 0;
    sockaddr_in bl{};
    int blen = sizeof(bl);
    if (bound) getsockname(app, reinterpret_cast<sockaddr*>(&bl), &blen);
    DWORD tmo = 3000;
    setsockopt(app, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tmo), sizeof(tmo));

    std::string marker = "LH-PROBE:" + std::to_string(nonce);
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = doc_net;
    dst.sin_port = htons(port);
    bool sent = bound && sendto(app, marker.c_str(), static_cast<int>(marker.size()),
                                0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) ==
                            static_cast<int>(marker.size());
    rep->Add("driver test datagram sent", sent ? Verdict::Pass : Verdict::Fail,
             sent ? ip + ":" + std::to_string(port) : "sendto failed");

    uint8_t pkt[2048]{};
    UINT len = 0;
    WINDIVERT_ADDRESS addr{};
    bool captured = sent && wrecv(h, pkt, sizeof(pkt), &len, &addr) == TRUE;
    auto* iph = reinterpret_cast<WINDIVERT_IPHDR*>(pkt);
    auto* udph = reinterpret_cast<WINDIVERT_UDPHDR*>(
        pkt + sizeof(WINDIVERT_IPHDR));
    bool matched = false;
    uint32_t local_ip = 0;
    if (captured && len >= sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) &&
        iph->Protocol == IPPROTO_UDP && addr.Outbound &&
        iph->DstAddr == doc_net && udph->DstPort == htons(port)) {
        size_t hdr = sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR);
        std::string seen(reinterpret_cast<char*>(pkt + hdr), len - hdr);
        matched = seen.find(marker) != std::string::npos;
        local_ip = iph->SrcAddr;
    }
    rep->Add("driver real outbound capture (exact tuple + nonce)",
             matched ? Verdict::Pass : Verdict::Fail,
             matched ? "len=" + std::to_string(len)
                     : timed_out.load() ? "timeout" : "no matching packet");

    bool delivered = false;
    if (matched) {
        std::string reply = "PONG:" + std::to_string(nonce);
        size_t plen = sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR) + reply.size();
        std::vector<uint8_t> ib(plen, 0);
        auto* o4 = reinterpret_cast<WINDIVERT_IPHDR*>(ib.data());
        auto* u4 = reinterpret_cast<WINDIVERT_UDPHDR*>(
            ib.data() + sizeof(WINDIVERT_IPHDR));
        o4->Version = 4;
        o4->HdrLength = sizeof(WINDIVERT_IPHDR) / 4;
        o4->Length = htons(static_cast<uint16_t>(plen));
        o4->Id = 0x4C48;
        o4->TTL = 64;
        o4->Protocol = IPPROTO_UDP;
        o4->SrcAddr = doc_net;
        o4->DstAddr = local_ip;
        u4->SrcPort = htons(port);
        u4->DstPort = bl.sin_port;
        u4->Length = htons(static_cast<uint16_t>(sizeof(WINDIVERT_UDPHDR) +
                                                 reply.size()));
        std::memcpy(ib.data() + sizeof(WINDIVERT_IPHDR) + sizeof(WINDIVERT_UDPHDR),
                    reply.data(), reply.size());
        WINDIVERT_ADDRESS ia{};
        ia.Outbound = FALSE;
        ia.Loopback = FALSE;
        ia.Network.IfIdx = addr.Network.IfIdx;
        ia.Network.SubIfIdx = addr.Network.SubIfIdx;
        wsum(ib.data(), static_cast<UINT>(plen), &ia, 0);
        UINT sent_len = 0;
        BOOL ok = wsend(h, ib.data(), static_cast<UINT>(plen), &sent_len, &ia);
        rep->Add("driver WinDivertSend inbound",
                 ok && sent_len == plen ? Verdict::Pass : Verdict::Fail,
                 "sent=" + std::to_string(sent_len));
        if (ok && sent_len == plen) {
            char rb[256]{};
            sockaddr_in from{};
            int fl = sizeof(from);
            int n = recvfrom(app, rb, sizeof(rb), 0,
                             reinterpret_cast<sockaddr*>(&from), &fl);
            delivered = n == static_cast<int>(reply.size()) &&
                        std::memcmp(rb, reply.data(), reply.size()) == 0 &&
                        from.sin_addr.s_addr == doc_net &&
                        from.sin_port == htons(port);
            rep->Add("driver injected reply reaches app socket",
                     delivered ? Verdict::Pass : Verdict::Fail,
                     "recv=" + std::to_string(n));
        } else {
            rep->Add("driver injected reply reaches app socket",
                     Verdict::Fail, "skipped: injection failed");
        }
    } else {
        rep->Add("driver WinDivertSend inbound", Verdict::Fail,
                 "skipped: no verified capture");
        rep->Add("driver injected reply reaches app socket", Verdict::Fail,
                 "skipped: no verified capture");
    }

    done.store(true);
    if (app != INVALID_SOCKET) closesocket(app);
    close_once();
    watchdog.join();

    // Product filter check uses the SAME builder as the engine, with the
    // ACTUAL bound port instead of a hard-coded 7712.
    if (ctx.phone.empty() || !compile_fn || !eval_fn) {
        rep->Add("driver product capture filter", Verdict::Skip,
                 "needs --phone and WinDivert filter helpers");
    } else {
        std::string flt = linkhelm::BuildCaptureFilterText(
            ctx.phone, static_cast<uint16_t>(ntohs(bl.sin_port)));
        const char* errstr = nullptr;
        UINT errpos = 0;
        bool compiled = compile_fn(flt.c_str(), WINDIVERT_LAYER_NETWORK,
                                   nullptr, 0, &errstr, &errpos) == TRUE;
        rep->Add("driver product filter compiles",
                 compiled ? Verdict::Pass : Verdict::Fail,
                 compiled ? flt : (errstr ? errstr : "?"));
        if (compiled) {
            uint8_t v[40]{};
            v[0] = 0x45; v[3] = 40; v[9] = 17;
            unsigned a = 0, b = 0, c = 0, d = 0;
            if (std::sscanf(ctx.phone.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
                v[16] = static_cast<uint8_t>(a); v[17] = static_cast<uint8_t>(b);
                v[18] = static_cast<uint8_t>(c); v[19] = static_cast<uint8_t>(d);
            }
            v[24] = 0; v[25] = 53;
            WINDIVERT_ADDRESS ad{};
            ad.Outbound = 1;
            bool hit = eval_fn(flt.c_str(), v, sizeof(v), &ad) == TRUE;
            rep->Add("driver product filter catches DNS to phone",
                     hit ? Verdict::Pass : Verdict::Fail, ctx.phone);
        }
    }
    FreeLibrary(dll);
}

}  // namespace probe
