// LinkHelmProbe `fast-ab` — interleaved serial/pipelines A/B on a real phone.
#include "probe_common.h"
#include "exp_socks5.h"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

namespace probe {

namespace {

struct Sample {
    int connect_ms = 0;
    int dns_ms = 0;
};

int Percentile(std::vector<int> v, int pct) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    size_t at = static_cast<size_t>((v.size() - 1) * pct / 100);
    return v[at];
}

}  // namespace

void RunFastAb(const Context& ctx, Reporter* rep) {
    using namespace linkhelm;
    if (ctx.phone.empty()) {
        rep->Add("fast-ab phone address", Verdict::Fail, "missing --phone");
        return;
    }
    ExpAuth auth{ctx.user, ctx.pass};
    uint32_t resolver = 0;
    inet_pton(AF_INET, "223.5.5.5", &resolver);
    const auto query = MakeDnsQuery(static_cast<uint16_t>(0x7B21));

    std::vector<Sample> serial, fast;
    int serial_fail = 0, fast_fail = 0;
    for (int i = 0; i < ctx.rounds; ++i) {
        // Alternate order so a warm-up or degrading link cannot bias one mode.
        const bool fast_first = (i % 2 == 0);
        for (int mode = 0; mode < 2; ++mode) {
            const bool use_fast = fast_first ? (mode == 0) : (mode == 1);
            std::string err;
            ExpSocks5Timing tm;
            ExpConnectFail reason = ExpConnectFail::None;
            SOCKET s = use_fast
                ? ExpSocks5TcpConnectFast(ctx.phone, ctx.port, auth, resolver,
                                          htons(53), &err, &tm, nullptr, &reason)
                : ExpSocks5TcpConnect(ctx.phone, ctx.port, auth, resolver,
                                      htons(53), &err, &tm, nullptr, &reason);
            if (s == INVALID_SOCKET) {
                if (use_fast) ++fast_fail; else ++serial_fail;
                continue;
            }
            int dns_ms = 0;
            std::string why;
            bool verified = DnsTcpRoundTrip(s, query, &dns_ms, &why);
            closesocket(s);
            if (!verified) {
                if (use_fast) ++fast_fail; else ++serial_fail;
                continue;
            }
            Sample v{tm.connect_ms, dns_ms};
            if (use_fast) fast.push_back(v); else serial.push_back(v);
        }
    }

    const size_t min_samples = 6;
    if (serial.size() < min_samples || fast.size() < min_samples) {
        rep->Add("fast-ab sample sufficiency", Verdict::Skip,
                 "serial=" + std::to_string(serial.size()) +
                 " fast=" + std::to_string(fast.size()) +
                 " (need >=6 each; no verdict)");
        return;
    }
    rep->Add("fast-ab sample sufficiency", Verdict::Pass,
             "serial=" + std::to_string(serial.size()) +
             " fast=" + std::to_string(fast.size()));

    std::vector<int> sc, fc, sd, fd;
    for (const auto& v : serial) { sc.push_back(v.connect_ms); sd.push_back(v.dns_ms); }
    for (const auto& v : fast) { fc.push_back(v.connect_ms); fd.push_back(v.dns_ms); }
    rep->Add("fast-ab failure counts", Verdict::Pass,
             "serial=" + std::to_string(serial_fail) +
             " fast=" + std::to_string(fast_fail));
    rep->Add("fast-ab CONNECT p50/p95", Verdict::Pass,
             "serial=" + std::to_string(Percentile(sc, 50)) + "/" +
                         std::to_string(Percentile(sc, 95)) + "ms fast=" +
             std::to_string(Percentile(fc, 50)) + "/" +
                         std::to_string(Percentile(fc, 95)) + "ms");
    rep->Add("fast-ab verified DNS p50/p95", Verdict::Pass,
             "serial=" + std::to_string(Percentile(sd, 50)) + "/" +
                         std::to_string(Percentile(sd, 95)) + "ms fast=" +
             std::to_string(Percentile(fd, 50)) + "/" +
                         std::to_string(Percentile(fd, 95)) + "ms");
}

}  // namespace probe
