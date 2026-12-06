// LinkHelmProbe `socks5` — read-only capability probe (no admin, no driver).
#include "probe_common.h"
#include "exp_socks5.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace probe {

void RunSocks5(const Context& ctx, Reporter* rep) {
    using namespace linkhelm;
    if (ctx.phone.empty()) {
        rep->Add("socks5 phone address", Verdict::Fail, "missing --phone");
        return;
    }
    ExpAuth auth{ctx.user, ctx.pass};
    std::string err;

    // One dial + RFC1929 auth, then CONNECT on that SAME authenticated socket.
    SOCKET s = ExpSocks5DialAndAuth(ctx.phone, ctx.port, auth, &err);
    if (s == INVALID_SOCKET) {
        rep->Add("socks5 dial + auth", Verdict::Fail, err);
        return;
    }
    rep->Add("socks5 dial + auth", Verdict::Pass, ctx.phone + ":" +
             std::to_string(ctx.port));

    uint32_t resolver = 0;
    if (inet_pton(AF_INET, "223.5.5.5", &resolver) != 1) resolver = 0;
    ExpSocks5Timing tm;
    ExpConnectFail reason = ExpConnectFail::None;
    if (!ExpSocks5ConnectAuthed(s, resolver, htons(53), &err, &reason, &tm)) {
        rep->Add("socks5 CONNECT 223.5.5.5:53", Verdict::Fail, err);
        closesocket(s);
        return;
    }
    rep->Add("socks5 CONNECT 223.5.5.5:53", Verdict::Pass,
             "connect=" + std::to_string(tm.connect_ms) + "ms");

    const auto query = MakeDnsQuery(static_cast<uint16_t>(0x5A3C));
    int rtt = 0;
    std::string why;
    bool ok = DnsTcpRoundTrip(s, query, &rtt, &why);
    rep->Add("socks5 DNS TCP transaction (strict ID/question/QR)",
             ok ? Verdict::Pass : Verdict::Fail,
             ok ? "rtt=" + std::to_string(rtt) + "ms" : why);
    closesocket(s);

    // UDP ASSOCIATE and one real datagram round trip with full validation.
    ExpUdpAssoc assoc;
    err.clear();
    if (!ExpSocks5UdpAssociate(ctx.phone, ctx.port, auth, &assoc, &err)) {
        rep->Add("socks5 UDP ASSOCIATE", Verdict::Fail, err);
        return;
    }
    rep->Add("socks5 UDP ASSOCIATE", Verdict::Pass,
             "relay=" + std::to_string(ntohs(assoc.relay_port)));
    const auto uq = MakeDnsQuery(static_cast<uint16_t>(0x5A3D));
    if (!ExpSocks5UdpSend(assoc, resolver, htons(53), uq.data(),
                          static_cast<int>(uq.size()))) {
        rep->Add("socks5 UDP DNS round trip", Verdict::Fail,
                 "send failed: " + LastErrorText());
        ExpSocks5UdpClose(&assoc);
        return;
    }
    uint8_t buf[2048];
    uint32_t src = 0;
    uint16_t sport = 0;
    int n = ExpSocks5UdpRecv(assoc, &src, &sport, buf, sizeof(buf));
    if (n <= 0) {
        rep->Add("socks5 UDP DNS round trip", Verdict::Fail,
                 n == 0 ? "timeout" : "recv error " + std::to_string(n));
    } else {
        std::vector<uint8_t> reply(buf, buf + n);
        if (!IsDnsResponseFor(reply, uq, &why)) {
            rep->Add("socks5 UDP DNS round trip", Verdict::Fail, why);
        } else if (src != resolver || sport != htons(53)) {
            rep->Add("socks5 UDP DNS round trip", Verdict::Fail,
                     "wrong relay source endpoint");
        } else {
            rep->Add("socks5 UDP DNS round trip", Verdict::Pass,
                     "bytes=" + std::to_string(n));
        }
    }
    ExpSocks5UdpClose(&assoc);
}

}  // namespace probe
