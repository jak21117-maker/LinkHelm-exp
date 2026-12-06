// LinkHelmProbe `health` — phone liveness with a LOCAL unreachable control.
// The old TEST-NET assumption is removed: documentation addresses can be
// intercepted by a lab gateway and are not guaranteed unreachable.
#include "probe_common.h"
#include "exp_socks5.h"

#include <cstdio>
#include <string>

namespace probe {

namespace {

bool LocalClosedPort(uint16_t* port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    bool ok = bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
    if (ok) {
        sockaddr_in b{};
        int n = sizeof(b);
        ok = getsockname(s, reinterpret_cast<sockaddr*>(&b), &n) == 0;
        if (ok) *port = b.sin_port;
    }
    closesocket(s);
    return ok;
}

bool DialFailsLocally(uint16_t port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = port;
    int rc = connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    if (rc != SOCKET_ERROR) { closesocket(s); return false; }
    if (WSAGetLastError() != WSAEWOULDBLOCK) { closesocket(s); return true; }
    fd_set w, x;
    FD_ZERO(&w); FD_SET(s, &w);
    FD_ZERO(&x); FD_SET(s, &x);
    timeval tv{0, 500000};
    int r = select(0, nullptr, &w, &x, &tv);
    bool refused = (r > 0 && FD_ISSET(s, &x)) || r == 0;
    closesocket(s);
    return refused;
}

}  // namespace

void RunHealth(const Context& ctx, Reporter* rep) {
    using namespace linkhelm;
    if (ctx.phone.empty()) {
        rep->Add("health phone address", Verdict::Fail, "missing --phone");
        return;
    }
    std::string err;
    LivenessStage stage = LivenessStage::Ok;
    bool ok = ExpSocks5Liveness(ctx.phone, ctx.port,
                                ExpAuth{ctx.user, ctx.pass}, &err, &stage);
    if (ok) {
        rep->Add("health phone LAN + auth + egress", Verdict::Pass,
                 ctx.phone + " online");
    } else if (stage == LivenessStage::Upstream) {
        rep->Add("health phone LAN + auth", Verdict::Pass,
                 "phone reachable; public egress degraded (not a link fault)");
        rep->Add("health phone egress", Verdict::Skip, err);
    } else {
        rep->Add("health phone LAN + auth", Verdict::Fail, err);
    }

    uint16_t port = 0;
    if (!LocalClosedPort(&port)) {
        rep->Add("health unreachable control", Verdict::Skip,
                 "cannot allocate a local closed port");
        return;
    }
    bool detected = DialFailsLocally(port);
    rep->Add("health unreachable control (127.0.0.1 closed port)",
             detected ? Verdict::Pass : Verdict::Fail,
             detected ? "refused as expected" : "unexpectedly connected");
}

}  // namespace probe
