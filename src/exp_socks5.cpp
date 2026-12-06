// LinkHelm-exp — SOCKS5 client implementation. See exp_socks5.h.
#include "exp_socks5.h"
#include "dns_shared.h"

#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

namespace linkhelm {

namespace {

// One I/O result for every handshake read/write: EOF, timeout and socket
// error are distinct, and the real WSA code is captured at the failure point.
enum class IoKind { Ok, Eof, Timeout, Error };
struct IoResult {
    IoKind kind = IoKind::Ok;
    int wsa = 0;
    int bytes = 0;
    bool ok() const { return kind == IoKind::Ok; }
};

int ElapsedMs(std::chrono::steady_clock::time_point since) {
    return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - since).count());
}

// deadline is optional: when set, each blocking call is bounded by the
// remaining budget so segmented replies cannot each wait a full timeout.
IoResult RecvExact(SOCKET s, uint8_t* buf, int len,
                   std::chrono::steady_clock::time_point deadline = {}) {
    IoResult r;
    while (r.bytes < len) {
        if (deadline != std::chrono::steady_clock::time_point{}) {
            int remain = static_cast<int>(std::chrono::duration_cast<
                std::chrono::milliseconds>(deadline -
                std::chrono::steady_clock::now()).count());
            if (remain <= 0) { r.kind = IoKind::Timeout; return r; }
            DWORD tmo = static_cast<DWORD>(remain);
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&tmo), sizeof(tmo));
        }
        int n = recv(s, reinterpret_cast<char*>(buf + r.bytes), len - r.bytes, 0);
        if (n > 0) { r.bytes += n; continue; }
        if (n == 0) { r.kind = IoKind::Eof; return r; }
        r.wsa = WSAGetLastError();
        r.kind = (r.wsa == WSAETIMEDOUT || r.wsa == WSAEWOULDBLOCK)
                     ? IoKind::Timeout : IoKind::Error;
        return r;
    }
    return r;
}

IoResult SendExact(SOCKET s, const uint8_t* buf, int len) {
    IoResult r;
    while (r.bytes < len) {
        int n = send(s, reinterpret_cast<const char*>(buf + r.bytes), len - r.bytes, 0);
        if (n > 0) { r.bytes += n; continue; }
        if (n == 0) { r.kind = IoKind::Error; r.wsa = WSAECONNRESET; return r; }
        r.wsa = WSAGetLastError();
        r.kind = (r.wsa == WSAETIMEDOUT) ? IoKind::Timeout : IoKind::Error;
        return r;
    }
    return r;
}

// Thin bool wrapper kept for call sites that do not need the failure kind.
bool SendAll(SOCKET s, const uint8_t* buf, int len) {
    return SendExact(s, buf, len).ok();
}

std::string IoErrorText(const char* stage, const IoResult& r, int elapsed_ms) {
    std::string tail = ", " + std::to_string(elapsed_ms) + "ms)";
    if (r.kind == IoKind::Eof) return std::string(stage) + "_EOF (" + std::to_string(r.bytes) + "B" + tail;
    if (r.kind == IoKind::Timeout) return std::string(stage) + "_TIMEOUT (" + std::to_string(r.bytes) + "B" + tail;
    return std::string(stage) + "_IO (WSA " + std::to_string(r.wsa) + ", " +
           std::to_string(r.bytes) + "B" + tail;
}

// One I/O -> failure mapping shared by greeting/auth reads in BOTH serial and
// Fast paths. Treating a timeout or socket error as EOF hides real link faults.
ExpConnectFail ClassifyIoFailure(const IoResult& r) {
    if (r.kind == IoKind::Eof) return ExpConnectFail::ReplyEof;
    if (r.kind == IoKind::Timeout) return ExpConnectFail::ReplyTimeout;
    return ExpConnectFail::Io;
}

// Shared SOCKS5 reply parser: VER/RSV/ATYP are protocol errors, REP keeps its
// raw value for a refusal, and a truncated BND tail is its own failure.
struct SocksReply {
    uint8_t rep = 0;
    uint8_t atyp = 0;
    uint32_t ip_net = 0;      // BND.ADDR IPv4, network order
    uint16_t port_net = 0;    // BND.PORT, network order
    bool domain = false;
};
enum class ReplyVerdict { Ok, Refused, Malformed, Eof, Timeout, Io };
struct ReplyRead {
    ReplyVerdict verdict = ReplyVerdict::Malformed;
    IoResult io;
    int elapsed_ms = 0;
    SocksReply reply;
    bool header_only = false;  // refusal read from the 4-byte header only
};

// One I/O -> verdict mapping shared by both read points of ReadSocksReply.
ReplyVerdict VerdictFromIo(IoKind kind) {
    return kind == IoKind::Eof     ? ReplyVerdict::Eof
         : kind == IoKind::Timeout ? ReplyVerdict::Timeout
                                   : ReplyVerdict::Io;
}

ReplyRead ReadSocksReply(SOCKET s, std::chrono::steady_clock::time_point deadline) {
    auto t0 = std::chrono::steady_clock::now();
    ReplyRead out;
    uint8_t head[4];
    IoResult io = RecvExact(s, head, 4, deadline);
    out.elapsed_ms = ElapsedMs(t0);
    out.io = io;
    if (!io.ok()) {
        out.verdict = VerdictFromIo(io.kind);
        return out;
    }
    if (head[0] != 0x05 || head[2] != 0x00 ||
        (head[3] != 0x01 && head[3] != 0x03 && head[3] != 0x04)) {
        return out;  // VER/RSV/ATYP error is NOT an upstream refusal
    }
    out.reply.rep = head[1];
    out.reply.atyp = head[3];
    out.reply.domain = (head[3] == 0x03);
    if (head[1] != 0x00) {
        // Keep the existing fast-fail timing: no BND tail read on refusal.
        // Label it header-only so a truncated frame is never reported as a
        // fully parsed target-side verdict.
        out.verdict = ReplyVerdict::Refused;
        out.header_only = true;
        return out;
    }
    if (head[3] == 0x01) {
        uint8_t b[6];
        io = RecvExact(s, b, 6, deadline);
        if (io.ok()) {
            std::memcpy(&out.reply.ip_net, b, 4);
            std::memcpy(&out.reply.port_net, b + 4, 2);
        }
    } else if (head[3] == 0x03) {
        uint8_t len = 0;
        io = RecvExact(s, &len, 1, deadline);
        if (io.ok()) {
            std::vector<uint8_t> b(static_cast<size_t>(len) + 2);
            io = RecvExact(s, b.data(), static_cast<int>(b.size()), deadline);
            if (io.ok()) std::memcpy(&out.reply.port_net, b.data() + len, 2);
        }
    } else {
        uint8_t b[18];
        io = RecvExact(s, b, 18, deadline);
        if (io.ok()) std::memcpy(&out.reply.port_net, b + 16, 2);
    }
    out.elapsed_ms = ElapsedMs(t0);
    out.io = io;
    if (!io.ok()) {
        out.verdict = VerdictFromIo(io.kind);
        return out;
    }
    out.verdict = ReplyVerdict::Ok;
    return out;
}

constexpr int kConnectReplyMs = 18000;  // phone upstream dial is 15000ms

// Fill a timing struct with the fields sampled so far; negative auth/connect
// means "this phase was not reached" and the field is left untouched.
void FillTiming(ExpSocks5Timing* t, int tcp_ms, int auth_ms, int connect_ms,
                int total_ms) {
    if (!t) return;
    t->tcp_ms = tcp_ms;
    if (auth_ms >= 0) t->auth_ms = auth_ms;
    if (connect_ms >= 0) t->connect_ms = connect_ms;
    t->total_ms = total_ms;
}

// One 10-byte IPv4 request for CONNECT / UDP ASSOCIATE. IP and port stay in
// network order; command 0x03 uses a zero address and zero port.
void BuildIpv4Request(uint8_t out[10], uint8_t command, uint32_t ip_net,
                      uint16_t port_net) {
    out[0] = 0x05; out[1] = command; out[2] = 0x00; out[3] = 0x01;
    std::memcpy(out + 4, &ip_net, 4);
    std::memcpy(out + 8, &port_net, 2);
}

// Classify once, independently of whether the caller wants an error string.
// A null `err` must never lose the reason (review section 05, defect (1)).
ExpConnectFail ClassifyReply(const ReplyRead& rr) {
    switch (rr.verdict) {
        case ReplyVerdict::Refused:
            switch (rr.reply.rep) {
                case 0x06: return ExpConnectFail::UpstreamTimeout;
                case 0x05: return ExpConnectFail::UpstreamRefused;
                case 0x03: case 0x04: return ExpConnectFail::UpstreamUnreachable;
                case 0x01: return ExpConnectFail::ReplyUnknown;
                case 0x02: case 0x07: case 0x08: return ExpConnectFail::ReplyProtocol;
                default: return ExpConnectFail::ReplyInvalidRep;
            }
        case ReplyVerdict::Eof:     return ExpConnectFail::ReplyEof;
        case ReplyVerdict::Timeout: return ExpConnectFail::ReplyTimeout;
        case ReplyVerdict::Io:      return ExpConnectFail::Io;
        default:                    return ExpConnectFail::Protocol;
    }
}

std::string ReplyErrorText(const char* stage, const ReplyRead& rr,
                           ExpConnectFail* fail) {
    const ExpConnectFail reason = ClassifyReply(rr);
    if (fail) *fail = reason;
    if (rr.verdict == ReplyVerdict::Refused) {
        const char* label = "UPSTREAM_ERROR";
        switch (reason) {
            case ExpConnectFail::UpstreamTimeout:     label = "UPSTREAM_TIMEOUT"; break;
            case ExpConnectFail::UpstreamRefused:     label = "UPSTREAM_REFUSED"; break;
            case ExpConnectFail::UpstreamUnreachable: label = "UPSTREAM_UNREACHABLE"; break;
            case ExpConnectFail::ReplyUnknown:        label = "REPLY_UNKNOWN"; break;
            case ExpConnectFail::ReplyProtocol:       label = "REPLY_PROTOCOL"; break;
            case ExpConnectFail::ReplyInvalidRep:     label = "PROTOCOL_INVALID_REP"; break;
            default: break;
        }
        // Raw REP is kept for cross-device log correlation, in REAL hex.
        char hex[8];
        std::snprintf(hex, sizeof(hex), "%X", rr.reply.rep);
        return std::string(stage) + "_" + label + " (REP=0x" + hex + ")" +
               (rr.header_only ? " header-only" : "");
    }
    if (rr.verdict == ReplyVerdict::Malformed)
        return std::string(stage) + "_MALFORMED (VER/RSV/ATYP, " +
               std::to_string(rr.elapsed_ms) + "ms)";
    return IoErrorText(stage, rr.io, rr.elapsed_ms);
}

// Bounded dial: one failure exit, accurate stage classification.
SOCKET DialWithTimeout(const std::string& phone_ip, uint16_t phone_port,
                       int timeout_ms, std::string* err,
                       int* elapsed_ms = nullptr,
                       uint32_t* local_ip_net = nullptr,
                       ExpConnectFail* fail = nullptr) {
    auto t0 = std::chrono::steady_clock::now();
    auto ms_since = [&]() { return ElapsedMs(t0); };
    SOCKET s = INVALID_SOCKET;
    auto fail_exit = [&](const std::string& why) {
        if (err) *err = why;
        if (elapsed_ms) *elapsed_ms = ms_since();
        if (fail) *fail = ExpConnectFail::Dial;
        if (s != INVALID_SOCKET) closesocket(s);
        return INVALID_SOCKET;
    };
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return fail_exit("socket() failed");
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) == SOCKET_ERROR)
        return fail_exit("TCP_CONNECT_FAILED (nonblocking WSA " +
                         std::to_string(WSAGetLastError()) + ")");
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(phone_port);
    if (inet_pton(AF_INET, phone_ip.c_str(), &a.sin_addr) != 1)
        return fail_exit("TCP_CONNECT_FAILED (bad phone address)");
    if (connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK)
            return fail_exit("TCP_CONNECT_FAILED (WSA " + std::to_string(e) +
                             ") to " + phone_ip + ":" + std::to_string(phone_port));
        fd_set w, x;
        FD_ZERO(&w); FD_SET(s, &w);
        FD_ZERO(&x); FD_SET(s, &x);
        timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        int r = select(0, nullptr, &w, &x, &tv);
        if (r == 0)
            return fail_exit("SELECT_TIMEOUT (" + std::to_string(ms_since()) +
                             "ms) to " + phone_ip + ":" + std::to_string(phone_port));
        if (r == SOCKET_ERROR)
            return fail_exit("SELECT_ERROR (WSA " +
                             std::to_string(WSAGetLastError()) + ")");
        int so = 0, sl = sizeof(so);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR,
                       reinterpret_cast<char*>(&so), &sl) != 0)
            so = WSAGetLastError();
        if (FD_ISSET(s, &x) || so != 0)
            return fail_exit("TCP_CONNECT_FAILED (WSA " + std::to_string(so) +
                             ", " + std::to_string(ms_since()) + "ms) to " +
                             phone_ip + ":" + std::to_string(phone_port));
    }
    if (elapsed_ms) *elapsed_ms = ms_since();
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    if (local_ip_net) {
        sockaddr_in loc{};
        int ll = sizeof(loc);
        *local_ip_net = (getsockname(s, reinterpret_cast<sockaddr*>(&loc), &ll) == 0)
                            ? loc.sin_addr.s_addr : 0;
    }
    DWORD tmo = 15000;
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&tmo), sizeof(tmo)) == SOCKET_ERROR ||
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
                   reinterpret_cast<const char*>(&tmo), sizeof(tmo)) == SOCKET_ERROR) {
        return fail_exit("TCP_CONNECT_FAILED (timeout setup WSA " +
                         std::to_string(WSAGetLastError()) + ")");
    }
    return s;
}

bool BuildUserPassBytes(const ExpAuth& auth, std::vector<uint8_t>* out,
                        std::string* err) {
    if (auth.user.empty() || auth.user.size() > 255 || auth.pass.size() > 255) {
        if (err) *err = "credentials missing or too long";
        return false;
    }
    out->push_back(0x01);
    out->push_back(static_cast<uint8_t>(auth.user.size()));
    out->insert(out->end(), auth.user.begin(), auth.user.end());
    out->push_back(static_cast<uint8_t>(auth.pass.size()));
    out->insert(out->end(), auth.pass.begin(), auth.pass.end());
    return true;
}

// One RFC1929 verdict for serial, Fast, G0 and liveness. Both paths used to
// carry their own copy of these checks, so a strictness fix could land in
// only one of them.
bool ValidateAuthReply(const uint8_t ar[2], std::string* err,
                       ExpConnectFail* fail) {
    if (ar[0] != 0x01) {
        if (err) *err = "bad RFC1929 auth reply version";
        if (fail) *fail = ExpConnectFail::Auth;
        return false;
    }
    if (ar[1] != 0x00) {
        if (err) *err = "username/password rejected by phone";
        if (fail) *fail = ExpConnectFail::Auth;
        return false;
    }
    return true;
}

// Fast pipelines userpass unconditionally; serial may still see method 0x00.
bool ValidateUserPassMethod(uint8_t ver, uint8_t method, std::string* err,
                            ExpConnectFail* fail) {
    if (ver != 0x05 || method != 0x02) {
        if (err) *err = "server did not select userpass (0x" +
                        std::to_string(method) + ")";
        if (fail) *fail = ExpConnectFail::Auth;
        return false;
    }
    return true;
}

bool HandshakeAuth(SOCKET s, const ExpAuth& auth, std::string* err,
                   std::chrono::steady_clock::time_point deadline = {},
                   ExpConnectFail* fail = nullptr) {
    auto reason = [&](ExpConnectFail f) { if (fail) *fail = f; };
    reason(ExpConnectFail::None);
    uint8_t greet[] = {0x05, 0x02, 0x00, 0x02};
    if (!SendExact(s, greet, sizeof(greet)).ok()) {
        if (err) *err = "greeting send failed";
        reason(ExpConnectFail::Io);
        return false;
    }
    uint8_t resp[2];
    IoResult io = RecvExact(s, resp, 2, deadline);
    if (!io.ok()) {
        if (err) *err = IoErrorText("GREETING_REPLY", io, 0);
        reason(ClassifyIoFailure(io));
        return false;
    }
    if (resp[0] != 0x05) {
        if (err) *err = "not a SOCKS5 server";
        reason(ExpConnectFail::Protocol);
        return false;
    }
    if (resp[1] == 0x00) return true;
    if (resp[1] != 0x02) {
        if (err) *err = "server wants an auth method we do not offer (0x" +
                        std::to_string(resp[1]) + ")";
        reason(ExpConnectFail::Auth);
        return false;
    }
    std::vector<uint8_t> req;
    if (!BuildUserPassBytes(auth, &req, err)) {
        reason(ExpConnectFail::Protocol);
        return false;
    }
    if (!SendExact(s, req.data(), static_cast<int>(req.size())).ok()) {
        if (err) *err = "auth send failed";
        reason(ExpConnectFail::Io);
        return false;
    }
    uint8_t ar[2];
    io = RecvExact(s, ar, 2, deadline);
    if (!io.ok()) {
        if (err) *err = IoErrorText("AUTH_REPLY", io, 0);
        reason(ClassifyIoFailure(io));
        return false;
    }
    // RFC1929 sub-negotiation version must be 0x01 in BOTH modes.
    return ValidateAuthReply(ar, err, fail);
}

}  // namespace

bool ExpSendAll(SOCKET s, const uint8_t* buf, int len) {
    return SendAll(s, buf, len);
}

bool ExpRecvAllUntil(SOCKET s, uint8_t* buf, int len,
                     std::chrono::steady_clock::time_point deadline) {
    int done = 0;
    while (done < len) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return false;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        const long ms = static_cast<long>(std::min<int64_t>(left, 1000));
        timeval tv{ms / 1000, (ms % 1000) * 1000};
        const int n = select(0, &rd, nullptr, nullptr, &tv);
        if (n <= 0) return false;
        const int got = recv(s, reinterpret_cast<char*>(buf) + done, len - done, 0);
        if (got <= 0) return false;
        done += got;
    }
    return true;
}

SOCKET ExpSocks5DialAndAuth(const std::string& phone_ip, uint16_t phone_port,
                            const ExpAuth& auth, std::string* err,
                            int* tcp_ms, int* auth_ms, ExpConnectFail* fail,
                            uint32_t* local_ip_net) {
    SOCKET s = DialWithTimeout(phone_ip, phone_port, 3000, err, tcp_ms,
                               local_ip_net, fail);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    auto t_auth = std::chrono::steady_clock::now();
    if (!HandshakeAuth(s, auth, err, {}, fail)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    if (auth_ms) *auth_ms = ElapsedMs(t_auth);
    return s;
}

bool ExpSocks5ConnectAuthed(SOCKET s, uint32_t dst_ip_net,
                            uint16_t dst_port_net, std::string* err,
                            ExpConnectFail* fail, ExpSocks5Timing* timing,
                            int tcp_ms, int auth_ms) {
    if (fail) *fail = ExpConnectFail::None;
    auto t_conn = std::chrono::steady_clock::now();
    uint8_t req[10];
    BuildIpv4Request(req, 0x01, dst_ip_net, dst_port_net);
    if (!SendAll(s, req, sizeof(req))) {
        if (err) *err = "CONNECT_SEND_FAILED";
        if (fail) *fail = ExpConnectFail::Io;
        FillTiming(timing, tcp_ms, auth_ms, -1, tcp_ms + auth_ms);
        return false;
    }
    ReplyRead rr = ReadSocksReply(s, t_conn +
                                     std::chrono::milliseconds(kConnectReplyMs));
    int conn_ms = ElapsedMs(t_conn);
    if (rr.verdict != ReplyVerdict::Ok) {
        // Classify FIRST: an err=nullptr caller must still get the exact
        // reason (v0.6.4 review §08 defect (3)). Text is built only when
        // somebody will actually emit it.
        const ExpConnectFail reason = ClassifyReply(rr);
        if (fail) *fail = reason;
        if (err) *err = ReplyErrorText("CONNECT_REPLY", rr, nullptr);
        FillTiming(timing, tcp_ms, auth_ms, conn_ms,
                   tcp_ms + auth_ms + conn_ms);
        return false;
    }
    FillTiming(timing, tcp_ms, auth_ms, conn_ms, tcp_ms + auth_ms + conn_ms);
    return true;
}

bool ExpSocks5Precheck(const std::string& phone_ip, uint16_t phone_port,
                       const ExpAuth& auth, std::string* err) {
    SOCKET s = ExpSocks5DialAndAuth(phone_ip, phone_port, auth, err);
    if (s == INVALID_SOCKET) return false;
    closesocket(s);  // precheck never enters the data plane
    return true;
}

bool ExpSocks5Liveness(const std::string& phone_ip, uint16_t phone_port,
                       const ExpAuth& auth, std::string* err,
                       LivenessStage* stage) {
    if (stage) *stage = LivenessStage::Ok;
    SOCKET s = DialWithTimeout(phone_ip, phone_port, 3000, err);
    if (s == INVALID_SOCKET) {
        if (stage) *stage = LivenessStage::Lan;
        if (err) *err = "phone TCP:" + std::to_string(phone_port) +
                        " unreachable (dial stage) - " + *err;
        return false;
    }
    DWORD tmo = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tmo), sizeof(tmo));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&tmo), sizeof(tmo));
    if (!HandshakeAuth(s, auth, err)) {
        if (stage) *stage = LivenessStage::Auth;
        if (err) *err = "phone SOCKS5 auth failed (auth stage) - " + *err;
        closesocket(s);
        return false;
    }
    uint8_t req[10];
    uint32_t resolver_ip_net = 0;
    inet_pton(AF_INET, dns::kDefaultResolver, &resolver_ip_net);
    BuildIpv4Request(req, 0x01, resolver_ip_net, htons(dns::kPort));
    if (!SendAll(s, req, sizeof(req))) {
        if (stage) *stage = LivenessStage::Upstream;
        if (err) *err = std::string("liveness CONNECT ") +
                        dns::kDefaultResolver + ":53 send failed";
        closesocket(s);
        return false;
    }
    ReplyRead rr = ReadSocksReply(s, std::chrono::steady_clock::now() +
                                     std::chrono::milliseconds(4000));
    closesocket(s);
    if (rr.verdict != ReplyVerdict::Ok) {
        if (stage) *stage = LivenessStage::Upstream;
        if (err) *err = std::string("liveness CONNECT ") +
                        dns::kDefaultResolver + ":53 (reply stage) " +
                        ReplyErrorText("REPLY", rr, nullptr);
        return false;
    }
    return true;
}

SOCKET ExpSocks5TcpConnect(const std::string& phone_ip, uint16_t phone_port,
                           const ExpAuth& auth, uint32_t dst_ip_net,
                           uint16_t dst_port_net, std::string* err,
                           ExpSocks5Timing* timing,
                           uint32_t* local_ip_net,
                           ExpConnectFail* fail) {
    auto t0 = std::chrono::steady_clock::now();
    if (fail) *fail = ExpConnectFail::None;
    int tcp_ms = 0, auth_ms = 0;
    // v0.6.6: the serial path uses the SAME dial+auth and CONNECT stages as
    // G0/liveness. One owner closes the socket on every early exit.
    SOCKET s = ExpSocks5DialAndAuth(phone_ip, phone_port, auth, err,
                                    &tcp_ms, &auth_ms, fail, local_ip_net);
    if (s == INVALID_SOCKET) {
        FillTiming(timing, tcp_ms, -1, -1, ElapsedMs(t0));
        return INVALID_SOCKET;
    }
    if (!ExpSocks5ConnectAuthed(s, dst_ip_net, dst_port_net, err, fail,
                                timing, tcp_ms, auth_ms)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

SOCKET ExpSocks5TcpConnectFast(const std::string& phone_ip, uint16_t phone_port,
                               const ExpAuth& auth, uint32_t dst_ip_net,
                               uint16_t dst_port_net, std::string* err,
                               ExpSocks5Timing* timing,
                               uint32_t* local_ip_net,
                               ExpConnectFail* fail) {
    auto t0 = std::chrono::steady_clock::now();
    if (fail) *fail = ExpConnectFail::None;
    int tcp_ms = 0;
    SOCKET s = DialWithTimeout(phone_ip, phone_port, 3000, err, &tcp_ms,
                                local_ip_net, fail);
    if (s == INVALID_SOCKET) {
        FillTiming(timing, tcp_ms, -1, -1, tcp_ms);
        return INVALID_SOCKET;
    }
    std::vector<uint8_t> userpass;
    if (!BuildUserPassBytes(auth, &userpass, err)) {
        if (fail) *fail = ExpConnectFail::Protocol;
        closesocket(s);
        FillTiming(timing, tcp_ms, -1, -1, ElapsedMs(t0));
        return INVALID_SOCKET;
    }
    std::vector<uint8_t> wire;
    wire.reserve(4 + userpass.size() + 10);
    wire.push_back(0x05); wire.push_back(0x01); wire.push_back(0x02);
    wire.insert(wire.end(), userpass.begin(), userpass.end());
    uint8_t req[10];
    BuildIpv4Request(req, 0x01, dst_ip_net, dst_port_net);
    wire.insert(wire.end(), req, req + sizeof(req));
    auto t_pipe = std::chrono::steady_clock::now();
    if (!SendAll(s, wire.data(), static_cast<int>(wire.size()))) {
        if (err) *err = "pipelined handshake send failed";
        if (fail) *fail = ExpConnectFail::Io;
        FillTiming(timing, tcp_ms, -1, -1, ElapsedMs(t0));
        closesocket(s);
        return INVALID_SOCKET;
    }
    auto deadline = t_pipe + std::chrono::milliseconds(kConnectReplyMs);
    uint8_t msel[2];
    IoResult io = RecvExact(s, msel, 2, deadline);
    if (!io.ok()) {
        if (err) *err = IoErrorText("GREETING_REPLY", io, ElapsedMs(t_pipe));
        if (fail) *fail = ClassifyIoFailure(io);
        FillTiming(timing, tcp_ms, ElapsedMs(t_pipe), -1, ElapsedMs(t0));
        closesocket(s); return INVALID_SOCKET;
    }
    if (!ValidateUserPassMethod(msel[0], msel[1], err, fail)) {
        FillTiming(timing, tcp_ms, ElapsedMs(t_pipe), -1, ElapsedMs(t0));
        closesocket(s); return INVALID_SOCKET;
    }
    uint8_t ar[2];
    io = RecvExact(s, ar, 2, deadline);
    if (!io.ok()) {
        if (err) *err = IoErrorText("AUTH_REPLY", io, ElapsedMs(t_pipe));
        if (fail) *fail = ClassifyIoFailure(io);
        FillTiming(timing, tcp_ms, ElapsedMs(t_pipe), -1, ElapsedMs(t0));
        closesocket(s); return INVALID_SOCKET;
    }
    if (!ValidateAuthReply(ar, err, fail)) {
        FillTiming(timing, tcp_ms, ElapsedMs(t_pipe), -1, ElapsedMs(t0));
        closesocket(s); return INVALID_SOCKET;
    }
    int auth_ms = ElapsedMs(t_pipe);
    ReplyRead rr = ReadSocksReply(s, deadline);
    if (rr.verdict != ReplyVerdict::Ok) {
        const std::string reply_error = ReplyErrorText("CONNECT_REPLY", rr, fail);
        if (err) *err = reply_error;
        FillTiming(timing, tcp_ms, auth_ms, ElapsedMs(t_pipe) - auth_ms,
                   ElapsedMs(t0));
        closesocket(s); return INVALID_SOCKET;
    }
    FillTiming(timing, tcp_ms, auth_ms, ElapsedMs(t_pipe) - auth_ms,
               ElapsedMs(t0));
    return s;
}

bool ExpSocks5UdpAssociate(const std::string& phone_ip, uint16_t phone_port,
                           const ExpAuth& auth, ExpUdpAssoc* out,
                           std::string* err) {
    if (!out) return false;
    *out = ExpUdpAssoc{};
    SOCKET ctrl = DialWithTimeout(phone_ip, phone_port, 5000, err);
    if (ctrl == INVALID_SOCKET) return false;
    if (!HandshakeAuth(ctrl, auth, err)) {
        closesocket(ctrl);
        return false;
    }
    uint8_t req[10];
    BuildIpv4Request(req, 0x03, 0, 0);
    if (!SendAll(ctrl, req, sizeof(req))) {
        if (err) *err = "UDP ASSOCIATE send failed";
        closesocket(ctrl);
        return false;
    }
    ReplyRead rr = ReadSocksReply(ctrl, std::chrono::steady_clock::now() +
                                          std::chrono::milliseconds(15000));
    if (rr.verdict != ReplyVerdict::Ok) {
        if (err) *err = "UDP ASSOCIATE " + ReplyErrorText("REPLY", rr, nullptr) +
                        " - phone may not support UDP";
        closesocket(ctrl);
        return false;
    }
    // UDP relay still requires an IPv4-compatible BND address.
    if (rr.reply.atyp == 0x04) {
        if (err) *err = "UDP ASSOCIATE BND.ADDR is not IPv4 (ATYP=0x04)";
        closesocket(ctrl);
        return false;
    }
    uint32_t rip = rr.reply.ip_net;
    bool unspecified = (rip == 0);
    if (unspecified) inet_pton(AF_INET, phone_ip.c_str(), &rip);
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == INVALID_SOCKET) {
        closesocket(ctrl);
        if (err) *err = "udp socket() failed";
        return false;
    }
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = INADDR_ANY;
    if (bind(udp, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR) {
        closesocket(ctrl);
        closesocket(udp);
        if (err) *err = "udp bind() failed";
        return false;
    }
    out->ctrl = ctrl;
    out->udp = udp;
    out->relay_ip = rip;
    out->relay_port = rr.reply.port_net;
    out->relay_unspecified = unspecified;
    return true;
}

bool ExpSocks5UdpSend(const ExpUdpAssoc& a, uint32_t dst_ip_net,
                      uint16_t dst_port_net, const uint8_t* payload, int len) {
    if (a.udp == INVALID_SOCKET || !payload || len <= 0 || len > 0x10000 - 10)
        return false;
    std::vector<uint8_t> buf(10 + len);
    buf[2] = 0x00;  // FRAG 0; fragments are not reassembled
    buf[3] = 0x01;  // ATYP IPv4
    std::memcpy(buf.data() + 4, &dst_ip_net, 4);
    std::memcpy(buf.data() + 8, &dst_port_net, 2);
    std::memcpy(buf.data() + 10, payload, static_cast<size_t>(len));
    sockaddr_in relay{};
    relay.sin_family = AF_INET;
    relay.sin_addr.s_addr = a.relay_ip;
    relay.sin_port = a.relay_port;
    return sendto(a.udp, reinterpret_cast<const char*>(buf.data()),
                  static_cast<int>(buf.size()), 0,
                  reinterpret_cast<sockaddr*>(&relay), sizeof(relay)) ==
           static_cast<int>(buf.size());
}

int ExpSocks5UdpRecv(const ExpUdpAssoc& a, uint32_t* src_ip_net,
                     uint16_t* src_port_net, uint8_t* buf, int buf_len) {
    if (a.udp == INVALID_SOCKET) return -1;
    std::vector<uint8_t> raw(buf_len + 10 + 262);
    sockaddr_in from{};
    int fl = sizeof(from);
    int n = recvfrom(a.udp, reinterpret_cast<char*>(raw.data()),
                     static_cast<int>(raw.size()), 0,
                     reinterpret_cast<sockaddr*>(&from), &fl);
    if (n == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    // Malformed / foreign datagrams are skipped, never fatal to the thread.
    if (n < 10) return -2;
    if (a.relay_ip != 0 && from.sin_addr.s_addr != a.relay_ip) return -3;
    if (raw[2] != 0x00) return -4;
    if (raw[3] != 0x01) return -5;
    std::memcpy(src_ip_net, raw.data() + 4, 4);
    std::memcpy(src_port_net, raw.data() + 8, 2);
    int plen = n - 10;
    if (plen <= 0) return -2;
    if (plen > buf_len) plen = buf_len;
    std::memcpy(buf, raw.data() + 10, static_cast<size_t>(plen));
    return plen;
}

bool ExpSocks5UdpCtrlAlive(const ExpUdpAssoc& a) {
    if (a.ctrl == INVALID_SOCKET) return false;
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(a.ctrl, &rd);
    timeval tv{0, 0};
    int r = select(0, &rd, nullptr, nullptr, &tv);
    if (r == 0 || r == SOCKET_ERROR) return true;
    char c = 0;
    int n = recv(a.ctrl, &c, 1, MSG_PEEK);
    if (n == 0) return false;
    if (n == SOCKET_ERROR) {
        int e = WSAGetLastError();
        return (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK);
    }
    return true;
}

void ExpSocks5UdpClose(ExpUdpAssoc* a) {
    if (!a) return;
    if (a->ctrl != INVALID_SOCKET) { closesocket(a->ctrl); a->ctrl = INVALID_SOCKET; }
    if (a->udp != INVALID_SOCKET) { closesocket(a->udp); a->udp = INVALID_SOCKET; }
}

}  // namespace linkhelm
