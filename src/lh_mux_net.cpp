// LinkHelm-exp v0.6.6 - LH-Mux/1 single-session data plane implementation.
// Transport seam is a plain TCP socket; replace SendAll/ReadLoop with a QUIC
// adapter later without changing flow/DNS/UDP registry semantics.
#include "lh_mux_net.h"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace linkhelm {
namespace mux {

std::atomic<bool> g_mux_active{false};
std::shared_ptr<MuxSessionNet> g_mux_session;

namespace {

constexpr size_t kMaxFlowQueue = 2 * 1024 * 1024;
constexpr size_t kMaxUdpQueue = 256;

bool ConnectWithTimeout(SOCKET s, const std::string& host, uint16_t port,
                        int timeout_ms, std::string* err) {
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(host.c_str());
    if (addr.sin_addr.s_addr == INADDR_NONE) {
        struct hostent* he = gethostbyname(host.c_str());
        if (he && he->h_addr_list[0])
            std::memcpy(&addr.sin_addr.s_addr, he->h_addr_list[0], 4);
        else {
            if (err) *err = "MUX_HOST_RESOLVE_FAILED";
            return false;
        }
    }
    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);
    if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
        SOCKET_ERROR) {
        const int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) {
            if (err) *err = "MUX_CONNECT_FAILED:" + std::to_string(e);
            return false;
        }
        fd_set wr, ex;
        FD_ZERO(&wr); FD_ZERO(&ex);
        FD_SET(s, &wr); FD_SET(s, &ex);
        timeval tv{};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        const int r = select(0, nullptr, &wr, &ex, &tv);
        if (r <= 0 || FD_ISSET(s, &ex)) {
            if (err) *err = "MUX_CONNECT_TIMEOUT";
            return false;
        }
        int so_err = 0;
        int len = sizeof(so_err);
        getsockopt(s, SOL_SOCKET, SO_ERROR,
                   reinterpret_cast<char*>(&so_err), &len);
        if (so_err != 0) {
            if (err) *err = "MUX_CONNECT_REFUSED:" + std::to_string(so_err);
            return false;
        }
    }
    nonblock = 0;
    ioctlsocket(s, FIONBIO, &nonblock);
    return true;
}

ExpConnectFail MapStatus(Status s) {
    switch (s) {
        case Status::AuthFailed: return ExpConnectFail::Auth;
        case Status::LimitReached: return ExpConnectFail::Admission;
        case Status::Truncated:
        case Status::Oversize:
        case Status::UnsupportedVersion:
        case Status::UnknownCapability: return ExpConnectFail::ReplyProtocol;
        default: return ExpConnectFail::Io;
    }
}

// TCP_OPEN_ERR wire codes come from MuxHostServer.errorPayload:
// stage 0x01 = admission/limit, 0x02 = dial failure; the reason byte mirrors
// SOCKS5 REP semantics (0x03/0x04 unreachable, 0x05 refused, 0x06 timeout,
// 0x01 general). The C++ enum order is NOT the wire value - a static_cast
// put 0x05 on ReplyProtocol and 0x06 on ReplyInvalidRep in v0.6.6.
ExpConnectFail MapWireFail(uint8_t stage, uint8_t reason) {
    if (stage == 0x01) return ExpConnectFail::Admission;
    if (stage == 0x02) {
        switch (reason) {
            case 0x06: return ExpConnectFail::UpstreamTimeout;
            case 0x05: return ExpConnectFail::UpstreamRefused;
            case 0x03:
            case 0x04: return ExpConnectFail::UpstreamUnreachable;
            case 0x01: return ExpConnectFail::ReplyUnknown;
            default:   return ExpConnectFail::ReplyProtocol;
        }
    }
    return ExpConnectFail::Protocol;
}

}  // namespace

// ------------------------------------------------------------------ MuxFlow

int MuxFlow::Recv(uint8_t* buf, size_t cap, int timeout_ms) {
    std::unique_lock<std::mutex> lk(mtx);
    if (!cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                     [this] { return !inbound.empty() || fin || rst; })) {
        return -2;  // timeout, not an error
    }
    if (!inbound.empty()) {
        // v0.6.7 P0: copy min(cap, remaining) and KEEP the remainder. The
        // v0.6.6 code silently dropped every tail beyond cap.
        std::vector<uint8_t>& chunk = inbound.front();
        if (chunk.empty()) {  // FIN marker enqueued by Dispatch
            inbound.pop_front();
            return 0;
        }
        const size_t n = std::min(cap, chunk.size() - front_offset);
        std::memcpy(buf, chunk.data() + front_offset, n);
        front_offset += n;
        if (front_offset >= chunk.size()) {
            queued_bytes -= chunk.size();
            inbound.pop_front();
            front_offset = 0;
        }
        return static_cast<int>(n);
    }
    return rst ? -1 : 0;
}

bool MuxFlow::Send(const uint8_t* data, size_t len) {
    if (!owner || !len) return false;
    // WriteTcpData caps one frame at kMaxDataPayload-8; chunk so a full
    // 65536-byte pump read cannot fail (v0.6.6 review item 10).
    constexpr size_t kChunk = 16 * 1024;
    size_t off = 0;
    while (off < len) {
        const size_t n = std::min(kChunk, len - off);
        std::vector<uint8_t> payload;
        if (!WriteTcpData(id, data + off, n, &payload)) return false;
        if (owner->FlowSend(id, MessageType::TcpData, payload) != Status::Ok)
            return false;
        off += n;
    }
    return true;
}

void MuxFlow::SendFin() {
    if (!owner) return;
    std::vector<uint8_t> p;
    WriteU32Pair(static_cast<uint32_t>(id >> 32),
                 static_cast<uint32_t>(id & 0xFFFFFFFFu), &p);
    owner->FlowSend(id, MessageType::TcpFin, p);
}

void MuxFlow::Release() {
    bool notify = false;
    {
        std::lock_guard<std::mutex> lk(mtx);
        if (released) return;
        released = true;
        inbound.clear();
        queued_bytes = 0;
        front_offset = 0;
        notify = opened;
    }
    // v0.6.7 P0: also leave the session registry and tell the phone. The
    // v0.6.6 Release only cleared a local queue - flows_ grew forever and
    // the phone kept pumping a dead stream.
    if (owner) owner->FlowRelease(id, notify);
}

// --------------------------------------------------------------- MuxSessionNet

MuxSessionNet::MuxSessionNet(MuxClientConfig cfg) : cfg_(std::move(cfg)) {}

MuxSessionNet::~MuxSessionNet() { Stop(); }

bool MuxSessionNet::SendAll(SOCKET s, const uint8_t* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        const int n = ::send(s, reinterpret_cast<const char*>(data + off),
                             static_cast<int>(len - off), 0);
        if (n <= 0) {
            const int e = WSAGetLastError();
            if (e == WSAEINTR || e == WSAEWOULDBLOCK) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

Status MuxSessionNet::Send(const Envelope& msg) {
    std::vector<uint8_t> bytes;
    if (!Encode(msg, &bytes)) return Status::Oversize;
    std::lock_guard<std::mutex> lk(out_mtx_);
    if (!running_.load() || sock_ == INVALID_SOCKET)
        return Status::TransportError;
    if (!SendAll(sock_, bytes.data(), bytes.size())) {
        FailAll(Status::TransportError);
        return Status::TransportError;
    }
    return Status::Ok;
}

uint64_t MuxSessionNet::NextId() {
    const uint64_t id = next_id_.fetch_add(1);
    // ID 0 is reserved; wrap is a reason to rebuild the session.
    if (id == 0) FailAll(Status::TransportError);
    return id;
}

bool MuxSessionNet::WaitHello(MessageType type,
                              std::shared_ptr<Pending>* out,
                              int timeout_ms) {
    std::unique_lock<std::mutex> lk(state_mtx_);
    if (!state_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                            [&] {
                                return (type == MessageType::ServerHello &&
                                        hello_wait_ && hello_wait_->done) ||
                                       (type == MessageType::AuthOk &&
                                        auth_wait_ && auth_wait_->done);
                            })) {
        return false;
    }
    *out = (type == MessageType::ServerHello) ? hello_wait_ : auth_wait_;
    return (*out)->status == Status::Ok;
}

bool MuxSessionNet::Start(std::string* err) {
    if (active_.load()) {
        if (err) *err = "MUX_ALREADY_ACTIVE";
        return false;
    }
    sock_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock_ == INVALID_SOCKET) {
        if (err) *err = "MUX_SOCKET_FAILED";
        return false;
    }
    if (!ConnectWithTimeout(sock_, cfg_.host, cfg_.port, cfg_.connect_ms, err)) {
        closesocket(sock_); sock_ = INVALID_SOCKET;
        return false;
    }
    int one = 1;
    setsockopt(sock_, IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&one), sizeof(one));
    running_.store(true);
    active_.store(false);
    reader_ = std::thread([this] { ReadLoop(); });

    // HELLO -> server HELLO (effective limits) -> AUTH -> AUTH_OK.
    // No business byte is written before authentication completes.
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        hello_wait_ = std::make_shared<Pending>();
        auth_wait_ = std::make_shared<Pending>();
    }
    std::vector<uint8_t> hp;
    HelloPayload hello;
    hello.capabilities = kCapabilityAll;
    hello.limits = cfg_.limits;
    WriteHello(hello, &hp);
    if (Send(Envelope{MessageType::Hello, 0, 0, hp}) != Status::Ok) {
        if (err) *err = "MUX_HELLO_SEND_FAILED";
        Stop(); return false;
    }
    std::shared_ptr<Pending> p;
    if (!WaitHello(MessageType::ServerHello, &p, cfg_.op_ms)) {
        if (err) *err = "MUX_HELLO_TIMEOUT";
        Stop(); return false;
    }
    {
        std::vector<uint8_t> got;
        HelloPayload peer;
        Status st = Status::Ok;
        Envelope e; e.type = MessageType::ServerHello; e.payload = p->reply;
        if (!ReadHello(e, &peer, &st)) {
            if (err) *err = "MUX_HELLO_INVALID";
            Stop(); return false;
        }
        // Intersection: never adopt a peer value above our own hard cap.
        limits_.max_tcp_streams = std::min(cfg_.limits.max_tcp_streams,
                                           peer.limits.max_tcp_streams);
        limits_.max_dns_outstanding = std::min(cfg_.limits.max_dns_outstanding,
                                               peer.limits.max_dns_outstanding);
        limits_.max_udp_contexts = std::min(cfg_.limits.max_udp_contexts,
                                            peer.limits.max_udp_contexts);
        limits_.max_datagram_payload =
            std::min(cfg_.limits.max_datagram_payload,
                     peer.limits.max_datagram_payload);
    }
    const std::string cred = cfg_.user + ":" + cfg_.pass;
    std::vector<uint8_t> auth(cred.begin(), cred.end());
    if (Send(Envelope{MessageType::Auth, 0, 0, auth}) != Status::Ok) {
        if (err) *err = "MUX_AUTH_SEND_FAILED";
        Stop(); return false;
    }
    if (!WaitHello(MessageType::AuthOk, &p, cfg_.op_ms)) {
        if (err) *err = "MUX_AUTH_TIMEOUT";
        Stop(); return false;
    }
    if (p->status != Status::Ok) {
        if (err) *err = "MUX_AUTH_REJECTED";
        Stop(); return false;
    }
    active_.store(true);
    return true;
}

void MuxSessionNet::Stop() {
    // v0.6.7 P0 (review R6): one owner. running_ goes false first; shutdown
    // wakes a blocked recv; the reader is joined whether or not this call
    // won the race; the socket is closed last, never mid-send/recv.
    running_.exchange(false);
    active_.store(false);
    {
        std::lock_guard<std::mutex> lk(out_mtx_);
        if (sock_ != INVALID_SOCKET) shutdown(sock_, SD_BOTH);
    }
    FailAll(Status::TransportError);
    if (reader_.joinable()) reader_.join();
    {
        std::lock_guard<std::mutex> lk(out_mtx_);
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
    }
}

void MuxSessionNet::FailAll(Status status) {
    std::unordered_map<uint64_t, std::shared_ptr<Pending>> tp, dp, up;
    std::unordered_map<uint64_t, std::shared_ptr<MuxFlow>> fs;
    std::unordered_map<uint64_t, std::shared_ptr<MuxUdpContext>> uc;
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        tp.swap(pending_tcp_); dp.swap(pending_dns_); up.swap(pending_udp_);
        fs.swap(flows_); uc.swap(udp_);
        if (hello_wait_) { hello_wait_->done = true; hello_wait_->status = status; }
        if (auth_wait_) { auth_wait_->done = true; auth_wait_->status = status; }
    }
    for (auto& kv : tp) { kv.second->done = true; kv.second->status = status; }
    for (auto& kv : dp) { kv.second->done = true; kv.second->status = status; }
    for (auto& kv : up) { kv.second->done = true; kv.second->status = status; }
    for (auto& kv : fs) {
        std::lock_guard<std::mutex> lk(kv.second->mtx);
        kv.second->rst = true;
        kv.second->cv.notify_all();
    }
    for (auto& kv : uc) {
        std::lock_guard<std::mutex> lk(kv.second->mtx);
        kv.second->closed = true;
        kv.second->cv.notify_all();
    }
    state_cv_.notify_all();
}

// Transport-level fault seen by the reader thread itself: running/active go
// false FIRST so Send/OpenTcp stop accepting work, then a shutdown wakes the
// blocked recv, then every pending verdict and live flow fails once.
// (v0.6.6 ReadLoop called FailAll and kept looping on a dead socket with
// active_ still true.)
void MuxSessionNet::FaultSession(Status status) {
    running_.store(false);
    active_.store(false);
    {
        std::lock_guard<std::mutex> lk(out_mtx_);
        if (sock_ != INVALID_SOCKET) shutdown(sock_, SD_BOTH);
    }
    FailAll(status);
}

void MuxSessionNet::ReadLoop() {
    std::vector<uint8_t> buf;
    buf.reserve(8 + kMaxDataPayload);
    uint8_t head[8];
    while (running_.load()) {
        size_t got = 0;
        while (got < 8) {
            const int n = ::recv(sock_, reinterpret_cast<char*>(head + got),
                                 static_cast<int>(8 - got), 0);
            if (n <= 0) { FaultSession(Status::TransportError); return; }
            got += static_cast<size_t>(n);
        }
        bool over = false;
        const size_t frame = FrameLength(head, 8, &over);
        if (over || frame < 8) { FaultSession(Status::Oversize); return; }
        buf.resize(frame);
        std::memcpy(buf.data(), head, 8);
        got = 8;
        while (got < frame) {
            const int n = ::recv(sock_, reinterpret_cast<char*>(buf.data() + got),
                                 static_cast<int>(frame - got), 0);
            if (n <= 0) { FaultSession(Status::Truncated); return; }
            got += static_cast<size_t>(n);
        }
        size_t used = 0;
        Envelope env;
        if (Decode(buf.data(), frame, &used, &env) != Status::Ok) {
            FaultSession(Status::Truncated); return;
        }
        Dispatch(env);
    }
}

void MuxSessionNet::Dispatch(const Envelope& msg) {
    std::shared_ptr<Pending> done;
    std::shared_ptr<MuxFlow> flow;
    std::shared_ptr<MuxUdpContext> ctx;
    switch (msg.type) {
        case MessageType::ServerHello:
        case MessageType::Hello: {
            std::lock_guard<std::mutex> lk(state_mtx_);
            if (hello_wait_ && !hello_wait_->done) {
                hello_wait_->reply = msg.payload;
                hello_wait_->status = Status::Ok;
                hello_wait_->done = true;
            }
            break;
        }
        case MessageType::AuthOk: {
            uint32_t a = 0, b = 0;
            if (!ReadU32Pair(msg, &a, &b)) break;
            std::lock_guard<std::mutex> lk(state_mtx_);
            if (auth_wait_ && !auth_wait_->done) {
                auth_wait_->status = Status::Ok;
                auth_wait_->done = true;
            }
            break;
        }
        case MessageType::AuthFail:
        case MessageType::Error: {
            // FailAll itself takes state_mtx_ - calling it while holding the
            // same non-recursive mutex deadlocked the reader in v0.6.6.
            FailAll(Status::AuthFailed);
            break;
        }
        case MessageType::TcpOpenOk:
        case MessageType::TcpOpenErr: {
            uint32_t a = 0, b = 0;
            uint64_t id = 0;
            if (ReadU32Pair(msg, &a, &b)) {
                id = (static_cast<uint64_t>(a) << 32) | b;
            } else if (msg.payload.size() >= 8) {
                for (int i = 0; i < 8; ++i)
                    id = (id << 8) | msg.payload[static_cast<size_t>(i)];
            } else break;
            {
                std::lock_guard<std::mutex> lk(state_mtx_);
                auto it = pending_tcp_.find(id);
                if (it != pending_tcp_.end()) done = it->second;
            }
            if (done) {
                std::lock_guard<std::mutex> lk(state_mtx_);
                done->status = (msg.type == MessageType::TcpOpenOk)
                                   ? Status::Ok : Status::TransportError;
                if (msg.type == MessageType::TcpOpenErr &&
                    msg.payload.size() >= 10) {
                    done->stage = msg.payload[8];
                    done->reason = msg.payload[9];
                    done->fail = MapWireFail(done->stage, done->reason);
                }
                done->done = true;
            }
            break;
        }
        case MessageType::TcpData:
        case MessageType::TcpFin:
        case MessageType::TcpRst: {
            uint64_t id = 0;
            const uint8_t* data = nullptr;
            size_t len = 0;
            if (msg.type == MessageType::TcpData) {
                if (!ReadTcpData(msg, &id, &data, &len)) break;
            } else {
                uint32_t a = 0, b = 0;
                if (!ReadU32Pair(msg, &a, &b)) break;
                id = (static_cast<uint64_t>(a) << 32) | b;
            }
            {
                std::lock_guard<std::mutex> lk(state_mtx_);
                auto it = flows_.find(id);
                if (it != flows_.end()) flow = it->second;
            }
            if (!flow) break;
            std::lock_guard<std::mutex> lk(flow->mtx);
            if (msg.type == MessageType::TcpData) {
                if (flow->queued_bytes + len <= kMaxFlowQueue && len > 0) {
                    flow->inbound.emplace_back(data, data + len);
                    flow->queued_bytes += len;
                }
            } else if (msg.type == MessageType::TcpFin) {
                flow->fin = true;
                flow->inbound.emplace_back();  // wake a blocked reader with EOF
            } else {
                flow->rst = true;
            }
            flow->cv.notify_all();
            break;
        }
        case MessageType::DnsReply: {
            uint64_t id = 0;
            uint8_t status = 0;
            std::vector<uint8_t> wire;
            if (!ReadDnsReply(msg, &id, &status, &wire)) break;
            {
                std::lock_guard<std::mutex> lk(state_mtx_);
                auto it = pending_dns_.find(id);
                if (it != pending_dns_.end()) done = it->second;
            }
            if (done) {
                std::lock_guard<std::mutex> lk(state_mtx_);
                done->status = status == 0 ? Status::Ok : Status::TransportError;
                done->reply = std::move(wire);
                done->done = true;
            }
            break;
        }
        case MessageType::UdpOpenOk: {
            uint32_t a = 0, b = 0;
            if (!ReadU32Pair(msg, &a, &b)) break;
            const uint64_t id = (static_cast<uint64_t>(a) << 32) | b;
            std::lock_guard<std::mutex> lk(state_mtx_);
            auto it = pending_udp_.find(id);
            if (it != pending_udp_.end()) {
                it->second->status = Status::Ok;
                it->second->done = true;
            }
            break;
        }
        case MessageType::Datagram: {
            uint64_t id = 0;
            uint32_t ip = 0;
            uint16_t port = 0;
            std::vector<uint8_t> payload;
            if (!ReadDatagram(msg.payload.data(), msg.payload.size(),
                              &id, &ip, &port, &payload)) break;
            std::vector<uint8_t> wire;
            if (!WriteDatagram(id, ip, port, payload.data(), payload.size(),
                               limits_.max_datagram_payload, &wire)) break;
            {
                std::lock_guard<std::mutex> lk(state_mtx_);
                auto it = udp_.find(id);
                if (it != udp_.end()) ctx = it->second;
            }
            if (ctx) {
                std::lock_guard<std::mutex> lk(ctx->mtx);
                if (ctx->inbound.size() < kMaxUdpQueue)
                    ctx->inbound.push_back(std::move(wire));
                ctx->cv.notify_all();
            }
            break;
        }
        case MessageType::Ping: {
            Send(Envelope{MessageType::Pong, 0, 0, msg.payload});
            break;
        }
        case MessageType::Pong:
        case MessageType::GoAway:
        case MessageType::UdpCloseAck:
            break;
        default:
            break;
    }
    // v0.6.7 P0: notify unconditionally. hello/auth/udp waiters rely on this
    // cv too; the v0.6.6 `if (done)` gate made every handshake wait out its
    // full 15 s op_ms even though the reply had arrived.
    state_cv_.notify_all();
}

Status MuxSessionNet::FlowSend(uint64_t flow_id, MessageType type,
                               const std::vector<uint8_t>& payload) {
    if (!active_.load()) return Status::InvalidState;
    return Send(Envelope{type, 0, 0, payload});
}

void MuxSessionNet::FlowRelease(uint64_t flow_id, bool notify_peer) {
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        flows_.erase(flow_id);
    }
    if (!notify_peer || !active_.load()) return;
    std::vector<uint8_t> p;
    WriteU32Pair(static_cast<uint32_t>(flow_id >> 32),
                 static_cast<uint32_t>(flow_id & 0xFFFFFFFFu), &p);
    Send(Envelope{MessageType::TcpRst, 0, 0, p});
}

std::shared_ptr<MuxFlow> MuxSessionNet::OpenTcp(uint32_t ipv4_net,
                                                uint16_t port_net,
                                                ExpConnectFail* fail,
                                                std::string* err) {
    if (fail) *fail = ExpConnectFail::None;
    if (!active_.load()) {
        if (fail) *fail = ExpConnectFail::Io;
        if (err) *err = "MUX_NOT_ACTIVE";
        return nullptr;
    }
    if (tcp_count() >= limits_.max_tcp_streams) {
        if (fail) *fail = ExpConnectFail::Admission;
        if (err) *err = "MUX_TCP_LIMIT";
        return nullptr;
    }
    const uint64_t id = NextId();
    auto p = std::make_shared<Pending>();
    auto flow = std::make_shared<MuxFlow>(this, id);
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_tcp_[id] = p;
        flows_[id] = flow;
    }
    std::vector<uint8_t> payload;
    if (!WriteTcpOpen(id, ipv4_net, port_net, &payload)) {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_tcp_.erase(id); flows_.erase(id);
        if (fail) *fail = ExpConnectFail::Io;
        if (err) *err = "MUX_TCP_ENCODE";
        return nullptr;
    }
    const Status sent = Send(Envelope{MessageType::TcpOpen, 0, 0, payload});
    if (sent != Status::Ok) {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_tcp_.erase(id); flows_.erase(id);
        if (fail) *fail = MapStatus(sent);
        if (err) *err = "MUX_TCP_SEND_FAILED";
        return nullptr;
    }
    {
        std::unique_lock<std::mutex> lk(state_mtx_);
        if (!state_cv_.wait_for(lk, std::chrono::milliseconds(cfg_.op_ms),
                                [&] { return p->done; })) {
            pending_tcp_.erase(id); flows_.erase(id);
            // Local wait expired: this is an ACK timeout, not a target
            // timeout. Cancel the remote dial so the phone stops early
            // (v0.6.6 removed the local record and leaked the remote dial).
            if (fail) *fail = ExpConnectFail::AckTimeout;
            if (err) *err = "MUX_TCP_OPEN_TIMEOUT";
            const bool was_active = active_.load();
            lk.unlock();
            if (was_active) {
                std::vector<uint8_t> rp;
                WriteU32Pair(static_cast<uint32_t>(id >> 32),
                             static_cast<uint32_t>(id & 0xFFFFFFFFu), &rp);
                Send(Envelope{MessageType::TcpRst, 0, 0, rp});
            }
            return nullptr;
        }
        if (p->status != Status::Ok) {
            pending_tcp_.erase(id); flows_.erase(id);
            if (fail) *fail = (p->fail != ExpConnectFail::None)
                                  ? p->fail : MapStatus(p->status);
            if (err) *err = "MUX_TCP_OPEN_ERR:" + std::to_string(p->reason);
            return nullptr;
        }
        pending_tcp_.erase(id);
    }
    flow->opened = true;  // Release() will send a cancel RST once opened
    return flow;
}

bool MuxSessionNet::QueryDns(uint32_t resolver_net, uint16_t port_net,
                             const uint8_t* wire, size_t wire_len,
                             std::vector<uint8_t>* reply, std::string* err) {
    if (!active_.load() || !wire || wire_len == 0 || !reply) {
        if (err) *err = "MUX_DNS_BAD_ARGUMENT";
        return false;
    }
    if (dns_count() >= limits_.max_dns_outstanding) {
        if (err) *err = "MUX_DNS_LIMIT";
        return false;
    }
    const uint64_t id = NextId();
    auto p = std::make_shared<Pending>();
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_dns_[id] = p;
    }
    std::vector<uint8_t> payload;
    if (!WriteDnsQuery(id, resolver_net, port_net, wire, wire_len, &payload)) {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_dns_.erase(id);
        if (err) *err = "MUX_DNS_ENCODE";
        return false;
    }
    const Status sent = Send(Envelope{MessageType::DnsQuery, 0, 0, payload});
    if (sent != Status::Ok) {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_dns_.erase(id);
        if (err) *err = "MUX_DNS_SEND_FAILED";
        return false;
    }
    bool ok = false;
    {
        std::unique_lock<std::mutex> lk(state_mtx_);
        if (state_cv_.wait_for(lk, std::chrono::milliseconds(cfg_.op_ms),
                               [&] { return p->done; })) {
            ok = p->status == Status::Ok;
            if (ok) *reply = p->reply;
        }
        pending_dns_.erase(id);
    }
    if (!ok && err) *err = "MUX_DNS_FAILED";
    return ok;
}

bool MuxSessionNet::OpenUdp(uint64_t* context_id, std::string* err) {
    if (!active_.load() || !context_id) {
        if (err) *err = "MUX_NOT_ACTIVE";
        return false;
    }
    if (udp_count() >= limits_.max_udp_contexts) {
        if (err) *err = "MUX_UDP_LIMIT";
        return false;
    }
    const uint64_t id = NextId();
    auto p = std::make_shared<Pending>();
    auto ctx = std::make_shared<MuxUdpContext>();
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_udp_[id] = p;
        udp_[id] = ctx;
    }
    std::vector<uint8_t> payload;
    WriteU32Pair(static_cast<uint32_t>(id >> 32),
                 static_cast<uint32_t>(id & 0xFFFFFFFFu), &payload);
    const Status sent = Send(Envelope{MessageType::UdpOpen, 0, 0, payload});
    if (sent != Status::Ok) {
        std::lock_guard<std::mutex> lk(state_mtx_);
        pending_udp_.erase(id); udp_.erase(id);
        if (err) *err = "MUX_UDP_SEND_FAILED";
        return false;
    }
    bool ok = false;
    {
        std::unique_lock<std::mutex> lk(state_mtx_);
        if (state_cv_.wait_for(lk, std::chrono::milliseconds(cfg_.op_ms),
                               [&] { return p->done; }))
            ok = p->status == Status::Ok;
        pending_udp_.erase(id);
        if (!ok) udp_.erase(id);
    }
    if (ok) *context_id = id;
    else if (err) *err = "MUX_UDP_OPEN_TIMEOUT";
    return ok;
}

bool MuxSessionNet::SendUdp(uint64_t context_id, uint32_t ipv4_net,
                            uint16_t port_net, const uint8_t* data,
                            size_t len) {
    if (!active_.load()) return false;
    std::vector<uint8_t> payload;
    if (!WriteDatagram(context_id, ipv4_net, port_net, data, len,
                       limits_.max_datagram_payload, &payload)) return false;
    return Send(Envelope{MessageType::Datagram, 0, 0, payload}) == Status::Ok;
}

void MuxSessionNet::CloseUdp(uint64_t context_id) {
    std::shared_ptr<MuxUdpContext> ctx;
    {
        std::lock_guard<std::mutex> lk(state_mtx_);
        auto it = udp_.find(context_id);
        if (it == udp_.end()) return;
        ctx = it->second;
        udp_.erase(it);
    }
    {
        std::lock_guard<std::mutex> lk(ctx->mtx);
        ctx->closed = true;
        ctx->cv.notify_all();
    }
    if (!active_.load()) return;
    std::vector<uint8_t> payload;
    WriteU32Pair(static_cast<uint32_t>(context_id >> 32),
                 static_cast<uint32_t>(context_id & 0xFFFFFFFFu), &payload);
    Send(Envelope{MessageType::UdpClose, 0, 0, payload});
}

std::shared_ptr<MuxUdpContext> MuxSessionNet::UdpContext(uint64_t id) {
    std::lock_guard<std::mutex> lk(state_mtx_);
    auto it = udp_.find(id);
    return it == udp_.end() ? nullptr : it->second;
}

size_t MuxSessionNet::tcp_count() {
    std::lock_guard<std::mutex> lk(state_mtx_);
    return flows_.size();
}
size_t MuxSessionNet::dns_count() {
    std::lock_guard<std::mutex> lk(state_mtx_);
    return pending_dns_.size();
}
size_t MuxSessionNet::udp_count() {
    std::lock_guard<std::mutex> lk(state_mtx_);
    return udp_.size();
}

}  // namespace mux
}  // namespace linkhelm
