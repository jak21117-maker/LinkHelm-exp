// LinkHelm-exp — LH-Mux/1 application protocol implementation.
// See lh_mux.h for the design boundary. No socket, TLS or QUIC code here.
#include "lh_mux.h"

#include <algorithm>
#include <cstring>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

namespace linkhelm {
namespace mux {

namespace {

void PutU16(std::vector<uint8_t>* out, uint16_t v) {
    out->push_back(static_cast<uint8_t>(v >> 8));
    out->push_back(static_cast<uint8_t>(v & 0xFF));
}
void PutU32(std::vector<uint8_t>* out, uint32_t v) {
    out->push_back(static_cast<uint8_t>(v >> 24));
    out->push_back(static_cast<uint8_t>(v >> 16));
    out->push_back(static_cast<uint8_t>(v >> 8));
    out->push_back(static_cast<uint8_t>(v & 0xFF));
}
void PutU64(std::vector<uint8_t>* out, uint64_t v) {
    PutU32(out, static_cast<uint32_t>(v >> 32));
    PutU32(out, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}
bool GetU16(const uint8_t* p, size_t len, size_t* at, uint16_t* v) {
    if (len - *at < 2) return false;
    *v = static_cast<uint16_t>((p[*at] << 8) | p[*at + 1]);
    *at += 2;
    return true;
}
bool GetU32(const uint8_t* p, size_t len, size_t* at, uint32_t* v) {
    if (len - *at < 4) return false;
    *v = (static_cast<uint32_t>(p[*at]) << 24) |
         (static_cast<uint32_t>(p[*at + 1]) << 16) |
         (static_cast<uint32_t>(p[*at + 2]) << 8) |
         static_cast<uint32_t>(p[*at + 3]);
    *at += 4;
    return true;
}
bool GetU64(const uint8_t* p, size_t len, size_t* at, uint64_t* v) {
    uint32_t hi = 0, lo = 0;
    if (!GetU32(p, len, at, &hi) || !GetU32(p, len, at, &lo)) return false;
    *v = (static_cast<uint64_t>(hi) << 32) | lo;
    return true;
}

}  // namespace

const char* StatusText(Status s) {
    switch (s) {
        case Status::Ok: return "OK";
        case Status::BadArgument: return "BAD_ARGUMENT";
        case Status::InvalidState: return "INVALID_STATE";
        case Status::Truncated: return "TRUNCATED";
        case Status::Oversize: return "OVERSIZE";
        case Status::UnsupportedVersion: return "UNSUPPORTED_VERSION";
        case Status::UnknownCapability: return "UNKNOWN_CAPABILITY";
        case Status::UnknownContext: return "UNKNOWN_CONTEXT";
        case Status::LimitReached: return "LIMIT_REACHED";
        case Status::AuthFailed: return "AUTH_FAILED";
        case Status::TransportError: return "TRANSPORT_ERROR";
    }
    return "UNKNOWN";
}

const char* StateText(SessionState s) {
    switch (s) {
        case SessionState::Disconnected: return "DISCONNECTED";
        case SessionState::TransportReady: return "TRANSPORT_READY";
        case SessionState::Authenticating: return "AUTHENTICATING";
        case SessionState::AuthOk: return "AUTH_OK";
        case SessionState::Active: return "ACTIVE";
        case SessionState::Draining: return "DRAINING";
        case SessionState::Closed: return "CLOSED";
    }
    return "UNKNOWN";
}

static uint32_t MaxPayloadFor(MessageType type) {
    return (type == MessageType::TcpData) ? kMaxDataPayload : kMaxControlPayload;
}

bool Encode(const Envelope& in, std::vector<uint8_t>* out) {
    if (!out || in.payload.size() > MaxPayloadFor(in.type)) return false;
    out->clear();
    out->reserve(8 + in.payload.size());
    out->push_back(static_cast<uint8_t>(in.type));
    out->push_back(in.flags);
    PutU16(out, in.reserved);
    PutU32(out, static_cast<uint32_t>(in.payload.size()));
    out->insert(out->end(), in.payload.begin(), in.payload.end());
    return true;
}

size_t FrameLength(const uint8_t* data, size_t len, bool* oversize) {
    if (oversize) *oversize = false;
    if (!data || len < 8) return 0;
    uint32_t n = (static_cast<uint32_t>(data[4]) << 24) |
                 (static_cast<uint32_t>(data[5]) << 16) |
                 (static_cast<uint32_t>(data[6]) << 8) |
                 static_cast<uint32_t>(data[7]);
    const uint32_t cap = MaxPayloadFor(static_cast<MessageType>(data[0]));
    if (n > cap) {
        if (oversize) *oversize = true;
        return 0;
    }
    return 8u + n;
}

Status Decode(const uint8_t* data, size_t len, size_t* consumed, Envelope* out) {
    if (!data || !out || len < 8) return Status::Truncated;
    bool oversize = false;
    const size_t need = FrameLength(data, len, &oversize);
    if (oversize) return Status::Oversize;
    if (need == 0 || need > len) return Status::Truncated;
    const uint32_t n = static_cast<uint32_t>(need - 8);
    out->type = static_cast<MessageType>(data[0]);
    out->flags = data[1];
    out->reserved = static_cast<uint16_t>((data[2] << 8) | data[3]);
    out->payload.assign(data + 8, data + 8 + n);
    if (consumed) *consumed = need;
    return Status::Ok;
}

bool WriteHello(const HelloPayload& in, std::vector<uint8_t>* out) {
    if (!out) return false;
    out->clear();
    out->reserve(27);
    out->push_back(in.version);
    PutU16(out, in.capabilities);
    PutU32(out, in.limits.max_tcp_streams);
    PutU32(out, in.limits.max_dns_outstanding);
    PutU32(out, in.limits.max_udp_contexts);
    PutU32(out, in.limits.max_datagram_payload);
    PutU32(out, in.limits.max_concurrent_dials);
    PutU32(out, in.limits.idle_ms);
    return true;
}

bool ReadHello(const Envelope& in, HelloPayload* out, Status* status) {
    if (!out) return false;
    if (in.type != MessageType::Hello &&
        in.type != MessageType::ServerHello) {
        if (status) *status = Status::BadArgument;
        return false;
    }
    if (in.payload.size() < 27) {
        if (status) *status = Status::Truncated;
        return false;
    }
    size_t at = 0;
    const uint8_t* p = in.payload.data();
    out->version = p[at++];
    if (!GetU16(p, in.payload.size(), &at, &out->capabilities) ||
        !GetU32(p, in.payload.size(), &at, &out->limits.max_tcp_streams) ||
        !GetU32(p, in.payload.size(), &at, &out->limits.max_dns_outstanding) ||
        !GetU32(p, in.payload.size(), &at, &out->limits.max_udp_contexts) ||
        !GetU32(p, in.payload.size(), &at, &out->limits.max_datagram_payload) ||
        !GetU32(p, in.payload.size(), &at, &out->limits.max_concurrent_dials) ||
        !GetU32(p, in.payload.size(), &at, &out->limits.idle_ms)) {
        if (status) *status = Status::Truncated;
        return false;
    }
    if (out->version != kProtocolVersion) {
        if (status) *status = Status::UnsupportedVersion;
        return false;
    }
    // Unknown REQUIRED capability bits must not be silently ignored.
    if ((out->capabilities & ~kCapabilityAll) != 0) {
        if (status) *status = Status::UnknownCapability;
        return false;
    }
    if (status) *status = Status::Ok;
    return true;
}

bool WriteU32Pair(uint32_t a, uint32_t b, std::vector<uint8_t>* out) {
    if (!out) return false;
    out->clear();
    PutU32(out, a);
    PutU32(out, b);
    return true;
}

bool ReadU32Pair(const Envelope& in, uint32_t* a, uint32_t* b) {
    if (!a || !b || in.payload.size() != 8) return false;
    size_t at = 0;
    return GetU32(in.payload.data(), 8, &at, a) &&
           GetU32(in.payload.data(), 8, &at, b);
}

bool WriteTcpOpen(uint64_t flow_id, uint32_t ipv4_net, uint16_t port_net,
                  std::vector<uint8_t>* out) {
    if (!out) return false;
    out->clear();
    PutU64(out, flow_id);
    PutU32(out, ntohl(ipv4_net));
    PutU16(out, ntohs(port_net));
    return true;
}

bool ReadTcpOpen(const Envelope& in, uint64_t* flow_id, uint32_t* ipv4_net,
                 uint16_t* port_net) {
    if (in.type != MessageType::TcpOpen || in.payload.size() != 14) return false;
    size_t at = 0;
    const uint8_t* p = in.payload.data();
    if (!GetU64(p, 14, &at, flow_id) || !GetU32(p, 14, &at, ipv4_net) ||
        !GetU16(p, 14, &at, port_net)) return false;
    *ipv4_net = static_cast<uint32_t>(htonl(*ipv4_net));
    *port_net = static_cast<uint16_t>(htons(*port_net));
    return true;
}

bool WriteTcpData(uint64_t flow_id, const uint8_t* data, size_t len,
                  std::vector<uint8_t>* out) {
    if (!out || !data || len > kMaxDataPayload - 8) return false;
    out->clear();
    out->reserve(8 + len);
    PutU64(out, flow_id);
    out->insert(out->end(), data, data + len);
    return true;
}

bool ReadTcpData(const Envelope& in, uint64_t* flow_id,
                 const uint8_t** data, size_t* len) {
    if (in.type != MessageType::TcpData || !flow_id || !data || !len ||
        in.payload.size() < 8) return false;
    size_t at = 0;
    if (!GetU64(in.payload.data(), in.payload.size(), &at, flow_id)) return false;
    *data = in.payload.data() + at;
    *len = in.payload.size() - at;
    return true;
}

bool WriteDnsQuery(uint64_t query_id, uint32_t resolver_net, uint16_t port_net,
                   const uint8_t* wire, size_t wire_len,
                   std::vector<uint8_t>* out) {
    if (!out || !wire || wire_len == 0 || wire_len > kMaxControlPayload - 18)
        return false;
    out->clear();
    PutU64(out, query_id);
    PutU32(out, ntohl(resolver_net));
    PutU16(out, ntohs(port_net));
    PutU32(out, static_cast<uint32_t>(wire_len));
    out->insert(out->end(), wire, wire + wire_len);
    return true;
}

bool ReadDnsQuery(const Envelope& in, uint64_t* query_id,
                  uint32_t* resolver_net, uint16_t* port_net,
                  std::vector<uint8_t>* wire) {
    if (in.type != MessageType::DnsQuery || in.payload.size() < 19) return false;
    size_t at = 0;
    const uint8_t* p = in.payload.data();
    uint32_t n = 0;
    if (!GetU64(p, in.payload.size(), &at, query_id) ||
        !GetU32(p, in.payload.size(), &at, resolver_net) ||
        !GetU16(p, in.payload.size(), &at, port_net) ||
        !GetU32(p, in.payload.size(), &at, &n) || n == 0 ||
        in.payload.size() - at != n) return false;
    *resolver_net = static_cast<uint32_t>(htonl(*resolver_net));
    *port_net = static_cast<uint16_t>(htons(*port_net));
    wire->assign(p + at, p + at + n);
    return true;
}

bool WriteDnsReply(uint64_t query_id, uint8_t status, const uint8_t* wire,
                   size_t wire_len, std::vector<uint8_t>* out) {
    if (!out || wire_len > kMaxControlPayload - 13) return false;
    out->clear();
    PutU64(out, query_id);
    out->push_back(status);
    PutU32(out, static_cast<uint32_t>(wire_len));
    if (wire_len) out->insert(out->end(), wire, wire + wire_len);
    return true;
}

bool ReadDnsReply(const Envelope& in, uint64_t* query_id, uint8_t* status,
                  std::vector<uint8_t>* wire) {
    if (in.type != MessageType::DnsReply || in.payload.size() < 13) return false;
    size_t at = 0;
    const uint8_t* p = in.payload.data();
    uint32_t n = 0;
    if (!GetU64(p, in.payload.size(), &at, query_id)) return false;
    *status = p[at++];
    if (!GetU32(p, in.payload.size(), &at, &n) ||
        in.payload.size() - at != n) return false;
    wire->assign(p + at, p + at + n);
    return true;
}

bool WriteDatagram(uint64_t context_id, uint32_t ipv4_net, uint16_t port_net,
                   const uint8_t* payload, size_t len,
                   uint32_t max_datagram_payload, std::vector<uint8_t>* out) {
    if (!out || !payload || len == 0 || len > max_datagram_payload) return false;
    out->clear();
    PutU64(out, context_id);
    out->push_back(0x01);  // addr_type IPv4
    PutU32(out, ntohl(ipv4_net));
    PutU16(out, ntohs(port_net));
    out->insert(out->end(), payload, payload + len);
    return true;
}

bool ReadDatagram(const uint8_t* data, size_t len, uint64_t* context_id,
                  uint32_t* ipv4_net, uint16_t* port_net,
                  std::vector<uint8_t>* payload) {
    if (!data || !context_id || !ipv4_net || !port_net || !payload || len <= 15)
        return false;
    size_t at = 0;
    if (!GetU64(data, len, &at, context_id)) return false;
    if (data[at++] != 0x01) return false;
    if (!GetU32(data, len, &at, ipv4_net) ||
        !GetU16(data, len, &at, port_net)) return false;
    *ipv4_net = static_cast<uint32_t>(htonl(*ipv4_net));
    *port_net = static_cast<uint16_t>(htons(*port_net));
    payload->assign(data + at, data + len);
    return true;
}

Session::Session(ITransport* transport, const Limits& limits)
    : transport_(transport), limits_(limits) {}

Status Session::RequireActive() const {
    if (state_ != SessionState::Active) return Status::InvalidState;
    return Status::Ok;
}

uint64_t Session::NextId() {
    // v1 never reuses a context ID within a session.
    return next_id_++;
}

Status Session::Emit(MessageType type, const std::vector<uint8_t>& payload,
                     uint8_t flags) {
    if (!transport_) return Status::TransportError;
    Envelope e;
    e.type = type;
    e.flags = flags;
    e.payload = payload;
    return transport_->Send(e);
}

Status Session::SendHello(uint16_t capabilities) {
    if (state_ != SessionState::Disconnected &&
        state_ != SessionState::TransportReady) return Status::InvalidState;
    HelloPayload h;
    h.capabilities = capabilities & kCapabilityAll;
    if ((capabilities & ~kCapabilityAll) != 0) return Status::UnknownCapability;
    std::vector<uint8_t> payload;
    if (!WriteHello(h, &payload)) return Status::BadArgument;
    Status s = Emit(MessageType::Hello, payload);
    if (s != Status::Ok) return s;
    capabilities_ = h.capabilities;
    state_ = SessionState::TransportReady;
    stats_.session_open_ok.fetch_add(1);
    return Status::Ok;
}

Status Session::SendAuth(const std::string& credentials) {
    if (state_ != SessionState::TransportReady &&
        state_ != SessionState::Authenticating) return Status::InvalidState;
    if (credentials.empty() || credentials.size() > kMaxControlPayload)
        return Status::BadArgument;
    // v1 forbids 0-RTT: no business message may be sent before AUTH_OK.
    Envelope e;
    e.type = MessageType::Auth;
    e.payload.assign(credentials.begin(), credentials.end());
    Status s = transport_ ? transport_->Send(e) : Status::TransportError;
    if (s != Status::Ok) return s;
    state_ = SessionState::Authenticating;
    return Status::Ok;
}

Status Session::Activate() {
    if (state_ != SessionState::AuthOk) return Status::InvalidState;
    state_ = SessionState::Active;
    return Status::Ok;
}

Status Session::Handle(const Envelope& msg) {
    switch (msg.type) {
        case MessageType::AuthOk: {
            if (state_ != SessionState::Authenticating) return Status::InvalidState;
            uint32_t session_id = 0, nonce = 0;
            if (!ReadU32Pair(msg, &session_id, &nonce)) return Status::Truncated;
            state_ = SessionState::AuthOk;
            stats_.auth_ok.fetch_add(1);
            return Status::Ok;
        }
        case MessageType::AuthFail:
            if (state_ != SessionState::Authenticating) return Status::InvalidState;
            state_ = SessionState::Closed;
            stats_.auth_fail.fetch_add(1);
            return Status::AuthFailed;
        case MessageType::Pong: {
            uint32_t sent = 0, seen = 0;
            if (!ReadU32Pair(msg, &sent, &seen)) return Status::Truncated;
            return Status::Ok;
        }
        case MessageType::GoAway:
            if (state_ == SessionState::Active) state_ = SessionState::Draining;
            return Status::Ok;
        case MessageType::TcpOpenOk: {
            uint64_t id = 0;
            uint32_t a = 0, b = 0;
            if (!ReadU32Pair(msg, &a, &b)) return Status::Truncated;
            id = (static_cast<uint64_t>(a) << 32) | b;
            return MarkTcpOpened(id);
        }
        case MessageType::TcpOpenErr: {
            // id:u64 | stage:u8 | reason:u8; the two trailing bytes are
            // optional in v1 to tolerate early peer implementations.
            if (msg.payload.size() < 8) return Status::Truncated;
            size_t at = 0;
            uint64_t id = 0;
            if (!GetU64(msg.payload.data(), msg.payload.size(), &at, &id))
                return Status::Truncated;
            const uint8_t stage = msg.payload.size() > 8 ? msg.payload[8] : 0;
            const uint8_t reason = msg.payload.size() > 9 ? msg.payload[9] : 0;
            return MarkTcpFailed(id, stage, reason);
        }
        case MessageType::DnsReply: {
            uint64_t id = 0;
            uint8_t status = 0;
            std::vector<uint8_t> wire;
            if (!ReadDnsReply(msg, &id, &status, &wire)) return Status::Truncated;
            return MarkDnsReply(id, status, wire);
        }
        case MessageType::UdpOpenOk: {
            uint64_t id = 0;
            uint32_t a = 0, b = 0;
            if (!ReadU32Pair(msg, &a, &b)) return Status::Truncated;
            id = (static_cast<uint64_t>(a) << 32) | b;
            return MarkUdpOpened(id);
        }
        case MessageType::Datagram: {
            // DATAGRAM is a transport datagram, but tests may wrap it in a
            // control envelope with the same payload layout.
            uint64_t id = 0;
            uint32_t ip = 0;
            uint16_t port = 0;
            std::vector<uint8_t> payload;
            if (!ReadDatagram(msg.payload.data(), msg.payload.size(), &id, &ip,
                              &port, &payload)) return Status::Truncated;
            return MarkUdpReply(id, payload.data(), payload.size());
        }
        case MessageType::Ping: return Status::Ok;
        case MessageType::Hello:
        case MessageType::Auth:
        case MessageType::Error: return Status::InvalidState;
        default: return Status::BadArgument;
    }
}

Status Session::OpenTcp(uint32_t ipv4_net, uint16_t port_net, uint64_t* flow_id) {
    Status s = RequireActive();
    if (s != Status::Ok) return s;
    if (tcp_.size() >= limits_.max_tcp_streams) {
        stats_.tcp_open_fail.fetch_add(1);
        return Status::LimitReached;
    }
    if (ipv4_net == 0 || port_net == 0) return Status::BadArgument;
    std::vector<uint8_t> payload;
    const uint64_t id = NextId();
    if (!WriteTcpOpen(id, ipv4_net, port_net, &payload)) return Status::BadArgument;
    s = Emit(MessageType::TcpOpen, payload);
    if (s != Status::Ok) {
        stats_.tcp_open_fail.fetch_add(1);
        return s;
    }
    tcp_[id] = 0;
    stats_.mux_stream_open.fetch_add(1);
    if (flow_id) *flow_id = id;
    return Status::Ok;
}

Status Session::CancelTcp(uint64_t flow_id) {
    Status s = RequireActive();
    if (s != Status::Ok) return s;
    auto it = tcp_.find(flow_id);
    if (it == tcp_.end()) return Status::UnknownContext;
    tcp_.erase(it);
    stats_.tcp_open_cancel.fetch_add(1);
    return Status::Ok;
}

Status Session::QueryDns(uint32_t resolver_net, uint16_t port_net,
                         const uint8_t* wire, size_t wire_len,
                         uint64_t* query_id) {
    Status s = RequireActive();
    if (s != Status::Ok) return s;
    if (dns_.size() >= limits_.max_dns_outstanding)
        return Status::LimitReached;
    std::vector<uint8_t> payload;
    const uint64_t id = NextId();
    if (!WriteDnsQuery(id, resolver_net, port_net, wire, wire_len, &payload))
        return Status::BadArgument;
    s = Emit(MessageType::DnsQuery, payload);
    if (s != Status::Ok) {
        stats_.dns_reply_fail.fetch_add(1);
        return s;
    }
    dns_[id] = 0;
    stats_.dns_up_attempt.fetch_add(1);
    if (query_id) *query_id = id;
    return Status::Ok;
}

Status Session::OpenUdp(uint64_t* context_id) {
    Status s = RequireActive();
    if (s != Status::Ok) return s;
    if (udp_.size() >= limits_.max_udp_contexts)
        return Status::LimitReached;
    const uint64_t id = NextId();
    std::vector<uint8_t> payload;
    WriteU32Pair(static_cast<uint32_t>(id >> 32),
                 static_cast<uint32_t>(id & 0xFFFFFFFFu), &payload);
    s = Emit(MessageType::UdpOpen, payload);
    if (s != Status::Ok) {
        stats_.udp_context_fail.fetch_add(1);
        return s;
    }
    udp_[id] = 0;
    if (context_id) *context_id = id;
    return Status::Ok;
}

Status Session::SendUdp(uint64_t context_id, uint32_t ipv4_net,
                        uint16_t port_net, const uint8_t* payload, size_t len) {
    Status s = RequireActive();
    if (s != Status::Ok) return s;
    if (udp_.find(context_id) == udp_.end()) {
        stats_.unknown_context_drop.fetch_add(1);
        return Status::UnknownContext;
    }
    std::vector<uint8_t> wire;
    if (!WriteDatagram(context_id, ipv4_net, port_net, payload, len,
                       limits_.max_datagram_payload, &wire)) {
        stats_.oversize_drop.fetch_add(1);
        return Status::Oversize;
    }
    if (!transport_) return Status::TransportError;
    // DATAGRAM bypasses the 4 KiB control envelope; the transport supplies
    // message boundaries. The in-memory test transport records this wire.
    Envelope e;
    e.type = MessageType::Datagram;
    e.payload = wire;
    s = transport_->Send(e);
    if (s == Status::Ok) stats_.udp_sent.fetch_add(1);
    return s;
}

Status Session::CloseUdp(uint64_t context_id) {
    Status s = RequireActive();
    if (s != Status::Ok) return s;
    auto it = udp_.find(context_id);
    if (it == udp_.end()) return Status::UnknownContext;
    std::vector<uint8_t> payload;
    WriteU32Pair(static_cast<uint32_t>(context_id >> 32),
                 static_cast<uint32_t>(context_id & 0xFFFFFFFFu), &payload);
    udp_.erase(it);
    return Emit(MessageType::UdpClose, payload);
}

Status Session::MarkTcpOpened(uint64_t flow_id) {
    auto it = tcp_.find(flow_id);
    if (it == tcp_.end()) return Status::UnknownContext;
    it->second = 1;
    stats_.tcp_open_ok.fetch_add(1);
    return Status::Ok;
}

Status Session::MarkTcpFailed(uint64_t flow_id, uint8_t stage, uint8_t reason) {
    (void)stage;
    (void)reason;
    auto it = tcp_.find(flow_id);
    if (it == tcp_.end()) return Status::UnknownContext;
    tcp_.erase(it);
    stats_.tcp_open_fail.fetch_add(1);
    return Status::Ok;
}

Status Session::MarkDnsReply(uint64_t query_id, uint8_t status,
                             const std::vector<uint8_t>& wire) {
    auto it = dns_.find(query_id);
    if (it == dns_.end()) {
        stats_.unknown_context_drop.fetch_add(1);
        return Status::UnknownContext;
    }
    dns_.erase(it);
    if (status == 0 && !wire.empty()) stats_.dns_reply_ok.fetch_add(1);
    else stats_.dns_reply_fail.fetch_add(1);
    return Status::Ok;
}

Status Session::MarkUdpOpened(uint64_t context_id) {
    auto it = udp_.find(context_id);
    if (it == udp_.end()) return Status::UnknownContext;
    it->second = 1;
    stats_.udp_context_ok.fetch_add(1);
    return Status::Ok;
}

Status Session::MarkUdpReply(uint64_t context_id, const uint8_t* payload,
                             size_t len) {
    if (udp_.find(context_id) == udp_.end()) {
        stats_.unknown_context_drop.fetch_add(1);
        return Status::UnknownContext;
    }
    if (!payload || len == 0) return Status::BadArgument;
    stats_.udp_reply.fetch_add(1);
    return Status::Ok;
}

Status Session::Ping(uint32_t nonce) {
    if (state_ != SessionState::Active) return Status::InvalidState;
    std::vector<uint8_t> payload;
    WriteU32Pair(nonce, 0, &payload);
    return Emit(MessageType::Ping, payload);
}

Status Session::GoAway(uint8_t reason) {
    if (state_ != SessionState::Active && state_ != SessionState::Draining)
        return Status::InvalidState;
    std::vector<uint8_t> payload;
    WriteU32Pair(reason, 0, &payload);
    state_ = SessionState::Draining;
    Status s = Emit(MessageType::GoAway, payload);
    if (s == Status::Ok) state_ = SessionState::Closed;
    return s;
}

void Session::Lost() {
    stats_.session_lost.fetch_add(1);
    state_ = SessionState::Closed;
    tcp_.clear();
    dns_.clear();
    udp_.clear();
}

bool Session::HasFlow(FlowKind kind, uint64_t id) const {
    if (kind == FlowKind::Tcp) return tcp_.find(id) != tcp_.end();
    if (kind == FlowKind::Dns) return dns_.find(id) != dns_.end();
    return udp_.find(id) != udp_.end();
}

TransportMode ParseTransportMode(const std::wstring& value) {
    if (value == L"mux") return TransportMode::Mux;
    if (value == L"auto") return TransportMode::Auto;
    return TransportMode::Legacy;
}

const char* TransportModeText(TransportMode mode) {
    switch (mode) {
        case TransportMode::Legacy: return "legacy";
        case TransportMode::Mux: return "mux";
        case TransportMode::Auto: return "auto";
    }
    return "legacy";
}

}  // namespace mux
}  // namespace linkhelm
