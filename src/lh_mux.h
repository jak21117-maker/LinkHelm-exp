// LinkHelm-exp — LH-Mux/1 application-layer protocol (experimental backend).
//
// Design boundary (see the v0.6.4 review, sections 12-17):
//   * QUIC/TLS remains the recommended transport. This file defines only the
//     LinkHelm application messages that run on an already authenticated
//     transport; it never implements its own reliable byte stream.
//   * The production data plane stays legacy by default. TransportMode is
//     parsed for observability; switching the forwarder needs a separate
//     dual-platform QUIC POC and is NOT enabled here.
//   * One authenticated session multiplexes TCP streams, DNS short streams
//     and UDP DATAGRAM contexts. Each logical flow is billed separately.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace linkhelm {
namespace mux {

constexpr uint8_t kProtocolVersion = 1;
constexpr uint32_t kMaxControlPayload = 4096;
// TCP stream frames carry raw application bytes; they are NOT control
// messages and need a separate ceiling. 64 KiB keeps a single frame well
// inside a typical TCP segment while limiting per-frame allocation.
constexpr uint32_t kMaxDataPayload = 64 * 1024;
constexpr uint32_t kDefaultDatagramPayload = 1200;  // QUIC-safe starting point
constexpr size_t kMaxTcpStreams = 400;
constexpr size_t kMaxDnsOutstanding = 64;
constexpr size_t kMaxUdpContexts = 256;
constexpr uint16_t kCapabilityTcp = 0x0001;
constexpr uint16_t kCapabilityDns = 0x0002;
constexpr uint16_t kCapabilityUdpDatagram = 0x0004;
constexpr uint16_t kCapabilityAll =
    kCapabilityTcp | kCapabilityDns | kCapabilityUdpDatagram;

// Control envelope: type:u8 | flags:u8 | reserved:u16 | length:u32 | payload.
enum class MessageType : uint8_t {
    Hello = 0x01,
    Auth = 0x02,
    AuthOk = 0x03,
    AuthFail = 0x04,
    Ping = 0x05,
    Pong = 0x06,
    GoAway = 0x07,
    Error = 0x08,
    TcpOpen = 0x10,
    TcpOpenOk = 0x11,
    TcpOpenErr = 0x12,
    TcpFin = 0x13,
    // v0.6.6: real data-plane frames on the single authenticated session.
    // TcpData payload = flow_id:u64 | bytes; FIN/RST use u32Pair(flow_id).
    TcpData = 0x14,
    TcpRst = 0x15,
    ServerHello = 0x16,   // server -> client, effective negotiated limits
    DnsQuery = 0x20,
    DnsReply = 0x21,
    UdpOpen = 0x30,
    UdpOpenOk = 0x31,
    UdpClose = 0x32,
    UdpCloseAck = 0x33,
    Datagram = 0x34,
    Invalid = 0xFF
};

// DISCONNECTED -> TRANSPORT_READY -> AUTHENTICATING -> AUTH_OK -> ACTIVE
//               -> DRAINING -> CLOSED.  No transition may skip AUTH_OK.
enum class SessionState {
    Disconnected,
    TransportReady,
    Authenticating,
    AuthOk,
    Active,
    Draining,
    Closed
};

enum class Status {
    Ok,
    BadArgument,
    InvalidState,
    Truncated,
    Oversize,
    UnsupportedVersion,
    UnknownCapability,
    UnknownContext,
    LimitReached,
    AuthFailed,
    TransportError
};

const char* StatusText(Status s);
const char* StateText(SessionState s);

struct Envelope {
    MessageType type = MessageType::Invalid;
    uint8_t flags = 0;
    uint16_t reserved = 0;
    std::vector<uint8_t> payload;
};

struct Limits {
    uint32_t max_tcp_streams = static_cast<uint32_t>(kMaxTcpStreams);
    uint32_t max_dns_outstanding = static_cast<uint32_t>(kMaxDnsOutstanding);
    uint32_t max_udp_contexts = static_cast<uint32_t>(kMaxUdpContexts);
    uint32_t max_datagram_payload = kDefaultDatagramPayload;
    uint32_t max_concurrent_dials = 16;
    uint32_t idle_ms = 30000;
};

struct HelloPayload {
    uint8_t version = kProtocolVersion;
    uint16_t capabilities = kCapabilityAll;
    Limits limits;
};

// Encode with strict bounds. Returns false only for an oversize payload.
bool Encode(const Envelope& in, std::vector<uint8_t>* out);

// 0 = header not complete yet; otherwise the FULL frame length including the
// 8-byte header. A declared length above kMaxControlPayload returns 0 and sets
// *oversize — callers must close the transport, never allocate the payload.
size_t FrameLength(const uint8_t* data, size_t len, bool* oversize);

// Decode one complete frame. Trailing bytes are reported in *consumed.
Status Decode(const uint8_t* data, size_t len, size_t* consumed, Envelope* out);

// Structured payload helpers. All of them validate lengths BEFORE reading.
bool WriteHello(const HelloPayload& in, std::vector<uint8_t>* out);
bool ReadHello(const Envelope& in, HelloPayload* out, Status* status);
bool WriteU32Pair(uint32_t a, uint32_t b, std::vector<uint8_t>* out);
bool ReadU32Pair(const Envelope& in, uint32_t* a, uint32_t* b);
// Endpoint arguments use WINSOCK NETWORK ORDER (htonl/htons result) so callers
// can pass capture-loop values unchanged. Wire bytes are always big-endian.
bool WriteTcpOpen(uint64_t flow_id, uint32_t ipv4_net, uint16_t port_net,
                  std::vector<uint8_t>* out);
bool ReadTcpOpen(const Envelope& in, uint64_t* flow_id, uint32_t* ipv4_net,
                 uint16_t* port_net);
bool WriteTcpData(uint64_t flow_id, const uint8_t* data, size_t len,
                  std::vector<uint8_t>* out);
bool ReadTcpData(const Envelope& in, uint64_t* flow_id,
                 const uint8_t** data, size_t* len);
bool WriteDnsQuery(uint64_t query_id, uint32_t resolver_net, uint16_t port_net,
                   const uint8_t* wire, size_t wire_len,
                   std::vector<uint8_t>* out);
bool ReadDnsQuery(const Envelope& in, uint64_t* query_id,
                  uint32_t* resolver_net, uint16_t* port_net,
                  std::vector<uint8_t>* wire);
bool WriteDnsReply(uint64_t query_id, uint8_t status, const uint8_t* wire,
                   size_t wire_len, std::vector<uint8_t>* out);
bool ReadDnsReply(const Envelope& in, uint64_t* query_id, uint8_t* status,
                  std::vector<uint8_t>* wire);

// UDP DATAGRAM payload: context_id:u64 | addr_type:u8(=1) | ipv4:4 |
// port:u16(net) | payload:rest. Boundaries come from the transport; this is
// only the in-datagram routing header.
bool WriteDatagram(uint64_t context_id, uint32_t ipv4_net, uint16_t port_net,
                   const uint8_t* payload, size_t len,
                   uint32_t max_datagram_payload, std::vector<uint8_t>* out);
bool ReadDatagram(const uint8_t* data, size_t len, uint64_t* context_id,
                  uint32_t* ipv4_net, uint16_t* port_net,
                  std::vector<uint8_t>* payload);

struct MuxStats {
    std::atomic<uint64_t> session_open_ok{0};
    std::atomic<uint64_t> session_open_fail{0};
    std::atomic<uint64_t> auth_ok{0};
    std::atomic<uint64_t> auth_fail{0};
    std::atomic<uint64_t> session_lost{0};
    std::atomic<uint64_t> ping_timeout{0};
    std::atomic<uint64_t> tcp_open_ok{0};
    std::atomic<uint64_t> tcp_open_fail{0};
    std::atomic<uint64_t> tcp_open_cancel{0};
    std::atomic<uint64_t> dns_reply_ok{0};
    std::atomic<uint64_t> dns_reply_fail{0};
    std::atomic<uint64_t> dns_reply_cancel{0};
    std::atomic<uint64_t> udp_context_ok{0};
    std::atomic<uint64_t> udp_context_fail{0};
    std::atomic<uint64_t> udp_context_cancel{0};
    std::atomic<uint64_t> mux_stream_open{0};
    std::atomic<uint64_t> dns_up_attempt{0};
    std::atomic<uint64_t> udp_sent{0};
    std::atomic<uint64_t> udp_reply{0};
    std::atomic<uint64_t> oversize_drop{0};
    std::atomic<uint64_t> unknown_context_drop{0};
    std::atomic<uint64_t> legacy_handshake_attempt{0};
    std::atomic<uint64_t> fast_attempt{0};
    std::atomic<uint64_t> fast_fallback{0};
};

// Transport adapter. A QUIC implementation supplies Send/Close; the protocol
// core never assumes stream reliability or owns the underlying socket.
class ITransport {
public:
    virtual ~ITransport() = default;
    virtual Status Send(const Envelope& msg) = 0;
    virtual void Close() = 0;
};

// Protocol state machine and flow table. One instance == one authenticated
// physical session. IDs are monotonic per session and never reused.
class Session {
public:
    explicit Session(ITransport* transport, const Limits& limits = {});

    SessionState state() const { return state_; }
    const Limits& limits() const { return limits_; }
    MuxStats& stats() { return stats_; }

    // Client side. HELLO before AUTH; no 0-RTT business data (replay safety).
    Status SendHello(uint16_t capabilities);
    Status SendAuth(const std::string& credentials);
    Status Activate();

    // Process peer messages. Updates state and leaf statistics.
    Status Handle(const Envelope& msg);

    // Business API — all fail in any state other than Active.
    Status OpenTcp(uint32_t ipv4_net, uint16_t port_net, uint64_t* flow_id);
    Status CancelTcp(uint64_t flow_id);
    Status QueryDns(uint32_t resolver_net, uint16_t port_net,
                    const uint8_t* wire, size_t wire_len, uint64_t* query_id);
    Status OpenUdp(uint64_t* context_id);
    Status SendUdp(uint64_t context_id, uint32_t ipv4_net, uint16_t port_net,
                   const uint8_t* payload, size_t len);
    Status CloseUdp(uint64_t context_id);

    // Local verdict helpers used by peer handlers and tests.
    Status MarkTcpOpened(uint64_t flow_id);
    Status MarkTcpFailed(uint64_t flow_id, uint8_t stage, uint8_t reason);
    Status MarkDnsReply(uint64_t query_id, uint8_t status,
                        const std::vector<uint8_t>& wire);
    Status MarkUdpOpened(uint64_t context_id);
    Status MarkUdpReply(uint64_t context_id, const uint8_t* payload, size_t len);

    Status Ping(uint32_t nonce);
    Status GoAway(uint8_t reason);
    void Lost();

    size_t tcp_count() const { return tcp_.size(); }
    size_t dns_count() const { return dns_.size(); }
    size_t udp_count() const { return udp_.size(); }

    enum class FlowKind { Tcp, Dns, Udp };
    bool HasFlow(FlowKind kind, uint64_t id) const;

private:
    Status RequireActive() const;
    Status Emit(MessageType type, const std::vector<uint8_t>& payload,
                uint8_t flags = 0);
    uint64_t NextId();

    ITransport* transport_;
    Limits limits_;
    SessionState state_ = SessionState::Disconnected;
    uint64_t next_id_ = 1;
    uint16_t capabilities_ = 0;
    MuxStats stats_;
    std::unordered_map<uint64_t, uint8_t> tcp_;   // flow_id -> stage
    std::unordered_map<uint64_t, uint8_t> dns_;   // query_id -> state
    std::unordered_map<uint64_t, uint8_t> udp_;   // context_id -> state
};

// Parsed from exp_policy.ini. Never switches the production data plane by
// itself: only an explicitly enabled Mux backend may consume this value.
enum class TransportMode { Legacy, Mux, Auto };
TransportMode ParseTransportMode(const std::wstring& value);
const char* TransportModeText(TransportMode mode);

}  // namespace mux
}  // namespace linkhelm
