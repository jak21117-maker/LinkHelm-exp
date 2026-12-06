// LinkHelm-exp v0.6.6 - LH-Mux/1 single-session data plane.
//
// One authenticated TCP transport carries THREE independent logical channels:
//   * TCP   : one reliable logical flow per captured connection (OPEN/DATA/FIN/RST)
//   * DNS   : one short request/reply transaction per cache miss
//   * UDP   : context + unreliable DATAGRAM, isolated per application endpoint
//
// The transport is deliberately a plain socket in v0.6.6 (no QUIC library is
// bundled). ITransport remains the seam: a QUIC adapter can replace it without
// touching the flow registry or the engine. Production default stays legacy.
#pragma once

#include "exp_socks5.h"
#include "lh_mux.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace linkhelm {
namespace mux {

struct MuxClientConfig {
    std::string host;            // phone Wi-Fi Direct address
    uint16_t port = 1084;        // HostMuxServer listener
    std::string user;
    std::string pass;
    Limits limits;
    int connect_ms = 3000;
    int op_ms = 15000;
};

class MuxSessionNet;

// One logical TCP flow. Inbound bytes are queued by the session read thread;
// the TcpWorker bridge consumes them without ever touching the socket.
struct MuxFlow {
    explicit MuxFlow(MuxSessionNet* owner_in, uint64_t id_in)
        : owner(owner_in), id(id_in) {}
    MuxSessionNet* owner;
    uint64_t id;
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<std::vector<uint8_t>> inbound;
    size_t queued_bytes = 0;
    // Consumption offset inside the front chunk: Recv may return fewer bytes
    // than the chunk holds; the remainder must survive (v0.6.6 dropped it).
    size_t front_offset = 0;
    bool fin = false;
    bool rst = false;
    bool released = false;
    // Set once TCP_OPEN_OK arrived; Release() sends a cancel RST only then.
    bool opened = false;

    // >0 = bytes, 0 = peer FIN, -1 = reset/session lost, -2 = timeout.
    int Recv(uint8_t* buf, size_t cap, int timeout_ms);
    bool Send(const uint8_t* data, size_t len);
    void SendFin();
    void Release();   // idempotent: releases the server-side flow once
};

struct MuxUdpContext {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<std::vector<uint8_t>> inbound;  // wire-format DATAGRAM payload
    bool closed = false;
};

class MuxSessionNet {
public:
    explicit MuxSessionNet(MuxClientConfig cfg);
    ~MuxSessionNet();

    MuxSessionNet(const MuxSessionNet&) = delete;
    MuxSessionNet& operator=(const MuxSessionNet&) = delete;

    bool Start(std::string* err);
    void Stop();
    bool active() const { return active_.load(); }
    const Limits& limits() const { return limits_; }

    // All three calls fail fast when the session is not ACTIVE.
    std::shared_ptr<MuxFlow> OpenTcp(uint32_t ipv4_net, uint16_t port_net,
                                     ExpConnectFail* fail, std::string* err);
    bool QueryDns(uint32_t resolver_net, uint16_t port_net,
                  const uint8_t* wire, size_t wire_len,
                  std::vector<uint8_t>* reply, std::string* err);
    bool OpenUdp(uint64_t* context_id, std::string* err);
    bool SendUdp(uint64_t context_id, uint32_t ipv4_net, uint16_t port_net,
                 const uint8_t* data, size_t len);
    void CloseUdp(uint64_t context_id);
    std::shared_ptr<MuxUdpContext> UdpContext(uint64_t context_id);

    size_t tcp_count();
    size_t dns_count();
    size_t udp_count();

    // Used by MuxFlow; do not call directly.
    Status FlowSend(uint64_t flow_id, MessageType type,
                    const std::vector<uint8_t>& payload);
    // Erases the flow from the registry; notify_peer sends a cancel RST so
    // the phone stops dialing / pumping an abandoned stream.
    void FlowRelease(uint64_t flow_id, bool notify_peer);

private:
    struct Pending {
        bool done = false;
        Status status = Status::TransportError;
        ExpConnectFail fail = ExpConnectFail::None;
        uint8_t stage = 0;
        uint8_t reason = 0;
        std::vector<uint8_t> reply;
    };

    Status Send(const Envelope& msg);
    void ReadLoop();
    // One terminal transport fault: clears running/active, wakes a blocked
    // recv via shutdown, then fails every waiter exactly once.
    void FaultSession(Status status);
    void Dispatch(const Envelope& msg);
    void FailAll(Status status);
    uint64_t NextId();
    bool WaitHello(MessageType type, std::shared_ptr<Pending>* out,
                   int timeout_ms);
    static bool SendAll(SOCKET s, const uint8_t* data, size_t len);

    MuxClientConfig cfg_;
    Limits limits_;
    SOCKET sock_ = INVALID_SOCKET;
    std::atomic<bool> running_{false};
    std::atomic<bool> active_{false};
    std::atomic<uint64_t> next_id_{1};
    std::thread reader_;
    std::mutex out_mtx_;
    std::mutex state_mtx_;
    std::condition_variable state_cv_;
    std::shared_ptr<Pending> hello_wait_;
    std::shared_ptr<Pending> auth_wait_;
    std::unordered_map<uint64_t, std::shared_ptr<Pending>> pending_tcp_;
    std::unordered_map<uint64_t, std::shared_ptr<Pending>> pending_dns_;
    std::unordered_map<uint64_t, std::shared_ptr<Pending>> pending_udp_;
    std::unordered_map<uint64_t, std::shared_ptr<MuxFlow>> flows_;
    std::unordered_map<uint64_t, std::shared_ptr<MuxUdpContext>> udp_;
};

// Process-wide handle published by Start() and read by detached workers.
// Never touched after Stop() joins them.
extern std::atomic<bool> g_mux_active;
extern std::shared_ptr<MuxSessionNet> g_mux_session;

}  // namespace mux
}  // namespace linkhelm
