// LinkHelm-exp — SOCKS5 client (RFC 1928/1929).
// The Android Host is the SOCKS5 server; this client uses method 0x02.
// No exceptions (-fno-exceptions): every failure returns a code + error text.
#pragma once

#include <winsock2.h>

#include <chrono>
#include <cstdint>
#include <string>

namespace linkhelm {

struct ExpAuth {
    std::string user;
    std::string pass;
};

// Failure reason of one CONNECT attempt. Two disjoint groups: the target
// refused/failed upstream (normal business traffic), or the proxy link itself
// failed. The engine counts them separately so one slow target is never
// reported as a phone-wide outage.
enum class ExpConnectFail {
    None,
    // Upstream / target-side: the phone accepted our request and reported a
    // REP code derived from its own connect exception.
    UpstreamTimeout,      // REP=0x06 TTL_EXPIRED (phone's 15 s dial expired)
    UpstreamRefused,      // REP=0x05 CONNECTION_REFUSED
    UpstreamUnreachable,  // REP=0x03/0x04 network/host unreachable
    UpstreamGeneral,      // REP=0x01/0x07/0x08 other SOCKS5 REP codes
    // Link-side: the phone / SOCKS5 path itself did not work.
    Dial,                 // TCP connect to the phone failed
    Auth,                 // greeting or username/password rejected
    Protocol,             // malformed SOCKS5 frame
    ReplyTimeout,         // PC did not receive the full reply in 18 s
    ReplyEof,
    Io
};

// Shared fixed-length I/O with the engine's DNS path; a partial send/recv is
// retried until the exact byte count is transferred or an error occurs.
bool ExpSendAll(SOCKET s, const uint8_t* buf, int len);
bool ExpRecvAll(SOCKET s, uint8_t* buf, int len);
// Exact-length read bounded by ONE absolute monotonic deadline (DNS path).
bool ExpRecvAllUntil(SOCKET s, uint8_t* buf, int len,
                     std::chrono::steady_clock::time_point deadline);

// Quick reachability + auth probe (greeting + RFC1929, no CONNECT).
bool ExpSocks5Precheck(const std::string& phone_ip, uint16_t phone_port,
                       const ExpAuth& auth, std::string* err);

// Full CONNECT to a public DNS resolver with a short budget — proves the
// phone's cellular uplink reaches the Internet, not only TCP:8080.
bool ExpSocks5Liveness(const std::string& phone_ip, uint16_t phone_port,
                       const ExpAuth& auth, std::string* err);

// Per-stage timing of one SOCKS5 dial, in milliseconds.
struct ExpSocks5Timing {
    int tcp_ms = 0;
    int auth_ms = 0;
    int connect_ms = 0;
    int total_ms = 0;
};

// Dial the phone SOCKS5 and CONNECT to dst (network-order ip:port).
// *fail, when provided, receives the classified reason for a failure.
SOCKET ExpSocks5TcpConnect(const std::string& phone_ip, uint16_t phone_port,
                           const ExpAuth& auth, uint32_t dst_ip_net,
                           uint16_t dst_port_net, std::string* err,
                           ExpSocks5Timing* timing = nullptr,
                           uint32_t* local_ip_net = nullptr,
                           ExpConnectFail* fail = nullptr);

// Pipelined greeting + auth + CONNECT in one write; serial fallback is above.
SOCKET ExpSocks5TcpConnectFast(const std::string& phone_ip, uint16_t phone_port,
                               const ExpAuth& auth, uint32_t dst_ip_net,
                               uint16_t dst_port_net, std::string* err,
                               ExpSocks5Timing* timing = nullptr,
                               uint32_t* local_ip_net = nullptr,
                               ExpConnectFail* fail = nullptr);

struct ExpUdpAssoc {
    SOCKET ctrl = INVALID_SOCKET;   // TCP control connection (owns the assoc)
    SOCKET udp = INVALID_SOCKET;    // UDP socket used to talk to the relay
    uint32_t relay_ip = 0;          // network order (phone ip when BND.IP==0)
    uint16_t relay_port = 0;        // network order, advisory only
    bool relay_unspecified = false;
};

bool ExpSocks5UdpAssociate(const std::string& phone_ip, uint16_t phone_port,
                           const ExpAuth& auth, ExpUdpAssoc* out,
                           std::string* err);

bool ExpSocks5UdpSend(const ExpUdpAssoc& a, uint32_t dst_ip_net,
                      uint16_t dst_port_net, const uint8_t* payload, int len);

// >0: payload length; 0: timeout; -1: fatal socket error;
// -2..-5: malformed / foreign / fragmented / non-IPv4 datagram (skip, live on).
int ExpSocks5UdpRecv(const ExpUdpAssoc& a, uint32_t* src_ip_net,
                     uint16_t* src_port_net, uint8_t* buf, int buf_len);

bool ExpSocks5UdpCtrlAlive(const ExpUdpAssoc& a);
void ExpSocks5UdpClose(ExpUdpAssoc* a);

}  // namespace linkhelm
