// LH-Mux/1 protocol regression tests (CI only; never shipped in win64.zip).
#include "lh_mux.h"

#ifdef _WIN32
#include <winsock2.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#endif

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace linkhelm::mux;

namespace {

int g_pass = 0, g_fail = 0;

void Check(bool ok, const char* what) {
    if (ok) { ++g_pass; }
    else { ++g_fail; std::printf("[FAIL] %s\n", what); }
}

class RecordingTransport : public ITransport {
public:
    Status Send(const Envelope& msg) override {
        if (msg.payload.size() > kMaxControlPayload) return Status::Oversize;
        sent.push_back(msg);
        return Status::Ok;
    }
    void Close() override { closed = true; }
    std::vector<Envelope> sent;
    bool closed = false;
};

Envelope Wrap(MessageType t, const std::vector<uint8_t>& payload) {
    Envelope e;
    e.type = t;
    e.payload = payload;
    return e;
}

void Authenticate(Session& s, const char* cred = "unit:test") {
    Check(s.SendHello(kCapabilityAll) == Status::Ok, "HELLO accepted");
    Check(s.state() == SessionState::TransportReady, "HELLO state");
    Check(s.SendAuth(cred) == Status::Ok, "AUTH accepted");
    uint32_t a = 1, b = 2;
    std::vector<uint8_t> p;
    WriteU32Pair(a, b, &p);
    Check(s.Handle(Wrap(MessageType::AuthOk, p)) == Status::Ok, "AUTH_OK");
    Check(s.state() == SessionState::AuthOk, "AUTH_OK state");
    Check(s.Activate() == Status::Ok, "ACTIVATE");
    Check(s.state() == SessionState::Active, "ACTIVE state");
}

}  // namespace

int main() {
    // 1. Envelope framing: exact, concatenated and truncated reads.
    {
        Envelope e;
        e.type = MessageType::Ping;
        e.flags = 0xA5;
        e.reserved = 0x1234;
        e.payload = {1, 2, 3, 4, 5};
        std::vector<uint8_t> wire;
        Check(Encode(e, &wire), "encode frame");
        Check(wire.size() == 13, "frame size = 8 + payload");
        bool over = false;
        Check(FrameLength(wire.data(), wire.size(), &over) == 13 && !over,
              "frame length");
        size_t used = 0;
        Envelope decoded;
        Check(Decode(wire.data(), wire.size(), &used, &decoded) == Status::Ok &&
              used == 13 && decoded.type == MessageType::Ping &&
              decoded.flags == 0xA5 && decoded.reserved == 0x1234 &&
              decoded.payload == e.payload, "round-trip envelope");
        Check(Decode(wire.data(), 12, &used, &decoded) == Status::Truncated,
              "truncated frame rejected");
        wire.insert(wire.end(), wire.begin(), wire.end());
        Check(Decode(wire.data(), wire.size(), &used, &decoded) == Status::Ok &&
              used == 13, "first frame of concatenated stream");
    }

    // 2. Oversize is rejected BEFORE allocation.
    {
        uint8_t head[8] = {0x01, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF};
        bool over = false;
        Check(FrameLength(head, sizeof(head), &over) == 0 && over,
              "oversize declared length detected");
        Envelope big;
        big.type = MessageType::Ping;
        big.payload.resize(kMaxControlPayload + 1);
        std::vector<uint8_t> out;
        Check(!Encode(big, &out) && out.empty(), "oversize encode rejected");
    }

    // 3. Strict HELLO validation: version, capability bits, truncation.
    {
        HelloPayload h;
        std::vector<uint8_t> p;
        Check(WriteHello(h, &p), "write HELLO");
        Envelope e = Wrap(MessageType::Hello, p);
        HelloPayload got;
        Status st = Status::Ok;
        Check(ReadHello(e, &got, &st) && st == Status::Ok &&
              got.version == kProtocolVersion, "read HELLO");
        p[0] = 9;
        e.payload = p;
        Check(!ReadHello(e, &got, &st) && st == Status::UnsupportedVersion,
              "unknown version rejected");
        p[0] = kProtocolVersion;
        p[2] = 0x80;
        e.payload = p;
        Check(!ReadHello(e, &got, &st) && st == Status::UnknownCapability,
              "unknown required capability rejected");
        e.payload.assign(p.begin(), p.end() - 1);
        Check(!ReadHello(e, &got, &st) && st == Status::Truncated,
              "truncated HELLO rejected");
    }

    // 4. One authenticated session multiplexes TCP + DNS + UDP contexts.
    {
        RecordingTransport io;
        Session s(&io);
        Authenticate(s);

        uint64_t tcp1 = 0, tcp2 = 0;
        uint32_t ip = 0x0100007Fu;  // 127.0.0.1 network order
        Check(s.OpenTcp(ip, 0x5000, &tcp1) == Status::Ok && tcp1 != 0,
              "TCP flow 1 opened");
        Check(s.OpenTcp(ip, 0x5001, &tcp2) == Status::Ok && tcp2 != tcp1,
              "TCP flow 2 has a distinct id");
        Check(s.tcp_count() == 2 && s.HasFlow(Session::FlowKind::Tcp, tcp1),
              "both TCP flows tracked");

        uint64_t fid = 0;
        uint32_t a = 0;
        uint16_t port = 0;
        for (const auto& msg : io.sent) {
            if (msg.type == MessageType::TcpOpen) {
                Check(ReadTcpOpen(msg, &fid, &a, &port), "TCP_OPEN parses");
            }
        }
        (void)tcp2;

        std::vector<uint8_t> p;
        WriteU32Pair(static_cast<uint32_t>(tcp1 >> 32),
                     static_cast<uint32_t>(tcp1 & 0xFFFFFFFFu), &p);
        Check(s.Handle(Wrap(MessageType::TcpOpenOk, p)) == Status::Ok,
              "TCP_OPEN_OK accepted");
        Check(s.stats().tcp_open_ok.load() == 1, "TCP open counted once");

        const uint8_t query[] = {0x12, 0x34, 0x01, 0x00};
        uint64_t qid = 0;
        Check(s.QueryDns(ip, 0x0035, query, sizeof(query), &qid) == Status::Ok,
              "DNS query opened on same session");
        Check(s.stats().dns_up_attempt.load() == 1, "DNS attempt counted");

        uint64_t ctx = 0;
        Check(s.OpenUdp(&ctx) == Status::Ok && ctx != 0, "UDP context opened");
        const uint8_t udp[] = {9, 8, 7};
        Check(s.SendUdp(ctx, ip, 0x3039, udp, sizeof(udp)) == Status::Ok,
              "UDP datagram sent on same session");
        Check(s.stats().udp_sent.load() == 1, "UDP send counted");
        Check(s.CloseUdp(ctx) == Status::Ok && !s.HasFlow(Session::FlowKind::Udp, ctx),
              "UDP context closed");
        Check(s.SendUdp(ctx, ip, 0x3039, udp, sizeof(udp)) == Status::UnknownContext,
              "closed context rejected");
        Check(s.stats().unknown_context_drop.load() == 1,
              "unknown context dropped and counted");

        // A session loss terminates all flows without counting target dials.
        s.Lost();
        Check(s.state() == SessionState::Closed && s.tcp_count() == 0 &&
              s.dns_count() == 0 && s.udp_count() == 0, "session loss clears flows");
        Check(s.stats().session_lost.load() == 1, "session loss counted once");
        Check(s.OpenTcp(ip, 0x5002, &fid) == Status::InvalidState,
              "closed session cannot open flows");
    }

    // 5. No 0-RTT: business messages are rejected before AUTH_OK.
    {
        RecordingTransport io;
        Session s(&io);
        Check(s.SendHello(kCapabilityAll) == Status::Ok, "HELLO before auth");
        uint64_t id = 0;
        Check(s.OpenTcp(0x0100007Fu, 0x5000, &id) == Status::InvalidState,
              "TCP rejected before auth");
        Check(s.OpenUdp(&id) == Status::InvalidState,
              "UDP rejected before auth");
        Check(io.sent.size() == 1 && io.sent[0].type == MessageType::Hello,
              "no business bytes sent pre-auth");
    }

    // 6. DATAGRAM bounds and context routing header.
    {
        std::vector<uint8_t> wire;
        const uint8_t p[] = {1, 2, 3};
        Check(WriteDatagram(42, 0x0100007Fu, 0x3039, p, sizeof(p), 1200, &wire),
              "encode datagram");
        Check(wire.size() == 15 + sizeof(p), "datagram header size");
        uint64_t cid = 0;
        uint32_t ip = 0;
        uint16_t port = 0;
        std::vector<uint8_t> body;
        Check(ReadDatagram(wire.data(), wire.size(), &cid, &ip, &port, &body) &&
              cid == 42 && ip == 0x0100007Fu && port == 0x3039 &&
              body.size() == sizeof(p), "decode datagram");
        std::vector<uint8_t> huge(1201, 7);
        Check(!WriteDatagram(42, ip, port, huge.data(), huge.size(), 1200, &wire),
              "oversize datagram rejected");
        Check(!ReadDatagram(wire.data(), 8, &cid, &ip, &port, &body),
              "truncated datagram rejected");
    }

    // 7. TransportMode default is legacy and never implies active Mux.
    {
        Check(ParseTransportMode(L"") == TransportMode::Legacy,
              "empty mode = legacy");
        Check(ParseTransportMode(L"mux") == TransportMode::Mux, "mux mode");
        Check(std::string(TransportModeText(TransportMode::Legacy)) == "legacy",
              "legacy label");
    }

    // ------------------------------------------------ golden wire vectors
    // Fixed bytes from the v0.6.7 review (table 5). These vectors are the
    // shared contract with the Android unit test MuxProtocolGoldenTest.kt;
    // editing one side without the other must fail CI.
    {
        // TCP_OPEN for 127.0.0.1:80 -> id:u64(0) | 7F 00 00 01 | 00 50
        std::vector<uint8_t> p;
        Check(WriteTcpOpen(0, htonl(0x7F000001u), htons(80), &p),
              "TCP_OPEN encode");
        const std::vector<uint8_t> expect_open = {
            0, 0, 0, 0, 0, 0, 0, 0, 0x7F, 0x00, 0x00, 0x01, 0x00, 0x50};
        Check(p == expect_open, "TCP_OPEN golden bytes 7F000001:0050");

        // DNS_QUERY header is 18 bytes (8+4+2+4); wire_len fills the rest.
        const std::vector<uint8_t> dns = {1, 2, 3, 4, 5, 6, 7, 8};
        Check(WriteDnsQuery(0x0102030405060708ull, htonl(0x08080808u),
                            htons(53), dns.data(), dns.size(), &p),
              "DNS_QUERY encode");
        Check(p.size() == 18 + dns.size(), "DNS_QUERY payload = 18 + wire");
        Check(p[8] == 0x08 && p[11] == 0x08 && p[12] == 0x00 && p[13] == 0x35,
              "DNS_QUERY resolver 8.8.8.8:53 on the wire");

        // UDP DATAGRAM for 1.2.3.4:443 -> 01 02 03 04 01 BB (review table 5).
        const std::vector<uint8_t> payload = {0xDE, 0xAD};
        Check(WriteDatagram(42, htonl(0x01020304u), htons(443),
                            payload.data(), payload.size(), 1200, &p),
              "DATAGRAM encode");
        const std::vector<uint8_t> expect_dg = {
            0, 0, 0, 0, 0, 0, 0, 42, 0x01,
            0x01, 0x02, 0x03, 0x04, 0x01, 0xBB, 0xDE, 0xAD};
        Check(p == expect_dg, "DATAGRAM golden bytes 01020304:01BB");

        // Decode side: ReadTcpOpen must return network-order values so the
        // caller keeps its htonl/htons API unchanged.
        uint64_t fid = 99; uint32_t ip = 0; uint16_t port = 0;
        Envelope e = Wrap(MessageType::TcpOpen, expect_open);
        Check(ReadTcpOpen(e, &fid, &ip, &port), "TCP_OPEN decode");
        Check(ntohl(ip) == 0x7F000001u && ntohs(port) == 80,
              "TCP_OPEN decode yields 127.0.0.1:80 in network order");
    }

    std::printf("RESULT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
