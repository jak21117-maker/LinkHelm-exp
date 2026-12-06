// v0.6.6 end-to-end proof: one authenticated LH-Mux/1 session carries
// TCP, DNS and UDP channels concurrently. CI-only; never shipped.
#include "lh_mux_net.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

using namespace linkhelm;
using namespace linkhelm::mux;

namespace {

int g_pass = 0, g_fail = 0;
void Check(bool ok, const char* what) {
    if (ok) ++g_pass;
    else { ++g_fail; std::printf("[FAIL] %s\n", what); }
}

std::vector<uint8_t> WriteU32PairResult(uint32_t a, uint32_t b) {
    std::vector<uint8_t> p;
    WriteU32Pair(a, b, &p);
    return p;
}

bool SendFrame(SOCKET s, MessageType type, const std::vector<uint8_t>& p) {
    Envelope e; e.type = type; e.payload = p;
    std::vector<uint8_t> bytes;
    if (!Encode(e, &bytes)) return false;
    size_t off = 0;
    while (off < bytes.size()) {
        int n = ::send(s, reinterpret_cast<const char*>(bytes.data() + off),
                       static_cast<int>(bytes.size() - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool RecvFrame(SOCKET s, Envelope* out) {
    uint8_t head[8];
    size_t got = 0;
    while (got < 8) {
        int n = ::recv(s, reinterpret_cast<char*>(head + got),
                       static_cast<int>(8 - got), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    bool over = false;
    const size_t len = FrameLength(head, 8, &over);
    if (over || len < 8) return false;
    std::vector<uint8_t> buf(len);
    std::memcpy(buf.data(), head, 8);
    got = 8;
    while (got < len) {
        int n = ::recv(s, reinterpret_cast<char*>(buf.data() + got),
                       static_cast<int>(len - got), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    size_t used = 0;
    return Decode(buf.data(), len, &used, out) == Status::Ok;
}

}  // namespace

int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::printf("RESULT: 0 passed, 1 failed (WSAStartup)\n");
        return 1;
    }
    // Golden vector: Winsock network-order integers must produce big-endian
    // wire bytes (127.0.0.1:80 -> 7F 00 00 01 00 50).
    {
        std::vector<uint8_t> p;
        Check(WriteTcpOpen(1, htonl(0x7F000001), htons(80), &p),
              "TCP_OPEN golden encode");
        const uint8_t expect[6] = {0x7F, 0x00, 0x00, 0x01, 0x00, 0x50};
        Check(p.size() == 14 && std::memcmp(p.data() + 8, expect, 6) == 0,
              "TCP_OPEN golden bytes");
        uint64_t id = 0; uint32_t ip = 0; uint16_t port = 0;
        Envelope e; e.type = MessageType::TcpOpen; e.payload = p;
        Check(ReadTcpOpen(e, &id, &ip, &port) && ip == htonl(0x7F000001) &&
              port == htons(80), "TCP_OPEN golden round-trip");
    }

    // Mock HostMuxServer: strict handshake, then serve all three channels
    // over the SAME accepted socket.
    SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    Check(listener != INVALID_SOCKET, "mock listener created");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    Check(bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0,
          "mock listener bound");
    int alen = sizeof(addr);
    getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &alen);
    const uint16_t port = ntohs(addr.sin_port);
    listen(listener, 1);

    std::atomic<bool> served{false};
    std::atomic<int> channels{0};
    std::thread server([&] {
        SOCKET c = ::accept(listener, nullptr, nullptr);
        if (c == INVALID_SOCKET) return;
        Envelope in;
        bool authed = false;
        while (RecvFrame(c, &in)) {
            if (in.type == MessageType::Hello) {
                HelloPayload h; h.capabilities = kCapabilityAll;
                std::vector<uint8_t> p; WriteHello(h, &p);
                SendFrame(c, MessageType::ServerHello, p);
            } else if (in.type == MessageType::Auth) {
                authed = (std::string(in.payload.begin(), in.payload.end()) ==
                          "unit:test");
                SendFrame(c, authed ? MessageType::AuthOk : MessageType::AuthFail,
                          WriteU32PairResult(77, 1));
            } else if (!authed) {
                break;
            } else if (in.type == MessageType::TcpOpen) {
                uint64_t id = 0; uint32_t ip = 0; uint16_t p = 0;
                if (!ReadTcpOpen(in, &id, &ip, &p)) continue;
                channels.fetch_add(1);
                SendFrame(c, MessageType::TcpOpenOk, WriteU32PairResult(
                    static_cast<uint32_t>(id >> 32),
                    static_cast<uint32_t>(id & 0xFFFFFFFFu)));
            } else if (in.type == MessageType::TcpData) {
                uint64_t id = 0; const uint8_t* data = nullptr; size_t n = 0;
                if (!ReadTcpData(in, &id, &data, &n)) continue;
                std::vector<uint8_t> echo(data, data + n);
                for (auto& b : echo) b = static_cast<uint8_t>(b + 1);
                std::vector<uint8_t> out;
                WriteTcpData(id, echo.data(), echo.size(), &out);
                SendFrame(c, MessageType::TcpData, out);
            } else if (in.type == MessageType::TcpFin) {
                SendFrame(c, MessageType::TcpFin, in.payload);
            } else if (in.type == MessageType::DnsQuery) {
                uint64_t id = 0; uint32_t ip = 0; uint16_t dp = 0;
                std::vector<uint8_t> wire;
                if (!ReadDnsQuery(in, &id, &ip, &dp, &wire)) continue;
                channels.fetch_add(1);
                wire[2] |= 0x80;  // QR=1
                std::vector<uint8_t> out;
                WriteDnsReply(id, 0, wire.data(), wire.size(), &out);
                SendFrame(c, MessageType::DnsReply, out);
            } else if (in.type == MessageType::UdpOpen) {
                channels.fetch_add(1);
                SendFrame(c, MessageType::UdpOpenOk, in.payload);
            } else if (in.type == MessageType::Datagram) {
                uint64_t cid = 0; uint32_t ip = 0; uint16_t dp = 0;
                std::vector<uint8_t> body;
                if (!ReadDatagram(in.payload.data(), in.payload.size(),
                                  &cid, &ip, &dp, &body)) continue;
                std::vector<uint8_t> out;
                WriteDatagram(cid, ip, dp, body.data(), body.size(), 1200, &out);
                SendFrame(c, MessageType::Datagram, out);
            }
        }
        closesocket(c);
        served.store(true);
    });

    MuxClientConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.port = port;
    cfg.user = "unit";
    cfg.pass = "test";
    cfg.op_ms = 3000;
    MuxSessionNet client(cfg);
    std::string err;
    if (!client.Start(&err)) std::fprintf(stderr, "START FAILED err=[%s]\n", err.c_str());
    Check(client.active(), "mux handshake");
    Check(client.active(), "session ACTIVE");

    ExpConnectFail fail = ExpConnectFail::None;
    auto flow = client.OpenTcp(htonl(0x7F000001), htons(80), &fail, &err);
    if (!flow) std::fprintf(stderr, "OPEN FAILED err=%s fail=%d\n", err.c_str(), (int)fail);
    Check(flow != nullptr, "real TCP flow opened on shared session");
    if (!flow) { client.Stop(); closesocket(listener); server.join();
        std::printf("RESULT: %d passed, %d failed\n", g_pass, g_fail); return 1; }
    uint8_t out[5] = {1, 2, 3, 4, 5};
    Check(flow->Send(out, sizeof(out)), "TCP bytes sent");
    uint8_t in[16]{};
    int n = flow->Recv(in, sizeof(in), 2000);
    bool echo_ok = n == 5;
    for (int i = 0; echo_ok && i < 5; ++i) echo_ok = in[i] == out[i] + 1;
    Check(echo_ok, "TCP echoed through the same session");
    flow->SendFin();

    const uint8_t query[12] = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    std::vector<uint8_t> reply;
    Check(client.QueryDns(htonl(0x08080808), htons(53), query, sizeof(query),
                          &reply, &err) && reply.size() >= 12 &&
          reply[0] == 0x12 && reply[1] == 0x34 && (reply[2] & 0x80) != 0,
          "DNS query/reply on the same session");

    uint64_t cid = 0;
    Check(client.OpenUdp(&cid, &err) && cid != 0, "UDP context on same session");
    const uint8_t dgram[4] = {9, 8, 7, 6};
    Check(client.SendUdp(cid, htonl(0x01010101), htons(443), dgram,
                         sizeof(dgram)), "UDP datagram sent");
    auto ctx = client.UdpContext(cid);
    bool udp_ok = false;
    if (ctx) {
        std::unique_lock<std::mutex> lk(ctx->mtx);
        if (ctx->cv.wait_for(lk, std::chrono::milliseconds(2000),
                             [&] { return !ctx->inbound.empty(); })) {
            auto wire = std::move(ctx->inbound.front());
            ctx->inbound.pop_front();
            uint64_t got_cid = 0; uint32_t ip = 0; uint16_t p = 0;
            std::vector<uint8_t> body;
            udp_ok = ReadDatagram(wire.data(), wire.size(), &got_cid, &ip,
                                  &p, &body) && got_cid == cid &&
                     body.size() == sizeof(dgram);
        }
    }
    Check(udp_ok, "UDP datagram returned on the same session");
    client.CloseUdp(cid);
    Check(channels.load() == 3, "all three logical channels used one session");

    flow->Release();
    client.Stop();
    closesocket(listener);
    server.join();
    Check(served.load(), "mock server observed one connection");

    WSACleanup();
    std::printf("RESULT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
