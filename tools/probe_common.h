// LinkHelmProbe — shared CLI, reporting and wire helpers.
#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdint>
#include <string>
#include <vector>

namespace probe {

enum class Verdict { Pass, Fail, Skip, NotRun };

const char* VerdictText(Verdict v);

struct Context {
    std::string command;
    std::string phone;
    uint16_t port = 8080;
    std::string user;
    std::string pass;
    int rounds = 20;
    bool include_driver = false;
    bool verbose = false;
};

struct Item {
    std::string label;
    Verdict verdict = Verdict::NotRun;
    std::string detail;
};

class Reporter {
public:
    void Add(const std::string& label, Verdict verdict,
             const std::string& detail = "");
    int ExitCode() const;
    void PrintSummary(const std::string& title) const;
    bool AnyFail() const;

private:
    std::vector<Item> items_;
};

class WsaOwner {
public:
    WsaOwner();
    ~WsaOwner();
    WsaOwner(const WsaOwner&) = delete;
    WsaOwner& operator=(const WsaOwner&) = delete;
};

bool ParseArgs(int argc, char** argv, Context* ctx, std::string* error);
bool IsElevated();

// Strict DNS-over-TCP round trip. Verifies the exact transaction ID, QR bit,
// QDCOUNT and the full question bytes, so arbitrary data is never "success".
bool DnsTcpRoundTrip(SOCKET s, const std::vector<uint8_t>& query,
                     int* rtt_ms, std::string* why);

std::vector<uint8_t> MakeDnsQuery(uint16_t id);
bool IsDnsResponseFor(const std::vector<uint8_t>& response,
                      const std::vector<uint8_t>& query, std::string* why);
std::string LastErrorText();

}  // namespace probe
