// Shared DNS policy and wire helpers for both the engine and the UI probe.
// One construction path, one reply matcher, one candidate pool: no protocol
// logic is duplicated in the diagnostic button or the watchdog.
#pragma once

#include <cstddef>
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace linkhelm {
namespace dns {

// The single public resolver used by the in-app relay, the G0 egress check
// and the first diagnostic candidate on both ends.
constexpr char kDefaultResolver[] = "223.5.5.5";
constexpr uint16_t kPort = 53;
inline const char* const kProbePool[] = {
    "223.5.5.5", "119.29.29.29", "114.114.114.114"
};
constexpr int kProbePoolSize = 3;

// Unsigned 16-bit read: signed-char sign extension corrupts roughly half of
// all transaction IDs (e.g. 0x1280 was read as 0xFF80).
inline uint16_t ReadU16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

// RD=1, one A/IN question. Returns an empty vector on an invalid label.
std::vector<uint8_t> BuildAQuery(uint16_t id, const char* name = "example.com");

enum class Verdict {
    Ok,        // matched question, RCODE=NOERROR
    Refused,   // matched question but RCODE!=0 (NXDOMAIN/SERVFAIL/REFUSED...)
    Unmatched, // transaction id or question does not belong to this query
    Invalid    // malformed frame / opcode / QR / bounds
};
struct MatchResult {
    Verdict verdict = Verdict::Invalid;
    int rcode = -1;
};

MatchResult MatchReply(const uint8_t* reply, size_t reply_len,
                       const uint8_t* query, size_t query_len);

struct ProbeOutcome {
    bool ok = false;
    std::string server;    // resolver that produced the decisive reply
    std::string reason;    // ok / timeout / unmatched / refused / invalid ...
    int rcode = -1;
    int latency_ms = 0;
};

// One asynchronous diagnostic entry point. Every candidate shares the same
// query builder and matcher; packets from other endpoints are discarded.
ProbeOutcome ProbeUdp(const std::vector<std::string>& servers, uint16_t id,
                      int total_timeout_ms, const std::atomic<bool>* cancel = nullptr);

}  // namespace dns
}  // namespace linkhelm
