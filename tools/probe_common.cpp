// LinkHelmProbe — shared CLI, reporting and DNS wire evidence.
#include "probe_common.h"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace probe {

const char* VerdictText(Verdict v) {
    switch (v) {
        case Verdict::Pass: return "PASS";
        case Verdict::Fail: return "FAIL";
        case Verdict::Skip: return "SKIP";
        case Verdict::NotRun: return "NOT_RUN";
    }
    return "NOT_RUN";
}

void Reporter::Add(const std::string& label, Verdict verdict,
                   const std::string& detail) {
    items_.push_back(Item{label, verdict, detail});
    std::printf("[%-7s] %-52s %s\n", VerdictText(verdict), label.c_str(),
                detail.c_str());
}

bool Reporter::AnyFail() const {
    for (const auto& i : items_)
        if (i.verdict == Verdict::Fail) return true;
    return false;
}

int Reporter::ExitCode() const {
    if (AnyFail()) return 1;
    for (const auto& i : items_)
        if (i.verdict == Verdict::Skip) return 2;
    return 0;
}

void Reporter::PrintSummary(const std::string& title) const {
    int pass = 0, fail = 0, skip = 0;
    for (const auto& i : items_) {
        if (i.verdict == Verdict::Pass) ++pass;
        else if (i.verdict == Verdict::Fail) ++fail;
        else if (i.verdict == Verdict::Skip) ++skip;
    }
    std::printf("=== %s: %d PASS / %d FAIL / %d SKIP ===\n", title.c_str(),
                pass, fail, skip);
}

WsaOwner::WsaOwner() {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
}

WsaOwner::~WsaOwner() { WSACleanup(); }

static bool ReadAuthFile(const std::string& path, std::string* user,
                         std::string* pass, std::string* error) {
    FILE* f = nullptr;
    if (fopen_s(&f, path.c_str(), "r") != 0 || !f) {
        if (error) *error = "cannot open auth file";
        return false;
    }
    char a[512] = {}, b[512] = {};
    bool ok = fgets(a, sizeof(a), f) && fgets(b, sizeof(b), f);
    fclose(f);
    if (!ok) {
        if (error) *error = "auth file must contain user on line 1, password on line 2";
        return false;
    }
    auto trim = [](std::string s) {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        return s;
    };
    *user = trim(a);
    *pass = trim(b);
    return !user->empty();
}

bool ParseArgs(int argc, char** argv, Context* ctx, std::string* error) {
    if (!ctx || argc < 2) {
        if (error) *error = "missing subcommand";
        return false;
    }
    ctx->command = argv[1];
    if (ctx->command == "--help" || ctx->command == "-h") {
        if (error) *error = "help";
        return false;
    }
    if (ctx->command != "socks5" && ctx->command != "fast-ab" &&
        ctx->command != "health" && ctx->command != "driver" &&
        ctx->command != "all") {
        if (error) *error = "unknown subcommand: " + ctx->command;
        return false;
    }
    std::string auth_file;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto value = [&](std::string* out) -> bool {
            if (i + 1 >= argc) {
                if (error) *error = a + " needs a value";
                return false;
            }
            *out = argv[++i];
            return true;
        };
        if (a == "--phone") { if (!value(&ctx->phone)) return false; }
        else if (a == "--port") {
            std::string v;
            if (!value(&v)) return false;
            char* end = nullptr;
            long p = std::strtol(v.c_str(), &end, 10);
            if (p <= 0 || p > 65535 || (end && *end)) {
                if (error) *error = "bad --port";
                return false;
            }
            ctx->port = static_cast<uint16_t>(p);
        }
        else if (a == "--auth-file") { if (!value(&auth_file)) return false; }
        else if (a == "--rounds") {
            std::string v;
            if (!value(&v)) return false;
            ctx->rounds = std::atoi(v.c_str());
            if (ctx->rounds < 1 || ctx->rounds > 200) {
                if (error) *error = "--rounds must be 1..200";
                return false;
            }
        }
        else if (a == "--include-driver") ctx->include_driver = true;
        else if (a == "--verbose") ctx->verbose = true;
        else if (a == "--help" || a == "-h") {
            if (error) *error = "help";
            return false;
        }
        else {
            if (error) *error = "unknown argument: " + a;
            return false;
        }
    }
    if (!auth_file.empty()) {
        if (!ReadAuthFile(auth_file, &ctx->user, &ctx->pass, error)) return false;
    } else {
        // Protected input: environment (CI) or no-echo prompt, NEVER argv.
        const char* u = std::getenv("LH_PROBE_USER");
        const char* p = std::getenv("LH_PROBE_PASS");
        if (u) ctx->user = u;
        if (p) ctx->pass = p;
    }
    return true;
}

bool IsElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION te{};
    DWORD n = 0;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &n);
    CloseHandle(tok);
    return ok && te.TokenIsElevated != 0;
}

static bool RecvExact(SOCKET s, uint8_t* p, int n, std::string* why) {
    int done = 0;
    while (done < n) {
        int got = recv(s, reinterpret_cast<char*>(p + done), n - done, 0);
        if (got > 0) { done += got; continue; }
        if (why) *why = got == 0 ? "EOF" : "WSA " + std::to_string(WSAGetLastError());
        return false;
    }
    return true;
}

std::vector<uint8_t> MakeDnsQuery(uint16_t id) {
    const uint8_t qname[] = {3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm',
                             'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    std::vector<uint8_t> q;
    q.push_back(static_cast<uint8_t>(id >> 8));
    q.push_back(static_cast<uint8_t>(id & 0xFF));
    q.push_back(0x01); q.push_back(0x00);
    q.push_back(0x00); q.push_back(0x01);
    q.push_back(0); q.push_back(0); q.push_back(0); q.push_back(0);
    q.push_back(0); q.push_back(0);
    q.insert(q.end(), qname, qname + sizeof(qname));
    q.push_back(0x00); q.push_back(0x01);
    return q;
}

bool IsDnsResponseFor(const std::vector<uint8_t>& r,
                      const std::vector<uint8_t>& query, std::string* why) {
    if (r.size() < 12 || query.size() < 17) {
        if (why) *why = "short DNS header";
        return false;
    }
    if (r[0] != query[0] || r[1] != query[1]) {
        if (why) *why = "transaction ID mismatch";
        return false;
    }
    if ((r[2] & 0x80) == 0) {
        if (why) *why = "QR=0 (not a response)";
        return false;
    }
    if ((r[4] != 0 || r[5] < 1)) {
        if (why) *why = "QDCOUNT is not 1";
        return false;
    }
    // Question section of the query starts at 12 and ends before QTYPE/QCLASS.
    const size_t q_end = query.size() - 4;
    if (r.size() < 12 + (q_end - 12) + 4) {
        if (why) *why = "truncated question section";
        return false;
    }
    if (!std::equal(query.begin() + 12, query.begin() + q_end, r.begin() + 12)) {
        if (why) *why = "question mismatch";
        return false;
    }
    if (!std::equal(query.begin() + q_end, query.end(),
                    r.begin() + 12 + (q_end - 12))) {
        if (why) *why = "QTYPE/QCLASS mismatch";
        return false;
    }
    return true;
}

bool DnsTcpRoundTrip(SOCKET s, const std::vector<uint8_t>& query,
                     int* rtt_ms, std::string* why) {
    DWORD tmo = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo),
               sizeof(tmo));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tmo),
               sizeof(tmo));
    std::vector<uint8_t> wire;
    wire.push_back(static_cast<uint8_t>(query.size() >> 8));
    wire.push_back(static_cast<uint8_t>(query.size()));
    wire.insert(wire.end(), query.begin(), query.end());
    auto t0 = std::chrono::steady_clock::now();
    int sent = send(s, reinterpret_cast<const char*>(wire.data()),
                    static_cast<int>(wire.size()), 0);
    if (sent != static_cast<int>(wire.size())) {
        if (why) *why = "DNS query send failed: " + LastErrorText();
        return false;
    }
    uint8_t lenb[2]{};
    if (!RecvExact(s, lenb, 2, why)) return false;
    size_t n = (static_cast<size_t>(lenb[0]) << 8) | lenb[1];
    if (n < 17 || n > 4096) {
        if (why) *why = "bad DNS response length";
        return false;
    }
    std::vector<uint8_t> reply(n);
    if (!RecvExact(s, reply.data(), static_cast<int>(n), why)) return false;
    if (rtt_ms)
        *rtt_ms = static_cast<int>(std::chrono::duration_cast<
            std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return IsDnsResponseFor(reply, query, why);
}

std::string LastErrorText() {
    return "WSA " + std::to_string(WSAGetLastError());
}

}  // namespace probe
