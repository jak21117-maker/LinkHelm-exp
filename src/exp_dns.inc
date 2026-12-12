// Private engine implementation fragment: DNS validation, cache and pool.
// Shares the same engine namespace and existing exchange helpers.
// A small positive-answer cache keeps pages resolving without paying a full
// SOCKS5 TCP dial + exchange per query. Fresh entries only — expired answers
// are deleted on sight and never served.
struct DnsCacheEntry {
    std::vector<uint8_t> reply;  // stored as sent; ID patched at serve time
    int64_t fetched_ms = 0;      // steady_clock epoch ms
    int64_t ttl_ms = 0;
};

struct DnsCache {
    std::mutex mtx;
    std::map<std::string, DnsCacheEntry> map;
};

static int64_t DnsCacheNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Bounded walk over one (possibly compressed) domain name starting at off.
// Returns the offset AFTER the name in the stream, or -1 on malformed input:
// out-of-range data, a pointer that does not point strictly backwards inside
// the frame, reserved label types (top bits 01/10), or an over-nested name.
// Pointers are validated, never followed — the walk only needs where the
// name ends.
static int DnsSkipName(const uint8_t* d, size_t len, int off) {
    int guard = 0;
    while (off < (int)len) {
        uint8_t l = d[off];
        if (l == 0) return off + 1;
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= (int)len) return -1;
            int target = ((l & 0x3F) << 8) | d[off + 1];
            if (target >= off) return -1;   // must point strictly backwards
            return off + 2;
        }
        if ((l & 0xC0) != 0x00) return -1;  // 0x40/0x80: reserved label types
        if (off + 1 + l > (int)len) return -1;
        off += 1 + l;
        if (++guard > 128) return -1;
    }
    return -1;
}

// Read one (possibly compressed) domain name into canonical form: labels
// joined by '.', lowercased per RFC 1035 sec 2.3.3 (0x20 case semantics are
// not significant in DNS comparisons). next_off receives the stream position
// after the name — where the following fixed-size field starts. Returns
// false on malformed input (same rules as DnsSkipName, plus jump caps).
static bool DnsReadName(const uint8_t* d, size_t len, int off,
                        std::string* out, int* next_off) {
    std::string name;
    int pos = off;
    int end = -1;   // stream position after the whole name
    for (int jumps = 0, labels = 0;;) {
        if (pos < 0 || pos >= (int)len) return false;
        uint8_t l = d[pos];
        if (l == 0) {
            if (end < 0) end = pos + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= (int)len) return false;
            int target = ((l & 0x3F) << 8) | d[pos + 1];
            if (target >= pos) return false;   // must point strictly backwards
            if (end < 0) end = pos + 2;
            if (++jumps > 128) return false;   // pointer loop / over-nested
            pos = target;
            continue;
        }
        if ((l & 0xC0) != 0x00) return false;  // reserved label types
        if (pos + 1 + l > (int)len) return false;
        if (!name.empty()) name += '.';
        for (int i = 1; i <= l; ++i) {
            char c = static_cast<char>(d[pos + i]);
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            name += c;
        }
        pos += 1 + l;
        if (++labels > 128 || name.size() > 255) return false;  // RFC 1035 caps
    }
    if (out) *out = std::move(name);
    if (next_off) *next_off = end;
    return true;
}

// --------------------------- shared DNS wire helpers (dns_shared.h) -------
}  // namespace (leave the private helper scope; dns_shared.h owns linkhelm::dns)
namespace dns {

std::vector<uint8_t> BuildAQuery(uint16_t id, const char* name) {
    std::vector<uint8_t> q;
    if (name == nullptr) return q;
    const size_t len = std::strlen(name);
    if (len > 253) return q;
    q.reserve(12 + len + 6);
    q.push_back(static_cast<uint8_t>(id >> 8));
    q.push_back(static_cast<uint8_t>(id & 0xFF));
    q.push_back(0x01); q.push_back(0x00);   // RD=1, opcode=QUERY
    q.push_back(0x00); q.push_back(0x01);   // QDCOUNT=1
    for (int i = 0; i < 6; ++i) q.push_back(0x00);
    size_t begin = 0;
    while (begin < len) {
        size_t dot = std::strlen(name + begin);
        const char* p = std::strchr(name + begin, '.');
        size_t label = p ? static_cast<size_t>(p - (name + begin)) : dot;
        if (label == 0 || label > 63) return {};
        q.push_back(static_cast<uint8_t>(label));
        q.insert(q.end(), name + begin, name + begin + label);
        begin += label;
        if (!p) break;
        ++begin;
    }
    q.push_back(0x00);                      // root label
    q.push_back(0x00); q.push_back(0x01);   // QTYPE=A
    q.push_back(0x00); q.push_back(0x01);   // QCLASS=IN
    return q;
}

MatchResult MatchReply(const uint8_t* r, size_t rn,
                       const uint8_t* q, size_t qn) {
    MatchResult out;
    if (r == nullptr || q == nullptr || rn < 12 || qn < 12) return out;
    if (r[0] != q[0] || r[1] != q[1]) {
        out.verdict = Verdict::Unmatched;
        return out;
    }
    const uint16_t rf = ReadU16(r + 2), qf = ReadU16(q + 2);
    if ((rf & 0x8000) == 0 || (rf & 0x7800) != (qf & 0x7800)) return out;
    const uint16_t rqd = ReadU16(r + 4), qqd = ReadU16(q + 4);
    if (rqd != qqd || qqd < 1) return out;
    int roff = 12, qoff = 12;
    std::string rname, qname;
    for (uint16_t i = 0; i < qqd; ++i) {
        if (!DnsReadName(r, rn, roff, &rname, &roff) ||
            roff < 0 || roff + 4 > static_cast<int>(rn)) return out;
        if (!DnsReadName(q, qn, qoff, &qname, &qoff) ||
            qoff < 0 || qoff + 4 > static_cast<int>(qn)) return out;
        if (rname != qname || ReadU16(r + roff) != ReadU16(q + qoff) ||
            ReadU16(r + roff + 2) != ReadU16(q + qoff + 2)) {
            out.verdict = Verdict::Unmatched;
            return out;
        }
        roff += 4;
        qoff += 4;
    }
    out.rcode = rf & 0x0F;
    out.verdict = out.rcode == 0 ? Verdict::Ok : Verdict::Refused;
    return out;
}

ProbeOutcome ProbeUdp(const std::vector<std::string>& servers, uint16_t id,
                      int total_timeout_ms,const std::atomic<bool>* cancel) {
    const cancel_io::Token token{nullptr,cancel};
    ProbeOutcome out;
    if (servers.empty()) { out.reason = "no_candidates"; return out; }
    const auto query = BuildAQuery(id);
    if (query.empty()) { out.reason = "bad_query"; return out; }
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(total_timeout_ms);
    for (size_t i = 0; i < servers.size(); ++i) {
        if(token.Stopped()){out.reason="cancelled";return out;}
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) { out.reason = "timeout"; break; }
        int budget = static_cast<int>(std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now).count()) /
            static_cast<int>(servers.size() - i);
        if (budget < 1500) budget = 1500;
        const auto stop = std::min(deadline,std::chrono::steady_clock::now()+std::chrono::milliseconds(budget));
        SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { out.reason = "socket_error"; continue; }
        if(!cancel_io::SetNonblocking(s,true)){closesocket(s);out.reason="socket_setup";continue;}
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_port = htons(dns::kPort);
        if (inet_pton(AF_INET, servers[i].c_str(), &target.sin_addr) != 1) {
            closesocket(s); out.reason = "bad_candidate"; continue;
        }
        out.server = servers[i];
        if (sendto(s, reinterpret_cast<const char*>(query.data()),
                   static_cast<int>(query.size()), 0,
                   reinterpret_cast<sockaddr*>(&target), sizeof(target)) !=
            static_cast<int>(query.size())) {
            closesocket(s); out.reason = "send_error"; continue;
        }
        uint8_t buf[2048];
        for (;;) {
            auto w=cancel_io::Wait(s,false,stop,token);
            if(!w.ok()){out.reason=w.kind==cancel_io::Kind::Cancelled?"cancelled":w.kind==cancel_io::Kind::Timeout?"timeout":"socket_error";break;}
            sockaddr_in from{};
            int fl = sizeof(from);
            const int got = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&from), &fl);
            if (got < 12) { out.reason = "short_reply"; continue; }
            if (from.sin_addr.S_un.S_addr != target.sin_addr.S_un.S_addr ||
                from.sin_port != target.sin_port) { out.reason = "unexpected_source"; continue; }
            const MatchResult m = MatchReply(buf, static_cast<size_t>(got),
                                             query.data(), query.size());
            if (m.verdict == Verdict::Ok) {
                out.ok = true;
                out.reason = "ok";
                out.rcode = 0;
                out.latency_ms = static_cast<int>(std::chrono::duration_cast<
                    std::chrono::milliseconds>(std::chrono::steady_clock::now() - now).count());
                closesocket(s);
                return out;
            }
            out.reason = m.verdict == Verdict::Refused ? "refused" :
                         m.verdict == Verdict::Unmatched ? "unmatched" : "invalid";
            out.rcode = m.rcode;
        }
        closesocket(s);
        if(token.Stopped()){out.reason="cancelled";return out;}
        // (out.ok is never true here: the success path returned directly)
    }
    return out;
}

}  // namespace dns
namespace {

// Validate a DNS reply frame against the query we sent: transaction ID must
// match, QR must be 1, the opcode must be echoed, and EVERY question must
// repeat the query's name (case-insensitive per DNS semantics), QTYPE and
// QCLASS. A reply for a different domain carrying the same ID/type/class —
// or a frame whose compression pointers run out of bounds — means the link
// returned garbage: the caller must retire the connection, not pool it.
static bool DnsValidateReply(const std::vector<uint8_t>& r,
                             const std::vector<uint8_t>& q) {
    if (r.empty() || q.empty()) return false;
    // A SERVFAIL/NXDOMAIN is a valid forwarded answer: it must still reach the
    // application. Only the diagnostic path requires Verdict::Ok.
    const dns::MatchResult m = dns::MatchReply(r.data(), r.size(),
                                               q.data(), q.size());
    return m.verdict == dns::Verdict::Ok || m.verdict == dns::Verdict::Refused;
}

// Only plain single-question IN queries without EDNS are cacheable; anything
// else (EDNS/DNSSEC options, multi-question frames) bypasses the cache and
// goes straight upstream.
static bool DnsCacheableQuery(const std::vector<uint8_t>& q) {
    if (q.size() < 12) return false;
    uint16_t qd = (uint16_t)((q[4] << 8) | q[5]);
    uint16_t ar = (uint16_t)((q[10] << 8) | q[11]);
    if (qd != 1 || ar != 0) return false;
    int off = DnsSkipName(q.data(), q.size(), 12);
    if (off < 0 || off + 4 > (int)q.size()) return false;
    uint16_t qclass = (uint16_t)((q[off + 2] << 8) | q[off + 3]);
    return qclass == 1;  // IN
}

// Key = resolver + full query bytes minus the transaction ID. Every semantic
// difference (RD/CD flags, EDNS options, QNAME case, QTYPE) lands in the key,
// so two queries can never collide across meaning.
static std::string DnsCacheKey(const std::vector<uint8_t>& q,
                               uint32_t resolver_ip_net) {
    if (!DnsCacheableQuery(q)) return "";
    std::string key;
    key.reserve((size_t)q.size() + 16);
    key += std::to_string(resolver_ip_net);
    key += '|';
    key.append(reinterpret_cast<const char*>(q.data()) + 2, q.size() - 2);
    return key;
}

// Minimum TTL across ALL answer records, clamped to [1s, 300s]. -1 when the
// message is malformed, not a response (QR=0), truncated (TC=1), carries an
// error RCODE, declares answers it does not actually carry (truncation), or
// has only TTL=0 records — none of those may ever be cached.
static int64_t DnsReplyMinTtlMs(const std::vector<uint8_t>& r) {
    if (r.size() < 12) return -1;
    uint16_t flags = (uint16_t)((r[2] << 8) | r[3]);
    if ((flags & 0x8000) == 0) return -1;      // QR=0: not a response
    if ((flags & 0x0200) != 0) return -1;      // TC=1: truncated
    if ((flags & 0x000F) != 0) return -1;      // error RCODE
    uint16_t an = (uint16_t)((r[6] << 8) | r[7]);
    if (an == 0) return -1;
    int off = 12;
    int qd = (uint16_t)((r[4] << 8) | r[5]);
    for (int i = 0; i < qd; ++i) {  // skip the question section
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 4 > (int)r.size()) return -1;
        off = o + 4;
    }
    int64_t min_ttl = -1;
    for (int i = 0; i < an; ++i) {  // must consume exactly ANCOUNT records
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 10 > (int)r.size()) return -1;
        uint32_t ttl = ((uint32_t)r[o + 4] << 24) | ((uint32_t)r[o + 5] << 16) |
                       ((uint32_t)r[o + 6] << 8) | (uint32_t)r[o + 7];
        uint16_t rdlen = (uint16_t)((r[o + 8] << 8) | r[o + 9]);
        off = o + 10 + rdlen;
        if (off > (int)r.size()) return -1;
        int64_t t = (int64_t)ttl * 1000;
        if (t == 0) return -1;                 // TTL=0: not cacheable
        if (min_ttl < 0 || t < min_ttl) min_ttl = t;
    }
    if (min_ttl < 0) return -1;
    if (min_ttl > 300000) min_ttl = 300000;    // hard cap only, never raised
    return min_ttl;
}

static void DnsCacheStore(DnsCache* c, const std::vector<uint8_t>& q,
                          const std::vector<uint8_t>& reply,
                          uint32_t resolver_ip_net) {
    std::string key = DnsCacheKey(q, resolver_ip_net);
    if (key.empty()) return;
    int64_t ttl = DnsReplyMinTtlMs(reply);
    if (ttl <= 0) return;
    DnsCacheEntry e;
    e.reply = reply;
    e.fetched_ms = DnsCacheNowMs();
    e.ttl_ms = ttl;
    std::lock_guard<std::mutex> lk(c->mtx);
    // v1.0.0 (review W05): an EXISTING key updates in place — no eviction
    // scan, and a refresh can never evict a different live entry.
    auto existing = c->map.find(key);
    if (existing != c->map.end()) {
        existing->second = std::move(e);
        return;
    }
    if (c->map.size() >= 512) {
        // bounded eviction: drop only the single oldest entry. Wiping the
        // whole table would burst-miss every lookup at the cap.
        auto oldest = c->map.begin();
        for (auto it = c->map.begin(); it != c->map.end(); ++it)
            if (it->second.fetched_ms < oldest->second.fetched_ms) oldest = it;
        c->map.erase(oldest);
    }
    c->map[key] = std::move(e);
}

// Subtract elapsed seconds from every answer/authority RR TTL in a stored
// reply. The additional section is left alone: an OPT pseudo-record stores
// control flags in its "TTL" field, not a TTL. Returns records patched.
static int DnsAgeReply(std::vector<uint8_t>& r, int64_t seconds) {
    if (r.size() < 12 || seconds <= 0) return 0;
    int qd = (uint16_t)((r[4] << 8) | r[5]);
    int total = (uint16_t)((r[6] << 8) | r[7]) +   // ANCOUNT
                (uint16_t)((r[8] << 8) | r[9]);    // NSCOUNT
    int off = 12;
    for (int i = 0; i < qd; ++i) {                 // skip the question section
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 4 > (int)r.size()) return 0;
        off = o + 4;
    }
    int patched = 0;
    for (int i = 0; i < total; ++i) {
        int o = DnsSkipName(r.data(), r.size(), off);
        if (o < 0 || o + 10 > (int)r.size()) return patched;
        uint16_t rdlen = (uint16_t)((r[o + 8] << 8) | r[o + 9]);
        off = o + 10 + rdlen;
        if (off > (int)r.size()) return patched;
        uint32_t ttl = ((uint32_t)r[o + 4] << 24) | ((uint32_t)r[o + 5] << 16) |
                       ((uint32_t)r[o + 6] << 8) | (uint32_t)r[o + 7];
        int64_t aged = (int64_t)ttl - seconds;
        if (aged < 0) aged = 0;
        r[o + 4] = (uint8_t)(aged >> 24);
        r[o + 5] = (uint8_t)(aged >> 16);
        r[o + 6] = (uint8_t)(aged >> 8);
        r[o + 7] = (uint8_t)aged;
        ++patched;
    }
    return patched;
}

// Fresh-only lookup: false when the entry is missing or expired; expired
// entries are deleted on sight and never served. The lock only copies the
// entry; TTL ageing and the ID patch run on the copy outside the lock, so
// the served TTLs reflect the time already spent in the cache (a 120s entry
// read 2s later answers with 118s). The transaction ID is patched to the NEW
// query's ID — stub resolvers match on it.
static bool DnsCacheLookup(DnsCache* c, const std::vector<uint8_t>& q,
                           std::vector<uint8_t>* reply_out,
                           uint32_t resolver_ip_net) {
    std::string key = DnsCacheKey(q, resolver_ip_net);
    if (key.empty()) return false;
    int64_t now = DnsCacheNowMs();
    std::vector<uint8_t> copy;
    int64_t age = 0;
    {
        std::lock_guard<std::mutex> lk(c->mtx);
        auto it = c->map.find(key);
        if (it == c->map.end()) return false;
        age = now - it->second.fetched_ms;
        if (age < 0) age = 0;
        if (age >= it->second.ttl_ms) {
            c->map.erase(it);   // expired on read: drop it, never serve stale
            return false;
        }
        copy = it->second.reply;
    }
    DnsAgeReply(copy, age / 1000);
    if (copy.size() >= 2 && q.size() >= 2) {
        copy[0] = q[0];
        copy[1] = q[1];
    }
    *reply_out = std::move(copy);
    return true;
}

// One endpoint-keyed pool link shared by both DNS paths: a link dialed to
// resolver A is never handed to a query addressed to resolver B.
struct DnsPoolLink {
    SOCKET s = INVALID_SOCKET;
    uint32_t ip_net = 0;
    uint16_t port_net = 0;
    uint64_t returned_ms = 0;
};


// The app-level path runs detached, so its pool is global. Both paths share
// the same endpoint-keyed take/return logic; only the instances differ.
struct AppDnsPool {
    std::mutex mtx;
    std::vector<DnsPoolLink> links;
    size_t cap = 8;
};
// Cache for application-level DNS (shared by all DnsWorkers).
static DnsCache g_app_dns_cache;

static AppDnsPool g_app_dns_pool;

static SOCKET DnsPoolTake(std::vector<DnsPoolLink>& links, std::mutex& mtx,
                          uint32_t ip_net, uint16_t port_net) {
    for (;;) {
        DnsPoolLink candidate;
        {
            std::lock_guard<std::mutex> lk(mtx);
            auto it=std::find_if(links.begin(),links.end(),[&](const DnsPoolLink& l){return l.ip_net==ip_net && l.port_net==port_net;});
            if(it==links.end()) return INVALID_SOCKET;
            candidate=*it; links.erase(it);
        }
        if(dns_pool_check::Reusable(candidate.s,candidate.returned_ms,GetTickCount64())) return candidate.s;
        closesocket(candidate.s);
    }
}
static void DnsPoolReturn(std::vector<DnsPoolLink>& links, std::mutex& mtx,
                          size_t cap, SOCKET s, uint32_t ip_net, uint16_t port_net) {
    bool keep = false;
    {
        std::lock_guard<std::mutex> lk(mtx);
        if (links.size() < cap) { links.push_back({s, ip_net, port_net,GetTickCount64()}); keep = true; }
    }
    if (!keep) closesocket(s);  // close outside the lock
}
static void AppDnsPoolDrain() {
    std::lock_guard<std::mutex> lk(g_app_dns_pool.mtx);
    for (auto& l : g_app_dns_pool.links) closesocket(l.s);
    g_app_dns_pool.links.clear();
}

