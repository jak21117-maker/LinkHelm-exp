// LinkHelm v0.7.9: shared session admission, accounting and endpoint observation.
// No transport, socket, reconnect, packet processing or background thread.
#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <cstddef>
#include <mutex>
#include <utility>

namespace coord {

enum class ProbeResult { Ok, UpstreamFailed, LanOrAuthFailed, AuthRejected };
enum class Health { Healthy, UpstreamDegraded, Suspect, CheckRequired, AuthRequired, LinkLost };
enum class Phase { Stopped, Starting, Running, Draining, Faulted };

struct Decision {
    Health health = Health::Healthy;
    int strikes = 0;
    bool changed = false;
};

inline Decision EvaluateProbe(ProbeResult r, Decision previous, int limit) noexcept {
    if (limit < 1) limit = 1;
    int strikes = previous.strikes;
    if (strikes < 0) strikes = 0;
    if (strikes > limit) strikes = limit;
    Health h = Health::Healthy;
    switch (r) {
        case ProbeResult::Ok: strikes = 0; break;
        case ProbeResult::UpstreamFailed:
            strikes = 0; h = Health::UpstreamDegraded; break;
        case ProbeResult::AuthRejected:
            strikes = 0; h = Health::AuthRequired; break;
        case ProbeResult::LanOrAuthFailed:
            if (strikes < limit) ++strikes;
            h = strikes >= limit ? Health::CheckRequired : Health::Suspect;
            break;
    }
    return {h, strikes, h != previous.health};
}

inline const wchar_t* HealthName(Health h) noexcept {
    switch (h) {
        case Health::Healthy: return L"healthy";
        case Health::UpstreamDegraded: return L"upstream-degraded";
        case Health::Suspect: return L"suspect";
        case Health::CheckRequired: return L"check-required";
        case Health::AuthRequired: return L"auth-required";
        case Health::LinkLost: return L"link-lost";
    }
    return L"unknown";
}

// Lifecycle observation only. The data-plane owner publishes transitions;
// no health decision may switch a live session to another relay backend.
enum class TcpPhase { Dialing, Relaying, Closing };  // v1.0.0: was Multiplexed (mux-era name)
enum class EndReason { Clean, Cancelled, SocketError, PollError, HandoffError };
enum class IoStage { None, Setup, Poll, PollEvent, Receive, Send, HalfClose };
struct IoDetail {
    IoStage stage = IoStage::None;
    int side = -1; // 0=app socket, 1=phone socket, -1=lane-wide
    int code = 0;
    int revents = 0;
};
struct EndInfo {
    EndReason why = EndReason::Clean;
    IoDetail detail{};
    EndInfo() = default;
    EndInfo(EndReason reason, IoDetail io = {}) : why(reason), detail(io) {}
};
inline const wchar_t* EndName(EndReason v) noexcept {
    switch (v) {
        case EndReason::Clean: return L"clean";
        case EndReason::Cancelled: return L"cancelled";
        case EndReason::SocketError: return L"socket-error";
        case EndReason::PollError: return L"poll-error";
        case EndReason::HandoffError: return L"handoff-error";
    }
    return L"unknown";
}
inline const wchar_t* StageName(IoStage v) noexcept {
    switch (v) {
        case IoStage::None: return L"none";
        case IoStage::Setup: return L"nonblocking";
        case IoStage::Poll: return L"poll";
        case IoStage::PollEvent: return L"poll-event";
        case IoStage::Receive: return L"recv";
        case IoStage::Send: return L"send";
        case IoStage::HalfClose: return L"half-close";
    }
    return L"unknown";
}
struct TcpEndEvent {
    uint64_t flow = 0;
    bool lane = false;
    EndInfo end{};
    uint64_t up = 0, down = 0;
    uint32_t dst_ip_host = 0;
    uint16_t dst_port = 0;
    int connect_ms = 0;
    uint64_t duration_ms = 0;
    uint64_t lease = 0;
};
// Fixed-size ring: producers never format/write logs on the shared I/O lane.
// Drain is performed by the existing statistics/Stop owner, not a new thread.
// Overflow is explicit; the cumulative terminal counters remain authoritative.
template<class Event, size_t Capacity>
class RecentRing {
public:
    static constexpr size_t kCap = Capacity;
    static_assert(kCap > 0, "ring must be nonempty");
    struct Batch { std::array<Event,kCap> events{}; size_t count=0; uint64_t overwritten=0; };
    void Push(Event event) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (count_ == kCap) { start_ = (start_ + 1) % kCap; --count_; ++overwritten_; }
        entries_[(start_ + count_) % kCap] = std::move(event); ++count_;
    }
    Batch Drain() {
        std::lock_guard<std::mutex> lock(mtx_);
        Batch out; out.count=count_; out.overwritten=overwritten_;
        for (size_t i=0;i<count_;++i) out.events[i]=entries_[(start_+i)%kCap];
        start_=count_=0; overwritten_=0; return out;
    }
private:
    std::mutex mtx_;
    std::array<Event,kCap> entries_{};
    size_t start_=0, count_=0;
    uint64_t overwritten_=0;
};
using RecentEnds = RecentRing<TcpEndEvent,64>;
enum class DnsEnd { Forwarded, Cache, Local, BadQuery, Dial, Send, ReadTimeout,
                    ReadEof, ReadError, Protocol, Inject, CacheInject, Cancelled, Count };
enum class DnsDisposition { Success, Failure, Cancelled };
inline DnsDisposition ClassifyDnsEnd(DnsEnd end) noexcept {
    if (end==DnsEnd::Forwarded || end==DnsEnd::Cache || end==DnsEnd::Local) return DnsDisposition::Success;
    if (end==DnsEnd::Cancelled) return DnsDisposition::Cancelled;
    return DnsDisposition::Failure;
}
enum class UdpEnd { Stop, Idle, CtrlClosed, RecvError, TimeoutSetup, AssocFailed, Count };
inline UdpEnd ClassifyUdpEnd(UdpEnd reason, bool running, bool retired) noexcept {
    return !running ? UdpEnd::Stop : retired ? UdpEnd::Idle : reason;
}
struct TcpCensus {
    unsigned dialing=0, relaying=0, closing=0;
    void Observe(TcpPhase phase) noexcept {
        switch (phase) {
            case TcpPhase::Dialing: ++dialing; break;
            case TcpPhase::Relaying: ++relaying; break;
            case TcpPhase::Closing: ++closing; break;
        }
    }
    unsigned Total() const noexcept { return dialing+relaying+closing; }
};

// v1.0.0: the advisory Decide()/Snapshot and AdmissionGate/Action types had
// no production callers (SessionCoordinator owns admission) and were removed
// together with their coord_test groups. TakePendingOrReady had no callers
// either — the lane wake path owns the queue handoff.

// Counts are independent samples, not an atomic cross-protocol census.

inline bool HasRecentIo(uint64_t now, uint64_t last, uint64_t window) noexcept {
    return last != 0 && now >= last && now - last < window;
}

// Only actual received peer bytes (or a completed phone handshake) update this.
inline void RecordPeerRx(std::atomic<uint64_t>& stamp,uint64_t now) noexcept {
    auto old=stamp.load(std::memory_order_relaxed);
    while(now>old && (old==0 || now-old>=1000)) {
        if(stamp.compare_exchange_weak(old,now,std::memory_order_relaxed)) break;
    }
}

// A lease is a move-only capability for ONE admitted task, not a socket.
// The generation cannot reopen until every lease is returned. The coordinator
// must outlive all leases; engine Stop already waits for Drained(). A lease
// may cross threads by move or travel inside the existing TCP session owner.
// Never release until the final access to shared engine state is complete.
enum class Protocol { Tcp, Dns, Udp };
enum class LeaseOwner { Dial, Io, DnsWorker, UdpWorker };
class SessionCoordinator;
class SessionLease {
public:
    SessionLease() noexcept = default;
    ~SessionLease() { Release(); }
    SessionLease(const SessionLease&) = delete;
    SessionLease& operator=(const SessionLease&) = delete;
    SessionLease(SessionLease&& other) noexcept { Take(other); }
    SessionLease& operator=(SessionLease&& other) noexcept {
        if (this != &other) { Release(); Take(other); }
        return *this;
    }
    explicit operator bool() const noexcept { return slot_ != nullptr; }
    uint64_t Id() const noexcept { return id_; }
    uint64_t Generation() const noexcept { return generation_; }
    Protocol Kind() const noexcept { return protocol_; }
    LeaseOwner Owner() const noexcept { return owner_; }
    // Only the current executor may publish an owner transition. TCP marks
    // its lane offer before Submit publishes the callback.
    void SetOwner(LeaseOwner owner) noexcept { if (slot_) owner_ = owner; }
    void Release() noexcept {
        // Detach first: destructor, move-from or repeated finalize is a no-op.
        auto* slot = std::exchange(slot_, nullptr);
        if (slot) slot->fetch_sub(1, std::memory_order_acq_rel);
    }
private:
    friend class SessionCoordinator;
    SessionLease(std::atomic<int>* slot, uint64_t generation, uint64_t id, Protocol p) noexcept
        : slot_(slot), generation_(generation), id_(id), protocol_(p),
          owner_(p==Protocol::Tcp ? LeaseOwner::Dial : p==Protocol::Dns ? LeaseOwner::DnsWorker : LeaseOwner::UdpWorker) {}
    void Take(SessionLease& other) noexcept {
        slot_=std::exchange(other.slot_,nullptr); generation_=other.generation_;
        id_=other.id_; protocol_=other.protocol_; owner_=other.owner_;
    }
    std::atomic<int>* slot_=nullptr;
    uint64_t generation_=0, id_=0;
    Protocol protocol_=Protocol::Tcp;
    LeaseOwner owner_=LeaseOwner::Dial;
};
class SessionCoordinator {
public:
    bool Open(uint64_t generation) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (open_ || !Drained() || generation==0 || generation<=generation_) return false;
        generation_=generation; next_id_=0; open_=true; return true;
    }
    void Close() { std::lock_guard<std::mutex> lock(mtx_); open_=false; }
    SessionLease Acquire(Protocol p, int cap) {
        std::lock_guard<std::mutex> lock(mtx_);
        auto& n=slots_[Index(p)];
        if (!open_ || cap<=0 || n.load()>=cap || next_id_==UINT64_MAX) return {};
        n.fetch_add(1, std::memory_order_acq_rel);
        return SessionLease(&n,generation_,++next_id_,p);
    }
    // DNS stays separately bounded; TCP and UDP use one logical session cap.
    SessionLease AcquireShared(Protocol p, int cap) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (!open_ || p==Protocol::Dns || cap<=0 ||
            slots_[Index(Protocol::Tcp)].load()+slots_[Index(Protocol::Udp)].load()>=cap || next_id_==UINT64_MAX) return {};
        auto& n=slots_[Index(p)]; n.fetch_add(1,std::memory_order_acq_rel);
        return SessionLease(&n,generation_,++next_id_,p);
    }
    const std::atomic<int>& Slots(Protocol p) const noexcept { return slots_[Index(p)]; }
    bool Drained() const noexcept { return slots_[0].load()==0 && slots_[1].load()==0 && slots_[2].load()==0; }
private:
    static constexpr size_t Index(Protocol p) noexcept { return static_cast<size_t>(p); }
    std::mutex mtx_;
    std::array<std::atomic<int>,3> slots_{{0,0,0}};
    uint64_t generation_=0, next_id_=0;
    bool open_=false;
};

// Endpoint reachability, NOT proof of a physical Wi-Fi disassociation.
// Only consecutive *dial-stage network failures* can establish loss; auth,
// upstream errors, local setup errors and fresh verified I/O reset evidence.
// A long sampling gap (sleep/resume) resets the run rather than using old strikes.
class EndpointLoss {
public:
    bool Observe(uint64_t now, bool dial_failed, uint64_t peer_rx,
                 unsigned strikes_required, uint64_t duration_ms, uint64_t max_gap_ms,
                 uint64_t recent_window_ms) noexcept {
        if (!dial_failed || now<last_ || (last_ && now-last_>max_gap_ms) || peer_rx>seen_peer_) Reset();
        seen_peer_=peer_rx;
        if (!dial_failed) return false;
        if (!count_) first_=now;
        if (count_<UINT32_MAX) ++count_;
        last_=now;
        return count_>=strikes_required && now-first_>=duration_ms && peer_rx<=now && !HasRecentIo(now,peer_rx,recent_window_ms);
    }
    void Reset() noexcept { count_=0; first_=last_=0; }
private:
    unsigned count_=0;
    uint64_t first_=0,last_=0,seen_peer_=0;
};

} // namespace coord
