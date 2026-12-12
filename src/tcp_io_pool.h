// v0.7.14: six independent local mixed TCP/UDP I/O workers. No wire protocol.
// v0.8.1: Stop() clears ticket state; SubmitWatchReserved healthy-lane fallback.
// v1.0.0 (review W01): tickets carry a GENERATION identity. Stop() invalidates
// every outstanding ticket of the old generation, so a stale Release/Submit
// can no longer decrement the CURRENT generation's reservation (the v0.8.1
// Stop-zeroing alone left that hole: Start -> oldReserve -> Stop -> Start ->
// newReserve -> Release(old) still stole the new count).
#pragma once
#include "tcp_io_lane.h"
namespace tcpio {
class Pool {
public:
    static constexpr size_t kWorkers=6, kCap=kWorkers*Lane::kCap;
    using Result=Lane::Result;
    using Done=Lane::Done;
    using End=Lane::End;
    using EndInfo=Lane::EndInfo;
    struct Snapshot : Lane::Snapshot {
        unsigned workers=0, capacity=0, reserved=0;
        std::array<unsigned,kWorkers> loads{};
    };
    // v1.0.0: ticket = (generation << 8) | lane. Generation 0 is reserved
    // ("no generation"), the first live generation is 1. 23 bits of
    // generation is ~8M restarts before wrap; on wrap we skip to 1.
    static int EncodeTicket(uint32_t gen, uint32_t lane) {
        return static_cast<int>((gen << 8) | (lane & 0xFFu));
    }
    bool DecodeTicketCurrent(int ticket, size_t& lane) const {
        if (ticket < 0) return false;
        const uint32_t t = static_cast<uint32_t>(ticket);
        if ((t >> 8) != gen_) return false;   // stale generation
        const uint32_t l = t & 0xFFu;
        if (l >= kWorkers) return false;
        lane = l;
        return true;
    }
    bool Start() {
        std::lock_guard<std::mutex> life(life_);
        std::lock_guard<std::mutex> lk(select_);
        if(started_) return false;
        for(auto n:reserved_) if(n) return false;
        closed_=full_=0;
        unsigned n=0;
        for(auto& lane:lanes_) if(lane.Start()) ++n;
        if(n!=kWorkers) { for(auto& lane:lanes_) lane.Stop(); return false; }
        started_=open_=true;
        return true;
    }
    // Reserve before dialing. Each reservation is consumed or returned once.
    // select_ serializes all reservations and lane submissions.
    int Reserve() {
        std::lock_guard<std::mutex> lk(select_);
        if(!open_){++closed_;return -1;}
        int best=-1; unsigned min=Lane::kCap; bool any=false;
        for(size_t i=0;i<kWorkers;++i){
            const auto s=lanes_[i].Observe();
            if(!s.accepting)continue;
            any=true;
            unsigned used=s.active+reserved_[i];
            if(used<min){min=used;best=static_cast<int>(i);}
        }
        if(best<0){if(any)++full_;else ++closed_;return -1;}
        ++reserved_[static_cast<size_t>(best)];
        return EncodeTicket(gen_, static_cast<uint32_t>(best));
    }
    void Release(int& ticket) {
        std::lock_guard<std::mutex> lk(select_);
        size_t i;
        if (DecodeTicketCurrent(ticket, i) && reserved_[i] > 0)
            --reserved_[i];   // v1.0.0: only the CURRENT generation is debited
        ticket=-1;
    }
    Result SubmitReserved(int& ticket, Socket a, Socket b, std::atomic<uint64_t>* up,
                          std::atomic<uint64_t>* down, Done done, coord::IoDetail* detail=nullptr, std::atomic<uint64_t>* peer_rx=nullptr) {
        std::lock_guard<std::mutex> lk(select_);
        if(detail)*detail={};
        size_t i;
        // v1.0.0 (W01): only CURRENT-generation tickets may consume capacity.
        // An empty (-1) or stale ticket is refused without touching counters
        // (the caller's Reserve already accounted the admission failure).
        if(!DecodeTicketCurrent(ticket, i)) { ticket=-1; return Result::Rejected; }
        ticket=-1;
        if (reserved_[i] > 0) --reserved_[i];
        if(!open_){++closed_;return Result::Rejected;}
        // A failed lane may have invalidated a reserved ticket. Before any
        // stream bytes are consumed, offer the same pair to another healthy lane.
        if(!lanes_[i].Observe().accepting){
            size_t best=kWorkers;unsigned min=Lane::kCap;
            for(size_t j=0;j<kWorkers;++j){const auto snap=lanes_[j].Observe();
                if(snap.accepting && snap.active+reserved_[j]<min){min=snap.active+reserved_[j];best=j;}}
            if(best==kWorkers){++closed_;return Result::Rejected;}i=best;
        }
        return lanes_[i].Submit(a,b,up,down,std::move(done),detail,peer_rx);
    }
    Result SubmitWatchReserved(int& ticket, Socket ctrl, Socket udp, Lane::Watch watch, Done done) {
        std::lock_guard<std::mutex> lk(select_);
        size_t i;
        if(!DecodeTicketCurrent(ticket, i)) { ticket=-1; return Result::Rejected; }
        ticket=-1;
        if (reserved_[i] > 0) --reserved_[i];
        if(!open_){++closed_;return Result::Rejected;}
        // v0.8.1: same healthy-lane fallback as SubmitReserved — a failed
        // lane no longer kills the UDP/control takeover on the first try.
        if(!lanes_[i].Observe().accepting){
            size_t best=kWorkers;unsigned min=Lane::kCap;
            for(size_t j=0;j<kWorkers;++j){const auto snap=lanes_[j].Observe();
                if(snap.accepting && snap.active+reserved_[j]<min){min=snap.active+reserved_[j];best=j;}}
            if(best==kWorkers){++closed_;return Result::Rejected;}i=best;
        }
        return lanes_[i].SubmitWatch(ctrl,udp,std::move(watch),std::move(done));
    }
    void Wake(int lane) { if(lane>=0 && static_cast<size_t>(lane)<kWorkers) lanes_[static_cast<size_t>(lane)].Wake(); }
    // Direct offers are useful for standalone tests; engine reserves pre-dial.
    Result Submit(Socket a, Socket b, std::atomic<uint64_t>* up,
                  std::atomic<uint64_t>* down, Done done, coord::IoDetail* detail=nullptr) {
        int ticket=Reserve();
        return SubmitReserved(ticket,a,b,up,down,std::move(done),detail);
    }
    void Stop() {
        std::lock_guard<std::mutex> life(life_);
        {
            std::lock_guard<std::mutex> lk(select_);
            open_=false;
            for(auto& lane:lanes_) lane.RequestStop();
            // v1.0.0 (W01): invalidate EVERY outstanding ticket of this
            // generation; a late Release/Submit from the old generation is
            // now structurally impossible to debit against the next one.
            gen_ = (gen_ >= 0x7FFFFFu) ? 1u : gen_ + 1u;
        }
        // Never hold the selection lock while waiting for finalizers.
        for(auto& lane:lanes_) lane.Stop();
        {
            std::lock_guard<std::mutex> lk(select_);
            started_=false;
            // v0.8.1: Start() refuses to run while reserved_ holds any
            // nonzero ticket; zero them so a restart is never wedged.
            reserved_.fill(0);
        }
    }
    Snapshot Observe() const {
        std::lock_guard<std::mutex> lk(select_);
        Snapshot out{};
        out.rejected=closed_+full_; out.reject_closed=closed_;out.reject_full=full_;
        for(size_t i=0;i<kWorkers;++i){
            const auto s=lanes_[i].Observe();out.loads[i]=s.active;out.reserved+=reserved_[i];
            out.active+=s.active;out.accepted+=s.accepted;out.rejected+=s.rejected;
            out.errors+=s.errors;out.completed+=s.completed;out.cancelled+=s.cancelled;
            out.reject_closed+=s.reject_closed;out.reject_full+=s.reject_full;
            out.reject_setup+=s.reject_setup;
            if(open_&&s.accepting)++out.workers;
        }
        out.capacity=out.workers*Lane::kCap;out.accepting=out.workers!=0;
        return out; // sampled counters, not an atomic global snapshot
    }
    ~Pool(){Stop();}
private:
    mutable std::mutex select_;
    std::mutex life_;
    std::array<Lane,kWorkers> lanes_;
    std::array<unsigned,kWorkers> reserved_{};
    uint32_t gen_ = 1;   // v1.0.0 (W01): ticket generation, bumped by Stop()
    bool started_=false,open_=false;
    uint64_t closed_=0,full_=0;
};
} // namespace tcpio
