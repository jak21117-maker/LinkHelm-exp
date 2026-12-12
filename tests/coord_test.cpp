// Portable production-header tests. No Windows SDK, driver or network required.
#include "../src/link_coord.h"
#include <cassert>
#include <climits>
#include <cstdio>
#include <thread>
#include <vector>
#include <type_traits>
#include <set>
using namespace coord;

int main() {
    Decision d;
    d = EvaluateProbe(ProbeResult::LanOrAuthFailed, d, 3);
    assert(d.health == Health::Suspect && d.strikes == 1 && d.changed);
    d = EvaluateProbe(ProbeResult::LanOrAuthFailed, d, 3);
    assert(d.health == Health::Suspect && d.strikes == 2 && !d.changed);
    d = EvaluateProbe(ProbeResult::LanOrAuthFailed, d, 3);
    assert(d.health == Health::CheckRequired && d.strikes == 3 && d.changed);
    d = EvaluateProbe(ProbeResult::LanOrAuthFailed, d, 3);
    assert(d.strikes == 3 && !d.changed);
    d = EvaluateProbe(ProbeResult::AuthRejected, d, 3);
    assert(d.health == Health::AuthRequired && d.strikes == 0 && d.changed);
    d = EvaluateProbe(ProbeResult::AuthRejected, d, 3);
    assert(d.health == Health::AuthRequired && !d.changed);
    d = EvaluateProbe(ProbeResult::UpstreamFailed, d, 3);
    assert(d.health == Health::UpstreamDegraded && d.strikes == 0 && d.changed);
    d = EvaluateProbe(ProbeResult::Ok, d, 3);
    assert(d.health == Health::Healthy && d.strikes == 0 && d.changed);
    assert(EvaluateProbe(ProbeResult::LanOrAuthFailed,
           {Health::CheckRequired, INT_MAX, false}, INT_MAX).strikes == INT_MAX);
    assert(EvaluateProbe(ProbeResult::LanOrAuthFailed,
           {Health::Healthy, -5, false}, 0).strikes == 1);
    std::puts("PASS health classification (10 checks)");

    assert(!HasRecentIo(100,0,60));
    assert(!HasRecentIo(100,101,60));
    assert(HasRecentIo(100,41,60));
    assert(!HasRecentIo(100,40,60));
    assert(HasRecentIo(100,100,60));
    std::puts("PASS verified IO window (5 checks)");


    static_assert(!std::is_copy_constructible<SessionLease>::value, "lease cannot copy");
    static_assert(std::is_nothrow_move_constructible<SessionLease>::value, "lease must move");
    SessionCoordinator manager;
    assert(manager.Drained() && !manager.Acquire(Protocol::Tcp,2));
    assert(manager.Open(41)); assert(!manager.Open(42));
    auto tcpLease=manager.Acquire(Protocol::Tcp,2);
    auto dnsLease=manager.Acquire(Protocol::Dns,1);
    auto udpLease=manager.Acquire(Protocol::Udp,1);
    assert(tcpLease && dnsLease && udpLease && !manager.Acquire(Protocol::Udp,1));
    assert(tcpLease.Generation()==41 && tcpLease.Id()!=dnsLease.Id() && dnsLease.Id()!=udpLease.Id());
    assert(tcpLease.Kind()==Protocol::Tcp && tcpLease.Owner()==LeaseOwner::Dial);
    tcpLease.SetOwner(LeaseOwner::Io);
    SessionLease moved=std::move(tcpLease);
    assert(!tcpLease && moved.Owner()==LeaseOwner::Io); tcpLease.Release();
    manager.Close(); assert(!manager.Acquire(Protocol::Tcp,2) && !manager.Drained());
    assert(!manager.Open(42));
    moved.Release(); moved.Release(); dnsLease.Release(); udpLease.Release();
    assert(manager.Drained()); assert(!manager.Open(41)); assert(manager.Open(42));
    { auto first=manager.Acquire(Protocol::Tcp,2); auto second=manager.Acquire(Protocol::Tcp,2);
      assert(first.Generation()==42 && first.Id()==1 && second.Id()==2);
      first=std::move(second); assert(!second && manager.Slots(Protocol::Tcp)==1); }
    assert(manager.Drained()); manager.Close();
    std::puts("PASS SessionLease move, exact-once release, owner transition, generation fence and scope exit");
    assert(manager.Open(43));
    std::mutex idlock; std::set<uint64_t> ids;
    std::vector<std::thread> threads;
    threads.clear();
    for(int t=0;t<12;++t) threads.emplace_back([&,t]{
        auto protocol=static_cast<Protocol>(t%3);
        for(int i=0;i<1000;++i) {
            auto ticket=manager.Acquire(protocol,16);
            assert(ticket && ticket.Generation()==43 && ticket.Kind()==protocol);
            { std::lock_guard<std::mutex> g(idlock); assert(ids.insert(ticket.Id()).second); }
            assert(manager.Slots(protocol).load()<=16);
            if(i%2==0) ticket.Release();
        }
    });
    for(auto& t:threads)t.join();
    manager.Close();
    assert(ids.size()==12000 && manager.Drained());
    assert(!manager.Acquire(Protocol::Dns,16));
    std::puts("PASS 12,000 lease acquisitions across three protocols, unique IDs, zero residue");
    for(int r=0;r<100;++r) {
        assert(manager.Open(static_cast<uint64_t>(44+r)));
        std::atomic<bool> closed{false}; std::atomic<int> entered{0}; threads.clear();
        for(int t=0;t<8;++t) threads.emplace_back([&,t]{
            auto ticket=manager.Acquire(static_cast<Protocol>(t%3),16); assert(ticket);
            ++entered; while(!closed.load()) std::this_thread::yield();
            assert(!manager.Acquire(static_cast<Protocol>(t%3),16));
        });
        while(entered.load()!=8) std::this_thread::yield();
        manager.Close(); assert(!manager.Drained()); closed.store(true);
        for(auto& t:threads)t.join();
        assert(manager.Drained());
    }
    std::puts("PASS 100 lease close/drain races, no late admission");
    EndpointLoss loss;
    auto sample=[&](uint64_t t,bool dial,bool recent=false){return loss.Observe(t,dial,recent?t:0,3,30000,45000,60000);};
    assert(!sample(1000,false)); // healthy idle, not loss
    assert(!sample(2000,true)); assert(!sample(12000,true)); assert(!sample(22000,true));
    assert(sample(32000,true)); assert(sample(42000,true));
    assert(!sample(43000,false)); // success / upstream / auth / local error
    assert(!sample(44000,true)); assert(!sample(54000,true,true)); // verified traffic resets
    assert(!sample(64000,true)); assert(!sample(74000,true));
    assert(!sample(150000,true)); // long gap, e.g. sleep
    assert(!sample(160000,true)); assert(!sample(170000,true)); assert(sample(180000,true));
    assert(!sample(180001,false)); // recovery clears evidence
    assert(!sample(100,true)); assert(!sample(90,true)); // clock reversal
    EndpointLoss peer;
    assert(!peer.Observe(10000,true,5000,3,30000,45000,60000));
    assert(!peer.Observe(20000,true,5000,3,30000,45000,60000));
    assert(!peer.Observe(40000,true,5000,3,30000,45000,60000));
    assert(peer.Observe(65000,true,5000,3,30000,45000,60000));
    assert(!peer.Observe(66000,true,66000,3,30000,45000,60000));
    std::atomic<uint64_t> rx{0}; RecordPeerRx(rx,10000);RecordPeerRx(rx,9999);RecordPeerRx(rx,10010);assert(rx==10000);RecordPeerRx(rx,11000);assert(rx==11000);
    std::puts("PASS endpoint loss: idle, auth/upstream, fresh I/O, duration, sleep gap and recovery");
    TcpCensus census;
    for(auto p : {TcpPhase::Dialing,TcpPhase::Relaying,TcpPhase::Closing}) census.Observe(p);
    assert(census.Total()==3 && census.dialing==1 && census.relaying==1 && census.closing==1);
    std::puts("PASS TCP phase census");
    for (int i=0;i<static_cast<int>(DnsEnd::Count);++i) {
        auto kind=ClassifyDnsEnd(static_cast<DnsEnd>(i));
        assert(kind==(i<3?DnsDisposition::Success:i==static_cast<int>(DnsEnd::Cancelled)?DnsDisposition::Cancelled:DnsDisposition::Failure));
    }
    assert(ClassifyUdpEnd(UdpEnd::RecvError,true,false)==UdpEnd::RecvError);
    assert(ClassifyUdpEnd(UdpEnd::CtrlClosed,false,true)==UdpEnd::Stop);
    assert(ClassifyUdpEnd(UdpEnd::RecvError,true,true)==UdpEnd::Idle);
    std::puts("PASS DNS and UDP terminal reason classification");
    RecentEnds events;
    for(uint64_t i=0;i<80;++i) events.Push({i,true,{EndReason::SocketError,{IoStage::Receive,1,10054,0}},10,20});
    auto batch=events.Drain();
    assert(batch.count==64&&batch.overwritten==16&&batch.events[0].flow==16&&batch.events[63].flow==79);
    assert(events.Drain().count==0);
    // Concurrent terminal event writers; no log I/O or data-plane lock in
    // the coordinator. Exact accounting even when the ring overwrites.
    threads.clear();
    for(int t=0;t<8;++t) threads.emplace_back([&,t]{for(int i=0;i<100;++i)events.Push({static_cast<uint64_t>(t*100+i),false,EndReason::Clean,0,0});});
    for(auto& t:threads)t.join();
    batch=events.Drain(); assert(batch.count==64&&batch.overwritten==736);
    std::puts("PASS bounded TCP terminal ring: FIFO, overflow, 800 concurrent events");
    RecentRing<uint64_t,128> dialEvents;
    threads.clear();
    for(int t=0;t<8;++t) threads.emplace_back([&,t]{for(int i=0;i<100;++i)dialEvents.Push(static_cast<uint64_t>(t*100+i));});
    for(auto& t:threads)t.join();
    auto dialBatch=dialEvents.Drain(); assert(dialBatch.count==128 && dialBatch.overwritten==672);
    assert(dialEvents.Drain().count==0);
    std::puts("PASS independent 128-event dial ring, 800 concurrent events, explicit overwrite count");
    return 0;
}
