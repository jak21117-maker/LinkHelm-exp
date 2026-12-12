// Exercise the SAME lane header used by production. Linux poll / Windows WSAPoll.
// No WinDivert, no proxy handshake, no external hosts. Real loopback TCP.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <algorithm>
#include "tcp_io_pool.h"
#include "dns_pool_check.h"
#include "share_reply.h"
#include "dial_pool.h"
#ifndef _WIN32
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
using namespace tcpio;
#ifdef _WIN32
constexpr Socket bad = INVALID_SOCKET;
void close_s(Socket s) { closesocket(s); }
#else
constexpr Socket bad = -1;
void close_s(Socket s) { close(s); }
#endif
void timeout(Socket s) {
#ifdef _WIN32
    DWORD t=10000;
#else
    timeval t{10,0};
#endif
    assert(setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&t),sizeof(t))==0);
    assert(setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&t),sizeof(t))==0);
    int b=8192; // force backpressure / partial writes
    assert(setsockopt(s,SOL_SOCKET,SO_SNDBUF,reinterpret_cast<const char*>(&b),sizeof(b))==0);
}
std::array<Socket,2> tcp_pair() {
    Socket l=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP); assert(l!=bad);
    sockaddr_in a{}; a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(l,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);
    assert(listen(l,1)==0);
#ifdef _WIN32
    int n=sizeof(a);
#else
    socklen_t n=sizeof(a);
#endif
    assert(getsockname(l,reinterpret_cast<sockaddr*>(&a),&n)==0);
    Socket c=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP); assert(c!=bad);
    assert(connect(c,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);
    Socket s=accept(l,nullptr,nullptr); assert(s!=bad); close_s(l);
    timeout(c); timeout(s); return {c,s};
}
void wait(std::function<bool()> ready) {
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);
    while(!ready()) { assert(std::chrono::steady_clock::now()<deadline); std::this_thread::sleep_for(std::chrono::milliseconds(5)); }
}
std::string pattern(size_t len,unsigned seed) {
    std::string s(len,'\0'); uint32_t x=seed+1;
    for(char& c:s) { x=x*1664525u+1013904223u; c=static_cast<char>(x>>24); }
    return s;
}
void write_all(Socket s,const std::string& p) {
    size_t i=0; while(i<p.size()) { int n=Send(s,p.data()+i,static_cast<int>(p.size()-i)); assert(n>0); i+=n; }
    assert(HalfClose(s)==0);
}
void read_all(Socket s,const std::string& expected,bool slow=false) {
    std::string p; char b[2048];
    if(slow) std::this_thread::sleep_for(std::chrono::milliseconds(80));
    for(;;) { int n=static_cast<int>(recv(s,b,sizeof(b),0)); assert(n>=0); if(!n) break; p.append(b,n); assert(p.size()<=expected.size()); }
    assert(p==expected);
}
struct Bridge {
    std::array<Socket,2> a=tcp_pair(), b=tcp_pair();
    std::atomic<uint64_t> up{0},down{0};
    coord::SessionLease lease;
};
void MixedIo() {
    Pool pool; coord::SessionCoordinator manager; assert(manager.Open(1)); assert(pool.Start());
    constexpr size_t count=Pool::kCap/2;
    std::array<std::unique_ptr<Bridge>,count> streams;
    struct Datagram { std::array<Socket,2> ctrl; Socket rx=bad,tx=bad; coord::SessionLease lease; };
    std::array<Datagram,count> datagrams{};
    std::atomic<unsigned> closed{0};
    for(size_t i=0;i<count;++i) {
        streams[i]=std::make_unique<Bridge>();auto* f=streams[i].get();
        f->lease=manager.AcquireShared(coord::Protocol::Tcp,Pool::kCap);assert(f->lease);
        int t=pool.Reserve();assert(t>=0);
        assert(pool.SubmitReserved(t,f->a[1],f->b[1],&f->up,&f->down,[&,f](Pool::EndInfo){close_s(f->a[1]);close_s(f->b[1]);f->lease.Release();++closed;})==Pool::Result::Accepted);
        auto* d=&datagrams[i];d->ctrl=tcp_pair(); d->rx=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);d->tx=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);assert(d->rx!=bad&&d->tx!=bad);
        timeout(d->tx);sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);assert(bind(d->rx,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);
#ifdef _WIN32
        int len=sizeof(a);
#else
        socklen_t len=sizeof(a);
#endif
        assert(getsockname(d->rx,reinterpret_cast<sockaddr*>(&a),&len)==0);assert(connect(d->tx,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);
        d->lease=manager.AcquireShared(coord::Protocol::Udp,Pool::kCap);assert(d->lease);int u=pool.Reserve();assert(u>=0);
        assert(pool.SubmitWatchReserved(u,d->ctrl[1],d->rx,[d](short c,short v){
            if(c) {char b; if(recv(d->ctrl[1],&b,1,0)==0)return false;}
            if(v&kRead){char b[32];sockaddr_in from{};
#ifdef _WIN32
                int n=sizeof(from);
#else
                socklen_t n=sizeof(from);
#endif
                int k=static_cast<int>(recvfrom(d->rx,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&from),&n));
                if(k>0)assert(sendto(d->rx,b,k,0,reinterpret_cast<sockaddr*>(&from),n)==k);
            }return true;
        },[&,d](Pool::EndInfo){close_s(d->ctrl[1]);close_s(d->rx);d->lease.Release();++closed;})==Pool::Result::Accepted);
    }
    assert(!manager.AcquireShared(coord::Protocol::Udp,Pool::kCap));assert(pool.Reserve()<0);
    for(auto n:pool.Observe().loads)assert(n==Lane::kCap);
    for(size_t i=0;i<count;++i){auto& d=datagrams[i];auto& f=*streams[i];char a='t',b=0;assert(Send(f.a[0],&a,1)==1);assert(recv(f.b[0],&b,1,0)==1&&b==a);a='u';assert(Send(d.tx,&a,1)==1);assert(recv(d.tx,&b,1,0)==1&&b==a);}
    for(auto& d:datagrams){close_s(d.ctrl[0]);close_s(d.tx);}
    wait([&]{return closed.load()>=count;});assert(manager.Slots(coord::Protocol::Udp)==0);
    manager.Close();pool.Stop();assert(closed==Pool::kCap&&manager.Drained());
    for(auto& f:streams){close_s(f->a[0]);close_s(f->b[0]);}
    std::puts("PASS shared pool 150 TCP + 150 UDP (six lanes of 50), 301st denied, UDP EOF and all leases drained");
}
std::array<Socket,2> udp_pair() {
    std::array<Socket,2> p{socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP),socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP)};
    std::array<sockaddr_in,2> a{};
    for(size_t i=0;i<2;++i){
        assert(p[i]!=bad);a[i].sin_family=AF_INET;a[i].sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        assert(bind(p[i],reinterpret_cast<sockaddr*>(&a[i]),sizeof(a[i]))==0);
#ifdef _WIN32
        int n=sizeof(a[i]);
#else
        socklen_t n=sizeof(a[i]);
#endif
        assert(getsockname(p[i],reinterpret_cast<sockaddr*>(&a[i]),&n)==0);
    }
    for(size_t i=0;i<2;++i){assert(connect(p[i],reinterpret_cast<sockaddr*>(&a[1-i]),sizeof(a[i]))==0);timeout(p[i]);}
    return p;
}
// Regression of shared-lane empty callbacks while TCP remains busy.
void EventDrivenWatchers(){
    Lane lane;assert(lane.Start());
    std::array<std::array<Socket,2>,49> ctrl{};
    std::array<std::array<Socket,2>,49> udp{};
    std::atomic<unsigned> empty{0},readable{0},closed{0};
    for(size_t i=0;i<ctrl.size();++i){
        ctrl[i]=tcp_pair();udp[i]=udp_pair();
        assert(lane.SubmitWatch(ctrl[i][1],udp[i][1],[&,i](short c,short v){
            if(!c&&!v){++empty;return true;}
            char b=0;if(c&&recv(ctrl[i][1],&b,1,0)==0)return false;
            if(v&kRead){if(recv(udp[i][1],&b,1,0)==1)++readable;}
            return true;
        },[&,i](Lane::EndInfo){close_s(ctrl[i][1]);close_s(udp[i][1]);++closed;})==Lane::Result::Accepted);
    }
    Bridge f;std::atomic<uint64_t> peer{0};
    assert(lane.Submit(f.a[1],f.b[1],&f.up,&f.down,[&](Lane::EndInfo){close_s(f.a[1]);close_s(f.b[1]);++closed;},nullptr,&peer)==Lane::Result::Accepted);
    wait([&]{return empty.load()>=49;});
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    unsigned initial=empty.load();auto start=std::chrono::steady_clock::now();
    for(int i=0;i<100;++i){char a='t',b=0;assert(Send(f.a[0],&a,1)==1);assert(recv(f.b[0],&b,1,0)==1&&b==a);assert(Send(f.b[0],&a,1)==1);assert(recv(f.a[0],&b,1,0)==1&&b==a);}
    auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();
    unsigned extra=empty.load()-initial;
    // One normal maintenance pass per second is permitted.
    assert(extra<=49*(static_cast<unsigned>(ms/1000)+2));assert(peer.load()>0);
    std::printf("PASS 49 idle watchers + TCP: 100 roundtrips, %u maintenance/empty callbacks, %lld ms; peer RX observed\n",extra,static_cast<long long>(ms));
    char c='u';assert(Send(udp[0][0],&c,1)==1);wait([&]{return readable.load()==1;});
    close_s(ctrl[0][0]);wait([&]{return closed.load()==1;});
    lane.Wake();lane.Stop();assert(closed==50&&lane.Observe().active==0);
    for(size_t i=0;i<ctrl.size();++i){if(i)close_s(ctrl[i][0]);close_s(udp[i][0]);}
    close_s(f.a[0]);close_s(f.b[0]);
    std::puts("PASS event-driven watcher readiness, control EOF, explicit wake and drain");
}
void StabilityChecks(){
    auto p=tcp_pair(); assert(dns_pool_check::Reusable(p[0],100,101));
    assert(!dns_pool_check::Reusable(p[0],100,10100));
    char b='x';assert(Send(p[1],&b,1)==1);wait([&]{return !dns_pool_check::Reusable(p[0],100,101);});
    assert(recv(p[0],&b,1,0)==1&&b=='x');close_s(p[1]);wait([&]{return !dns_pool_check::Reusable(p[0],100,101);});close_s(p[0]);
    std::puts("PASS DNS pool quiet/age/stray data/FIN checks, no bytes consumed by validation");
    auto pair=tcp_pair();assert(cancel_io::SetNonblocking(pair[0],true));auto start=cancel_io::Clock::now();
    {cancel_io::DeadlineScope budget(start+std::chrono::milliseconds(80));
      {cancel_io::DeadlineScope nested(start+std::chrono::seconds(2));auto r=cancel_io::Transfer(pair[0],&b,1,false,cancel_io::Deadline::max(),{});assert(r.kind==cancel_io::Kind::Timeout);}
      assert(cancel_io::deadline_limit==start+std::chrono::milliseconds(80));}
    auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(cancel_io::Clock::now()-start).count();assert(elapsed>=50&&elapsed<1000);assert(cancel_io::deadline_limit==cancel_io::Deadline::max());
    assert(Send(pair[1],&b,1)==1);assert(cancel_io::Transfer(pair[0],&b,1,false,cancel_io::Clock::now()+std::chrono::seconds(1),{}).ok());close_s(pair[0]);close_s(pair[1]);
    std::printf("PASS nested absolute DNS budget, cancellation scope restored, timeout %lld ms\n",static_cast<long long>(elapsed));
    std::string decoded; assert(sharing::Hex(L"E4BDA0E5A5BD20",decoded)&&decoded=="\xe4\xbd\xa0\xe5\xa5\xbd ");
    assert(!sharing::Hex(L"ZZ",decoded));assert(sharing::Tag(L"wrong STATE:On\r\nSTATE:Off\r\n",L"STATE:")==L"Off");
    assert(sharing::OwnsStart(true,L"Success",L"On"));assert(!sharing::OwnsStart(true,L"Pending",L"On"));assert(!sharing::OwnsStart(false,L"Success",L"On"));assert(!sharing::OwnsStart(true,L"Success",L"Off"));
    std::puts("PASS strict hotspot reply and UTF-8 credentials, ownership requires completed success + On");
    dial::Pool pool(2,3,std::chrono::milliseconds(100));assert(pool.Start());
    std::atomic<unsigned> active{0},run_done{0},expired{0},cancelled{0};std::atomic<bool> release{false};
    for(int i=0;i<2;++i)assert(pool.Submit([&](dial::Disposition d){assert(d==dial::Disposition::Run);++active;wait([&]{return release.load();});++run_done;}));
    wait([&]{return active.load()==2;});
    for(int i=0;i<3;++i)assert(pool.Submit([&](dial::Disposition d){assert(d==dial::Disposition::Expired);++expired;}));
    assert(!pool.Submit([](dial::Disposition){assert(false);}));assert(pool.Observe().active==2&&pool.Observe().queued==3);
    std::this_thread::sleep_for(std::chrono::milliseconds(125));pool.Expire();assert(expired==3&&pool.Observe().queued==0);
    assert(pool.Submit([&](dial::Disposition d){assert(d==dial::Disposition::Stopped);++cancelled;}));pool.RequestStop();assert(cancelled==1);
    release=true;pool.Join();assert(run_done==2&&pool.Observe().active==0&&pool.Observe().workers==0);
    assert(pool.Start());pool.RequestStop();pool.Join();std::puts("PASS bounded dial admission, expiry and stop callbacks exactly once, restart");
    coord::EndpointLoss loss;assert(!loss.Observe(10000,true,10001,1,0,1000,1));
    std::puts("PASS newer concurrent peer timestamp vetoes endpoint loss");
}
int main() {
#ifdef _WIN32
    WSADATA d{}; assert(WSAStartup(MAKEWORD(2,2),&d)==0);
#endif
    coord::SessionCoordinator manager; assert(manager.Open(1));
    Pool lane; assert(lane.Start());
    // Reserve all 300 slots before any socket is connected. A later successful
    // handoff must consume its existing ticket, not allocate another one.
    std::array<int,Pool::kCap> tickets{};
    for(size_t i=0;i<tickets.size();++i){tickets[i]=lane.Reserve();assert(tickets[i]>=0);
        // v1.0.0: ticket = (gen<<8)|lane; decode the lane index.
        assert(static_cast<size_t>(tickets[i]&0xFF)==i%Pool::kWorkers);}
    assert(lane.Observe().reserved==Pool::kCap && lane.Reserve()<0);
    for(auto& ticket:tickets){lane.Release(ticket);lane.Release(ticket);assert(ticket==-1);}
    assert(lane.Observe().reserved==0);
    lane.Stop();assert(lane.Start());
    std::puts("PASS 300 pre-dial reservations balance across 6 lanes; 301st denied; idempotent return");
    std::array<std::unique_ptr<Bridge>,Pool::kCap> flow;
    std::atomic<int> done{0};
    for(auto& p:flow) {
        p=std::make_unique<Bridge>(); auto* f=p.get();
        f->lease=manager.Acquire(coord::Protocol::Tcp,Pool::kCap+1);
        assert(f->lease); f->lease.SetOwner(coord::LeaseOwner::Io);
        int ticket=lane.Reserve();assert(ticket>=0);
        assert(lane.SubmitReserved(ticket,f->a[1],f->b[1],&f->up,&f->down,[&,f](Pool::EndInfo info){
            auto why=info.why;
            assert(why==Pool::End::Clean && f->lease.Owner()==coord::LeaseOwner::Io); close_s(f->a[1]);close_s(f->b[1]);f->lease.Release();++done;
        })==Pool::Result::Accepted);
        assert(ticket==-1);
    }
    auto full=lane.Observe();
    assert(full.reserved==0 && full.active==Pool::kCap && full.accepting && full.workers==Pool::kWorkers && full.capacity==Pool::kCap);
    for(auto count:full.loads) assert(count==Lane::kCap);
    // Rejected handoff consumes zero bytes. Reuse the original pair.
    auto extra=tcp_pair(); std::atomic<uint64_t> x{0};
    auto extraLease=manager.Acquire(coord::Protocol::Tcp,Pool::kCap+1); assert(extraLease);
    assert(lane.Submit(extra[0],extra[1],&x,&x,[](Pool::EndInfo){assert(false);})==Pool::Result::Rejected);
    assert(Send(extra[0],"q",1)==1); char c; assert(recv(extra[1],&c,1,0)==1&&c=='q');
    close_s(extra[0]);close_s(extra[1]);extraLease.Release();
    assert(lane.Observe().reject_full==1 && lane.Observe().rejected==1);
    std::puts("PASS 300 real TCP pairs distributed across six event loops; 301st rejected before I/O");
    std::vector<std::thread> threads;
    for(size_t i=0;i<flow.size();++i) {
        auto* f=flow[i].get();
        // Each side simultaneously sends and receives independent streams.
        auto u=pattern(256*1024+i*17,static_cast<unsigned>(i));
        auto d=pattern(192*1024+i*13,static_cast<unsigned>(i+50));
        threads.emplace_back([f,u]{write_all(f->a[0],u);});
        threads.emplace_back([f,d]{write_all(f->b[0],d);});
        threads.emplace_back([f,u,i]{read_all(f->b[0],u,i==0);});
        threads.emplace_back([f,d,i]{read_all(f->a[0],d,i==1);});
        if(threads.size()>=64){for(auto& t:threads)t.join();threads.clear();}
    }
    for(auto& t:threads)t.join();
    wait([&]{return done.load()==static_cast<int>(Pool::kCap) && lane.Observe().active==0;});
    for(size_t i=0;i<flow.size();++i) {
        auto& f=*flow[i]; assert(f.up==256*1024+i*17); assert(f.down==192*1024+i*13);
        close_s(f.a[0]);close_s(f.b[0]);
    }
    assert(manager.Drained()); manager.Close();
    std::puts("PASS real 300-pair pool lease handoff and rejected offer release exactly once");
    auto snap=lane.Observe(); assert(snap.active==0&&snap.completed==Pool::kCap&&snap.errors==0);
    std::puts("PASS 300/300 admitted full-duplex streams (transfer batches), binary payloads, partial writes, EOF and half-close");
    // Failed setup rejects before data transfer; owner closes both handles.
    auto fallback=tcp_pair(); coord::IoDetail setup;
    assert(lane.Submit(fallback[0],bad,&x,&x,[](Pool::EndInfo){assert(false);},&setup)==Pool::Result::Rejected);
    assert(setup.stage==coord::IoStage::Setup&&setup.side==1&&setup.code!=0);
    assert(lane.Observe().reject_setup==1 && lane.Observe().errors==0);
    close_s(fallback[0]);close_s(fallback[1]);
    std::puts("PASS failed handoff rejects before stream bytes; caller owns socket cleanup");
    // RST one flow; another remains functional across the pool.
    Bridge failing, healthy; std::atomic<int> isolated{0};
    assert(lane.Submit(failing.a[1],failing.b[1],&failing.up,&failing.down,[&](Pool::EndInfo info){
            auto why=info.why;
        assert(why==Pool::End::SocketError);
        assert(info.detail.stage!=coord::IoStage::None && info.detail.side==0);
        assert(info.detail.code!=0 || info.detail.revents!=0);
        close_s(failing.a[1]);close_s(failing.b[1]);++isolated;
    })==Pool::Result::Accepted);
    assert(lane.Submit(healthy.a[1],healthy.b[1],&healthy.up,&healthy.down,[&](Pool::EndInfo info){
            auto why=info.why;
        assert(why==Pool::End::Clean);close_s(healthy.a[1]);close_s(healthy.b[1]);++isolated;
    })==Pool::Result::Accepted);
    linger reset{1,0}; assert(setsockopt(failing.a[0],SOL_SOCKET,SO_LINGER,reinterpret_cast<const char*>(&reset),sizeof(reset))==0);
    close_s(failing.a[0]);
    write_all(healthy.a[0],"healthy"); read_all(healthy.b[0],"healthy");
    write_all(healthy.b[0],"reply");read_all(healthy.a[0],"reply");
    wait([&]{return isolated.load()==2 && lane.Observe().active==0;}); close_s(failing.b[0]);close_s(healthy.a[0]);close_s(healthy.b[0]);
    std::puts("PASS single-flow RST does not stop other multiplexed sessions");
    // Explicit stop closes only lane-owned flows and releases each once.
    Bridge pending; std::atomic<int> cancelled{0};
    assert(lane.Submit(pending.a[1],pending.b[1],&pending.up,&pending.down,[&](Pool::EndInfo info){
            auto why=info.why;
        assert(why==Pool::End::Cancelled);close_s(pending.a[1]);close_s(pending.b[1]);++cancelled;
    })==Pool::Result::Accepted);
    lane.Stop(); assert(cancelled==1 && lane.Observe().active==0);
    assert(lane.Submit(pending.a[0],pending.b[0],&x,&x,[](Pool::EndInfo){assert(false);})==Pool::Result::Rejected);
    close_s(pending.a[0]);close_s(pending.b[0]);
    auto ended=lane.Observe();
    assert(ended.accepted==Pool::kCap+3 && ended.active==0 && ended.completed==Pool::kCap+1 && ended.errors==1 && ended.cancelled==1);
    assert(ended.accepted==ended.active+ended.completed+ended.errors+ended.cancelled);
    assert(ended.rejected==3 && ended.reject_closed==1 && ended.reject_full==1 && ended.reject_setup==1 && !ended.accepting);
    std::puts("PASS explicit stop drains pool and rejects late handoff; no reconnect");
    // Start the very same object again, not a new Lane. No cross-generation
    // counter residue; accepted socket can actually transfer after restart.
    assert(lane.Start()); assert(!lane.Start());
    auto fresh=lane.Observe();
    assert(fresh.active==0 && fresh.accepted==0 && fresh.rejected==0 && fresh.errors==0 && fresh.completed==0 && fresh.cancelled==0);
    assert(fresh.reject_closed==0 && fresh.reject_full==0 && fresh.reject_setup==0 && fresh.accepting);
    Bridge restarted; std::atomic<int> restart_done{0};
    assert(lane.Submit(restarted.a[1],restarted.b[1],&restarted.up,&restarted.down,[&](Pool::EndInfo info){
        assert(info.why==Pool::End::Clean); close_s(restarted.a[1]);close_s(restarted.b[1]);++restart_done;
    })==Pool::Result::Accepted);
    write_all(restarted.a[0],"new-generation"); read_all(restarted.b[0],"new-generation");
    write_all(restarted.b[0],"ok");read_all(restarted.a[0],"ok");
    wait([&]{return restart_done.load()==1;});
    close_s(restarted.a[0]);close_s(restarted.b[0]);
    lane.Stop(); fresh=lane.Observe(); assert(fresh.accepted==1&&fresh.completed==1&&fresh.active==0);
    std::puts("PASS same-pool restart: all counters reset and real TCP transfer succeeds");

    // Capacity must include the finalizer itself, even while the callback is
    // temporarily delayed. A second shard must remain available and Stop
    // must signal both shards before joining either of them.
    assert(lane.Start()); assert(manager.Open(2));
    Bridge slow, other;
    slow.lease=manager.Acquire(coord::Protocol::Tcp,Pool::kCap);
    other.lease=manager.Acquire(coord::Protocol::Tcp,Pool::kCap);
    assert(slow.lease && other.lease);
    std::atomic<bool> in_finalizer{false}, allow_finish{false}, other_done{false};
    assert(lane.Submit(slow.a[1],slow.b[1],&slow.up,&slow.down,[&](Pool::EndInfo info){
        assert(info.why==Pool::End::Clean); in_finalizer=true;
        wait([&]{return allow_finish.load();});
        close_s(slow.a[1]);close_s(slow.b[1]);slow.lease.Release();
    })==Pool::Result::Accepted);
    assert(lane.Submit(other.a[1],other.b[1],&other.up,&other.down,[&](Pool::EndInfo info){
        assert(info.why==Pool::End::Cancelled);
        close_s(other.a[1]);close_s(other.b[1]);other.lease.Release();other_done=true;
    })==Pool::Result::Accepted);
    write_all(slow.a[0],"a");read_all(slow.b[0],"a");
    write_all(slow.b[0],"b");read_all(slow.a[0],"b");
    wait([&]{return in_finalizer.load();});
    auto finishing=lane.Observe();
    assert(finishing.active==2 && finishing.completed==0 && finishing.loads[0]==1 && finishing.loads[1]==1);
    std::puts("PASS finishing callback retains scheduler capacity and original lease");
    manager.Close(); std::thread stopper([&]{lane.Stop();});
    wait([&]{return other_done.load() && lane.Observe().active==1;});
    assert(!manager.Drained() && !lane.Observe().accepting);
    allow_finish=true; stopper.join();
    assert(manager.Drained() && lane.Observe().active==0 && lane.Observe().errors==0);
    close_s(slow.a[0]);close_s(slow.b[0]);close_s(other.a[0]);close_s(other.b[0]);
    std::puts("PASS stop signals both shards before joining delayed finalizer; no selection-lock deadlock");

    assert(lane.Start()); assert(manager.Open(3));
    std::array<std::unique_ptr<Bridge>,Pool::kCap> idle;
    std::atomic<unsigned> idle_done{0};
    for(auto& p:idle){
        p=std::make_unique<Bridge>(); auto* f=p.get();
        f->lease=manager.Acquire(coord::Protocol::Tcp,Pool::kCap); assert(f->lease);
        assert(lane.Submit(f->a[1],f->b[1],&f->up,&f->down,[&,f](Pool::EndInfo info){
            assert(info.why==Pool::End::Cancelled);close_s(f->a[1]);close_s(f->b[1]);f->lease.Release();++idle_done;
        })==Pool::Result::Accepted);
    }
    auto start=std::chrono::steady_clock::now();
    manager.Close();lane.Stop();
    auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();
    assert(idle_done==Pool::kCap && manager.Drained());
    auto stopped=lane.Observe(); assert(stopped.active==0 && stopped.errors==0 && stopped.cancelled==Pool::kCap);
    for(auto& p:idle){close_s(p->a[0]);close_s(p->b[0]);}
    std::printf("PASS 300 idle TCP pairs cancelled; leases drained in %lld ms\n",static_cast<long long>(ms));
    // v0.8.1: Stop() now clears stale ticket state. The old contract —
    // "restart stays false until every outstanding ticket is returned" —
    // permanently wedged the pool when a holder was destroyed during
    // shutdown without Release (drain-before-restart remains the engine
    // contract, so a stale ticket can never legitimately outlive it).
    // A stale Release after Stop must be a guarded no-op (no underflow).
    assert(lane.Start());int pendingDial=lane.Reserve();assert(pendingDial>=0);lane.Stop();
    assert(lane.Start());              // restart succeeds despite the stale ticket
    lane.Release(pendingDial);          // stale release: guarded no-op
    int postStopTicket=lane.Reserve();assert(postStopTicket>=0);
    lane.Stop();
    std::puts("PASS stop clears stale reservations (restart not wedged); stale release is a no-op");
    MixedIo();
    EventDrivenWatchers();
    StabilityChecks();
#ifdef _WIN32
    WSACleanup();
#endif
}
