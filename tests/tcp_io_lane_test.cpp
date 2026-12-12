// Exercise the SAME lane header used by production. Linux poll / Windows WSAPoll.
// No WinDivert, no proxy handshake, no external hosts. Real loopback TCP.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <algorithm>
#include "tcp_io_lane.h"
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
int main() {
#ifdef _WIN32
    WSADATA d{}; assert(WSAStartup(MAKEWORD(2,2),&d)==0);
#endif
    coord::SessionCoordinator manager; assert(manager.Open(1));
    Lane lane; assert(lane.Start());
    std::array<std::unique_ptr<Bridge>,Lane::kCap> flow;
    std::atomic<int> done{0};
    for(auto& p:flow) {
        p=std::make_unique<Bridge>(); auto* f=p.get();
        f->lease=manager.Acquire(coord::Protocol::Tcp,Lane::kCap+1);
        assert(f->lease); f->lease.SetOwner(coord::LeaseOwner::Io);
        assert(lane.Submit(f->a[1],f->b[1],&f->up,&f->down,[&,f](Lane::EndInfo info){
            auto why=info.why;
            assert(why==Lane::End::Clean && f->lease.Owner()==coord::LeaseOwner::Io); close_s(f->a[1]);close_s(f->b[1]);f->lease.Release();++done;
        })==Lane::Result::Accepted);
    }
    assert(lane.Observe().active==Lane::kCap && lane.Observe().accepting);
    // Rejected handoff consumes zero bytes. Reuse the original pair.
    auto extra=tcp_pair(); std::atomic<uint64_t> x{0};
    auto extraLease=manager.Acquire(coord::Protocol::Tcp,Lane::kCap+1); assert(extraLease);
    assert(lane.Submit(extra[0],extra[1],&x,&x,[](Lane::EndInfo){assert(false);})==Lane::Result::Rejected);
    assert(Send(extra[0],"q",1)==1); char c; assert(recv(extra[1],&c,1,0)==1&&c=='q');
    close_s(extra[0]);close_s(extra[1]);extraLease.Release();
    assert(lane.Observe().reject_full==1 && lane.Observe().rejected==1);
    std::puts("PASS 50 real TCP pairs share one event loop; capacity rejection consumes no bytes");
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
    }
    for(auto& t:threads)t.join();
    wait([&]{return done.load()==static_cast<int>(Lane::kCap) && lane.Observe().active==0;});
    for(size_t i=0;i<flow.size();++i) {
        auto& f=*flow[i]; assert(f.up==256*1024+i*17); assert(f.down==192*1024+i*13);
        close_s(f.a[0]);close_s(f.b[0]);
    }
    assert(manager.Drained()); manager.Close();
    std::puts("PASS real 50-session lane lease handoff and rejected offer release exactly once");
    auto snap=lane.Observe(); assert(snap.active==0&&snap.completed==Lane::kCap&&snap.errors==0);
    std::puts("PASS 50/50 concurrent full-duplex streams, binary payloads, partial writes, EOF and half-close");
    // Failed setup rejects before data transfer; owner closes both handles.
    auto fallback=tcp_pair(); coord::IoDetail setup;
    assert(lane.Submit(fallback[0],bad,&x,&x,[](Lane::EndInfo){assert(false);},&setup)==Lane::Result::Rejected);
    assert(setup.stage==coord::IoStage::Setup&&setup.side==1&&setup.code!=0);
    assert(lane.Observe().reject_setup==1 && lane.Observe().errors==0);
    close_s(fallback[0]);close_s(fallback[1]);
    std::puts("PASS failed handoff rejects before stream bytes; caller owns socket cleanup");
    // RST one flow; another remains functional on the same scheduler.
    Bridge failing, healthy; std::atomic<int> isolated{0};
    assert(lane.Submit(failing.a[1],failing.b[1],&failing.up,&failing.down,[&](Lane::EndInfo info){
            auto why=info.why;
        assert(why==Lane::End::SocketError);
        assert(info.detail.stage!=coord::IoStage::None && info.detail.side==0);
        assert(info.detail.code!=0 || info.detail.revents!=0);
        close_s(failing.a[1]);close_s(failing.b[1]);++isolated;
    })==Lane::Result::Accepted);
    assert(lane.Submit(healthy.a[1],healthy.b[1],&healthy.up,&healthy.down,[&](Lane::EndInfo info){
            auto why=info.why;
        assert(why==Lane::End::Clean);close_s(healthy.a[1]);close_s(healthy.b[1]);++isolated;
    })==Lane::Result::Accepted);
    linger reset{1,0}; assert(setsockopt(failing.a[0],SOL_SOCKET,SO_LINGER,reinterpret_cast<const char*>(&reset),sizeof(reset))==0);
    close_s(failing.a[0]);
    write_all(healthy.a[0],"healthy"); read_all(healthy.b[0],"healthy");
    write_all(healthy.b[0],"reply");read_all(healthy.a[0],"reply");
    wait([&]{return isolated.load()==2 && lane.Observe().active==0;}); close_s(failing.b[0]);close_s(healthy.a[0]);close_s(healthy.b[0]);
    std::puts("PASS single-flow RST does not stop other multiplexed sessions");
    // Explicit stop closes only lane-owned flows and releases each once.
    Bridge pending; std::atomic<int> cancelled{0};
    assert(lane.Submit(pending.a[1],pending.b[1],&pending.up,&pending.down,[&](Lane::EndInfo info){
            auto why=info.why;
        assert(why==Lane::End::Cancelled);close_s(pending.a[1]);close_s(pending.b[1]);++cancelled;
    })==Lane::Result::Accepted);
    lane.Stop(); assert(cancelled==1 && lane.Observe().active==0);
    assert(lane.Submit(pending.a[0],pending.b[0],&x,&x,[](Lane::EndInfo){assert(false);})==Lane::Result::Rejected);
    close_s(pending.a[0]);close_s(pending.b[0]);
    auto ended=lane.Observe();
    assert(ended.accepted==Lane::kCap+3 && ended.active==0 && ended.completed==Lane::kCap+1 && ended.errors==1 && ended.cancelled==1);
    assert(ended.accepted==ended.active+ended.completed+ended.errors+ended.cancelled);
    assert(ended.rejected==3 && ended.reject_closed==1 && ended.reject_full==1 && ended.reject_setup==1 && !ended.accepting);
    std::puts("PASS explicit stop drains lane and rejects late handoff; no reconnect");
    // Start the very same object again, not a new Lane. No cross-generation
    // counter residue; accepted socket can actually transfer after restart.
    assert(lane.Start()); assert(!lane.Start());
    auto fresh=lane.Observe();
    assert(fresh.active==0 && fresh.accepted==0 && fresh.rejected==0 && fresh.errors==0 && fresh.completed==0 && fresh.cancelled==0);
    assert(fresh.reject_closed==0 && fresh.reject_full==0 && fresh.reject_setup==0 && fresh.accepting);
    Bridge restarted; std::atomic<int> restart_done{0};
    assert(lane.Submit(restarted.a[1],restarted.b[1],&restarted.up,&restarted.down,[&](Lane::EndInfo info){
        assert(info.why==Lane::End::Clean); close_s(restarted.a[1]);close_s(restarted.b[1]);++restart_done;
    })==Lane::Result::Accepted);
    write_all(restarted.a[0],"new-generation"); read_all(restarted.b[0],"new-generation");
    write_all(restarted.b[0],"ok");read_all(restarted.a[0],"ok");
    wait([&]{return restart_done.load()==1;});
    close_s(restarted.a[0]);close_s(restarted.b[0]);
    lane.Stop(); fresh=lane.Observe(); assert(fresh.accepted==1&&fresh.completed==1&&fresh.active==0);
    std::puts("PASS same-lane restart: all counters reset and real TCP transfer succeeds");
#ifdef _WIN32
    WSACleanup();
#endif
}
