// Production portable cancellation and bounded logging primitives; real TCP loopback.
#include "cancel_io.h"
#include "bounded_queue.h"
#include "link_coord.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
using namespace cancel_io;
using namespace std::chrono;
#ifdef _WIN32
constexpr Socket bad=INVALID_SOCKET;
void close_s(Socket s){closesocket(s);}
constexpr int shut_send=SD_SEND;
#else
constexpr Socket bad=-1;
void close_s(Socket s){close(s);}
constexpr int shut_send=SHUT_WR;
#endif
std::array<Socket,2> pair_tcp(){
    Socket l=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);assert(l!=bad);
    sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(l,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);assert(listen(l,1)==0);
    AddrLen n=sizeof(a);assert(getsockname(l,reinterpret_cast<sockaddr*>(&a),&n)==0);
    Socket c=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);assert(c!=bad);
    assert(Connect(c,reinterpret_cast<sockaddr*>(&a),sizeof(a),Clock::now()+seconds(3),{}));
    assert(SetNonblocking(c,false));Socket s=accept(l,nullptr,nullptr);assert(s!=bad);close_s(l);
    return {c,s};
}
void close_pair(std::array<Socket,2> p){close_s(p[0]);close_s(p[1]);}
int main(){
#ifdef _WIN32
    WSADATA data{};assert(WSAStartup(MAKEWORD(2,2),&data)==0);
#endif
    {
        coord::SessionCoordinator m;assert(m.Open(1));std::atomic<bool> running{true};std::atomic<int> ready{0};
        std::vector<std::thread> workers;std::vector<Socket> peers;
        for(int i=0;i<22;++i){auto p=pair_tcp();peers.push_back(p[1]);auto lease=m.Acquire(coord::Protocol::Tcp,32);assert(lease);
            workers.emplace_back([s=p[0],lease=std::move(lease),&running,&ready]()mutable{
                ++ready;char c=0;auto r=BlockingTransfer(s,&c,1,false,Clock::now()+seconds(18),{&running,nullptr});
                assert(r.kind==Kind::Cancelled&&r.bytes==0);close_s(s);lease.Release();
            });
        }
        while(ready.load()!=22)std::this_thread::sleep_for(milliseconds(1));
        std::this_thread::sleep_for(milliseconds(20));auto t=Clock::now();m.Close();running=false;
        for(auto& th:workers)th.join();
        for(auto s:peers)close_s(s);
        auto ms=duration_cast<milliseconds>(Clock::now()-t).count();assert(ms<1500&&m.Drained());assert(m.Open(2));m.Close();
        std::printf("PASS 22 silent TCP handshakes cancelled; leases drained in %lld ms; new generation admitted\n",(long long)ms);
    }
    {
        auto p=pair_tcp();std::thread peer([&]{assert(Send(p[1],"a",1)==1);std::this_thread::sleep_for(milliseconds(1300));assert(Send(p[1],"b",1)==1);});
        char b[2]{};auto r=BlockingTransfer(p[0],b,2,false,Clock::now()+seconds(3),{});peer.join();assert(r.ok()&&b[0]=='a'&&b[1]=='b');
#ifndef _WIN32
        assert(!(fcntl(p[0],F_GETFL)&O_NONBLOCK));
#endif
        auto t=Clock::now();r=BlockingTransfer(p[0],b,1,false,t+milliseconds(250),{});auto ms=duration_cast<milliseconds>(Clock::now()-t).count();
        assert(r.kind==Kind::Timeout&&ms>=240&&ms<1500);close_pair(p);
        std::printf("PASS fragmented handshake (>1s) preserved; blocking mode restored on Linux; real deadline %lld ms\n",(long long)ms);
    }
    {
        auto p=pair_tcp();int b=4096;assert(setsockopt(p[0],SOL_SOCKET,SO_SNDBUF,reinterpret_cast<char*>(&b),sizeof(b))==0);
        assert(setsockopt(p[1],SOL_SOCKET,SO_RCVBUF,reinterpret_cast<char*>(&b),sizeof(b))==0);
        assert(SetNonblocking(p[0],true));std::atomic<bool> stop{false};std::vector<char> bytes(16*1024*1024,'x');Result r{};int sent=0;
        // Loopback buffers differ per OS (Windows drains 16 MB in ~120 ms), so
        // keep offering chunks until the peer window fills or stop is observed.
        std::thread writer([&]{
            for(;;){
                auto one=Transfer(p[0],bytes.data(),(int)bytes.size(),true,Deadline::max(),{nullptr,&stop});
                sent+=one.bytes;
                if(!one.ok()){r=one;r.bytes=sent;return;}
            }
        });
        std::this_thread::sleep_for(milliseconds(120));auto t=Clock::now();stop=true;writer.join();auto ms=duration_cast<milliseconds>(Clock::now()-t).count();
        assert(r.kind==Kind::Cancelled&&r.bytes>0&&ms<1500);close_pair(p);
        std::printf("PASS blocked send cancellation under backpressure in %lld ms; partial bytes=%d\n",(long long)ms,r.bytes);
    }
    {
        auto p=pair_tcp();assert(SetNonblocking(p[0],true));assert(SetNonblocking(p[1],true));char a[]="test",b[4]{};
        assert(Transfer(p[0],a,4,true,Clock::now()+seconds(1),{}).ok());assert(shutdown(p[0],shut_send)==0);
        assert(Transfer(p[1],b,4,false,Clock::now()+seconds(1),{}).ok());for(int i=0;i<4;++i)assert(b[i]==a[i]);
        assert(Transfer(p[1],b,4,false,Clock::now()+seconds(1),{},true).kind==Kind::Eof);
        assert(Transfer(p[1],a,4,true,Clock::now()+seconds(1),{}).ok());assert(Transfer(p[0],b,4,false,Clock::now()+seconds(1),{}).ok());close_pair(p);
        std::puts("PASS FIN half-close and reverse TCP payload preserved");
    }
    {
        std::atomic<bool> running{true},cancel{true};assert(!current.Stopped());{Scope outer({&running,nullptr});assert(!current.Stopped());{Scope inner({nullptr,&cancel});assert(current.Stopped());}assert(!current.Stopped());running=false;assert(current.Stopped());}assert(!current.Stopped());
        std::puts("PASS cancellation token scopes and both flag polarities");
    }
    {
        BoundedQueue<int,128> q;std::vector<std::thread> threads;
        for(int i=0;i<8;++i)threads.emplace_back([&q,i]{for(int j=0;j<1000;++j)q.Push(i*1000+j);});
        for(auto& t:threads)t.join();
        auto a=q.Take(64),b=q.Take();assert(a.items.size()==64&&b.items.size()==64&&a.dropped==7872&&b.dropped==0&&q.Empty());
        q.Push(42);assert(q.Take().items.front()==42);
        std::puts("PASS 8000 concurrent log events; queue bounded, lost count exact, subsequent push works");
    }
#ifdef _WIN32
    WSACleanup();
#endif
}
