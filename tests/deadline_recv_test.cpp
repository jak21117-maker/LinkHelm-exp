#include <cassert>
#include <cstdio>
#include <cstring>
#include <thread>
#include <array>
#include "deadline_recv.h"
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>
#endif
using namespace std::chrono;
using deadline_io::Socket;
#ifdef _WIN32
constexpr Socket invalid = INVALID_SOCKET;
void Close(Socket s) { closesocket(s); }
#else
constexpr Socket invalid = -1;
void Close(Socket s) { close(s); }
#endif
std::array<Socket,2> Pair() {
    Socket l=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP); assert(l!=invalid);
    sockaddr_in a{}; a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(l,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);
    assert(listen(l,1)==0);
#ifdef _WIN32
    int len=sizeof(a);
#else
    socklen_t len=sizeof(a);
#endif
    assert(getsockname(l,reinterpret_cast<sockaddr*>(&a),&len)==0);
    Socket c=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP); assert(c!=invalid);
    assert(connect(c,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0);
    Socket s=accept(l,nullptr,nullptr); assert(s!=invalid); Close(l);
#ifdef _WIN32
    DWORD tmo=1000;
#else
    timeval tmo{1,0};
#endif
    assert(setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&tmo),sizeof(tmo))==0);
    return {c,s};
}
void SendByte(Socket s, char c) { assert(send(s,&c,1,0)==1); }
int main() {
#ifdef _WIN32
    WSADATA w{}; assert(WSAStartup(MAKEWORD(2,2),&w)==0);
#endif
    using deadline_io::ReadExact;
    using deadline_io::Kind;
    uint8_t b[4]{};
    // Regression: the previous select loop returned false after its first
    // 1000ms slice. Delayed valid response must fit the original total budget.
    {
        auto p=Pair(); auto t=steady_clock::now();
        std::thread peer([&]{std::this_thread::sleep_for(milliseconds(1300)); SendByte(p[0],'a'); SendByte(p[0],'b');});
        auto result=ReadExact(p[1],b,2,t+seconds(4)); peer.join();
        assert(result.ok()&&result.bytes==2&&b[0]=='a'&&b[1]=='b');
        std::printf("PASS delayed DNS length at %lld ms (1300ms reply)\n",(long long)duration_cast<milliseconds>(steady_clock::now()-t).count());
        Close(p[0]);Close(p[1]);
    }
    {
        auto p=Pair(); auto t=steady_clock::now();
        std::thread peer([&]{SendByte(p[0],'x'); std::this_thread::sleep_for(milliseconds(1200)); SendByte(p[0],'y');});
        auto result=ReadExact(p[1],b,2,t+seconds(4)); peer.join();
        assert(result.ok()&&result.bytes==2&&b[0]=='x'&&b[1]=='y');
        std::puts("PASS fragmented DNS read with >1s inter-fragment delay"); Close(p[0]);Close(p[1]);
    }
    {
        auto p=Pair(); auto t=steady_clock::now(); SendByte(p[0],'z');
        auto result=ReadExact(p[1],b,2,t+milliseconds(1500));
        auto elapsed=duration_cast<milliseconds>(steady_clock::now()-t).count();
        assert(result.kind==Kind::Timeout&&result.bytes==1&&elapsed>=1400&&elapsed<4000);
        std::printf("PASS total deadline with partial reply (%lld ms, 1 byte)\n",(long long)elapsed); Close(p[0]);Close(p[1]);
    }
    {
        auto p=Pair(); SendByte(p[0],'e'); Close(p[0]);
        auto t=steady_clock::now(); auto result=ReadExact(p[1],b,2,t+seconds(4));
        assert(result.kind==Kind::Eof&&result.bytes==1);
        assert(steady_clock::now()-t<seconds(2));
        std::puts("PASS partial reply then EOF, distinct from timeout"); Close(p[1]);
    }
    {
        auto p=Pair(); linger reset{1,0};
        assert(setsockopt(p[0],SOL_SOCKET,SO_LINGER,reinterpret_cast<const char*>(&reset),sizeof(reset))==0);
        Close(p[0]); auto result=ReadExact(p[1],b,2,steady_clock::now()+seconds(4));
        assert(result.kind==Kind::Error&&result.code!=0);
        std::printf("PASS real socket reset, native error=%d\n",result.code); Close(p[1]);
    }
    {
        auto p=Pair(); auto t=steady_clock::now(); auto overall=t+seconds(20);
        assert(deadline_io::ResponseDeadline(overall,t,true)==t+seconds(3));
        assert(deadline_io::ResponseDeadline(t+seconds(1),t,true)==t+seconds(1));
        assert(deadline_io::ResponseDeadline(overall,t,false)==overall);
        auto result=ReadExact(p[1],b,2,deadline_io::ResponseDeadline(overall,t,true));
        auto elapsed=duration_cast<milliseconds>(steady_clock::now()-t).count();
        assert(result.kind==Kind::Timeout&&elapsed>=2900&&elapsed<5500&&steady_clock::now()<overall);
        Close(p[0]);Close(p[1]);
        auto fresh=Pair(); SendByte(fresh[0],'r'); SendByte(fresh[0],'y');
        result=ReadExact(fresh[1],b,2,deadline_io::ResponseDeadline(overall,steady_clock::now(),false));
        assert(result.ok()&&b[0]=='r'&&b[1]=='y'); Close(fresh[0]);Close(fresh[1]);
        std::printf("PASS silent pooled link bounded to %lld ms; fresh reply fits remaining deadline\n",(long long)elapsed);
    }
    {
        auto p=Pair(); std::atomic<bool> running{true}; auto t=steady_clock::now();
        std::thread stop([&]{std::this_thread::sleep_for(milliseconds(100)); running=false;});
        auto result=ReadExact(p[1],b,2,t+seconds(20),&running); stop.join();
        auto elapsed=duration_cast<milliseconds>(steady_clock::now()-t).count();
        assert(result.kind==Kind::Cancelled&&result.bytes==0&&elapsed<2500);
        std::printf("PASS explicit stop cancels DNS receive at slice boundary (%lld ms)\n",(long long)elapsed);
        Close(p[0]);Close(p[1]);
    }
#ifdef _WIN32
    WSACleanup();
#endif
}
