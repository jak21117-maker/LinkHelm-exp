// v0.7.10: cancellable readiness/transfer for sockets owned by the caller.
// No reconnect, no cross-thread close, no additional transport protocol.
#pragma once
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#endif
namespace cancel_io {
using Clock=std::chrono::steady_clock;
using Deadline=Clock::time_point;
struct Token {
    const std::atomic<bool>* running=nullptr;
    const std::atomic<bool>* cancelled=nullptr;
    bool Stopped() const noexcept { return (running && !running->load()) || (cancelled && cancelled->load()); }
};
inline thread_local Token current{};
inline thread_local Deadline deadline_limit=Deadline::max();
class DeadlineScope {
    Deadline old_;
public:
    explicit DeadlineScope(Deadline d):old_(deadline_limit){deadline_limit=std::min(d,old_);}
    ~DeadlineScope(){deadline_limit=old_;}
    DeadlineScope(const DeadlineScope&)=delete;
    DeadlineScope& operator=(const DeadlineScope&)=delete;
};
class Scope {
    Token old_;
public:
    explicit Scope(Token t):old_(current){current=t;}
    ~Scope(){current=old_;}
    Scope(const Scope&)=delete;
    Scope& operator=(const Scope&)=delete;
};
#ifdef _WIN32
using Socket=SOCKET;
inline int Error(){return WSAGetLastError();}
inline bool Transient(int e){return e==WSAEWOULDBLOCK || e==WSAEINTR;}
inline bool SetNonblocking(Socket s,bool on){u_long v=on?1:0;return ioctlsocket(s,FIONBIO,&v)==0;}
inline int Ready(Socket s,bool write,int ms){
    fd_set f,x; FD_ZERO(&f);FD_SET(s,&f);FD_ZERO(&x);FD_SET(s,&x);
    timeval tv{ms/1000,(ms%1000)*1000};
    return select(0,write?nullptr:&f,write?&f:nullptr,&x,&tv);
}
inline int Send(Socket s,const char* p,int n){return send(s,p,n,0);}
constexpr int kCancelCode=WSAEINTR, kTimeoutCode=WSAETIMEDOUT;
#else
using Socket=int;
inline int Error(){return errno;}
inline bool Transient(int e){return e==EINTR||e==EAGAIN||e==EWOULDBLOCK;}
inline bool SetNonblocking(Socket s,bool on){int f=fcntl(s,F_GETFL);return f>=0&&fcntl(s,F_SETFL,on?f|O_NONBLOCK:f&~O_NONBLOCK)==0;}
inline int Ready(Socket s,bool write,int ms){pollfd p{s,static_cast<short>(write?POLLOUT:POLLIN),0};return poll(&p,1,ms);}
inline int Send(Socket s,const char* p,int n){return static_cast<int>(send(s,p,n,MSG_NOSIGNAL));}
constexpr int kCancelCode=EINTR, kTimeoutCode=ETIMEDOUT;
#endif
enum class Kind {Ok,Cancelled,Timeout,Eof,Error};
struct Result {Kind kind=Kind::Ok;int code=0;int bytes=0;bool ok() const{return kind==Kind::Ok;}};
inline Result Wait(Socket s,bool write,Deadline until,Token token){
    until=std::min(until,deadline_limit);
    for(;;){
        if(token.Stopped())return {Kind::Cancelled,kCancelCode,0};
        int ms=100;
        if(until!=Deadline::max()){
            auto left=std::chrono::duration_cast<std::chrono::milliseconds>(until-Clock::now()).count();
            if(left<=0)return {Kind::Timeout,kTimeoutCode,0};
            ms=static_cast<int>(std::min<int64_t>(left,100));
        }
        int n=Ready(s,write,ms);
        if(token.Stopped())return {Kind::Cancelled,kCancelCode,0};
        if(n>0)return {};
        if(n<0){int e=Error();if(!Transient(e))return {Kind::Error,e,0};}
    }
}
// Returns an already nonblocking connected socket; caller owns close.
#ifdef _WIN32
using AddrLen=int;
inline bool Connecting(int e){return e==WSAEWOULDBLOCK||e==WSAEINPROGRESS||e==WSAEALREADY;}
#else
using AddrLen=socklen_t;
inline bool Connecting(int e){return e==EINPROGRESS||e==EALREADY||e==EINTR;}
#endif
inline bool Connect(Socket s,const sockaddr* a,AddrLen len,Deadline until,Token token){
    until=std::min(until,deadline_limit);
    if(token.Stopped()||Clock::now()>=until||!SetNonblocking(s,true))return false;
    if(connect(s,a,len)==0)return !token.Stopped();
    if(!Connecting(Error()))return false;
    if(!Wait(s,true,until,token).ok())return false;
    int e=0;AddrLen n=sizeof(e);
    return getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&n)==0&&e==0&&!token.Stopped();
}
// Nonblocking sockets only. One logical deadline, not an idle timeout.
// read_some=true completes on the first positive recv (stream reader).
inline Result Transfer(Socket s,char* data,int len,bool write,Deadline until,Token token,bool read_some=false){
    until=std::min(until,deadline_limit);
    int done=0;
    while(done<len){
        if(token.Stopped())return {Kind::Cancelled,kCancelCode,done};
        if(until!=Deadline::max() && Clock::now()>=until)return {Kind::Timeout,kTimeoutCode,done};
        int n=write?Send(s,data+done,len-done):static_cast<int>(recv(s,data+done,len-done,0));
        if(n>0){done+=n;if(read_some)break;continue;}
        if(n==0)return {write?Kind::Error:Kind::Eof,0,done};
        int e=Error();if(!Transient(e))return {Kind::Error,e,done};
        auto r=Wait(s,write,until,token);if(!r.ok()){r.bytes=done;return r;}
    }
    return {Kind::Ok,0,done};
}
// Used only for exclusively owned, originally blocking handshake sockets.
// On restore failure the caller must retire the socket, even if I/O succeeded.
inline Result BlockingTransfer(Socket s,char* data,int len,bool write,Deadline until,Token token){
    if(token.Stopped())return {Kind::Cancelled,kCancelCode,0};
    if(!SetNonblocking(s,true))return {Kind::Error,Error(),0};
    auto r=Transfer(s,data,len,write,until,token);
    if(!SetNonblocking(s,false))return {Kind::Error,Error(),r.bytes};
    return r;
}
} // namespace cancel_io
