// Linux regression of the production Lane with a test-only poll wrapper.
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <string>
#include <poll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
static std::atomic<int> injected_fd{-1};
static std::atomic<int> injection_mode{0}; // 1=once on readable, 2=persistent no-data
static std::atomic<unsigned> injections{0};
static int InjectPoll(pollfd* p, nfds_t n, int ms) {
    int result=::poll(p,n,injection_mode.load()==2 ? 0 : ms);
    if(result<0)return result;
    for(nfds_t i=0;i<n;++i) {
        if(p[i].fd!=injected_fd.load())continue;
        if(injection_mode.load()==1 && (p[i].revents&POLLIN) && injections.load()==0) {
            ++injections; p[i].revents|=POLLERR|POLLHUP;
        } else if(injection_mode.load()==2 && p[i].revents==0) {
            ++injections; ++result; p[i].revents=POLLERR|POLLHUP;
        }
    }
    if(result==0 && injection_mode.load()==2) return ::poll(p,n,ms);
    return result;
}
#define poll InjectPoll
#include "tcp_io_lane.h"
#undef poll
using namespace tcpio;
static std::array<Socket,2> PairTcp(){
    int l=socket(AF_INET,SOCK_STREAM,0); assert(l>=0);
    sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(l,(sockaddr*)&a,sizeof(a))==0);assert(listen(l,1)==0);
    socklen_t n=sizeof(a);assert(getsockname(l,(sockaddr*)&a,&n)==0);
    int c=socket(AF_INET,SOCK_STREAM,0);assert(c>=0);assert(connect(c,(sockaddr*)&a,n)==0);
    int s=accept(l,nullptr,nullptr);assert(s>=0);close(l);
    timeval tv{3,0};for(int f:{c,s})assert(setsockopt(f,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))==0);
    return {c,s};
}
static std::string ReadToEof(int s){
    std::string out; char b[128];int n;
    while((n=recv(s,b,sizeof(b),0))>0)out.append(b,n);
    assert(n==0); return out;
}
static void WaitClean(Lane& lane,std::atomic<int>& result){
    for(int i=0;i<200&&result.load()<0;++i)std::this_thread::sleep_for(std::chrono::milliseconds(5));
    assert(result==static_cast<int>(Lane::End::Clean));lane.Stop();
    assert(lane.Observe().errors==0 && lane.Observe().active==0);
}
static void Once(){
    Lane lane;assert(lane.Start());auto a=PairTcp(),b=PairTcp();
    std::atomic<uint64_t> up{0},down{0};std::atomic<int> result{-1};
    injected_fd=a[1];injections=0;injection_mode=1;
    assert(lane.Submit(a[1],b[1],&up,&down,[&](Lane::EndInfo info){close(a[1]);close(b[1]);result=static_cast<int>(info.why);})==Lane::Result::Accepted);
    const std::string payload="payload-before-FIN",reply="reply-after-FIN";
    assert(Send(a[0],payload.data(),payload.size())==(int)payload.size());assert(HalfClose(a[0])==0);
    assert(ReadToEof(b[0])==payload);
    assert(Send(b[0],reply.data(),reply.size())==(int)reply.size());assert(HalfClose(b[0])==0);
    assert(ReadToEof(a[0])==reply); WaitClean(lane,result);
    close(a[0]);close(b[0]);assert(injections==1);
    assert(up==payload.size() && down==reply.size());
}
static void Persistent(){
    Lane lane;assert(lane.Start());auto a=PairTcp(),b=PairTcp(),c=PairTcp(),d=PairTcp();
    std::atomic<uint64_t> up{0},down{0},up2{0},down2{0};std::atomic<int> result{-1},result2{-1};
    injected_fd=a[1];injections=0;injection_mode=2;
    assert(lane.Submit(a[1],b[1],&up,&down,[&](Lane::EndInfo info){close(a[1]);close(b[1]);result=static_cast<int>(info.why);})==Lane::Result::Accepted);
    assert(lane.Submit(c[1],d[1],&up2,&down2,[&](Lane::EndInfo info){close(c[1]);close(d[1]);result2=static_cast<int>(info.why);})==Lane::Result::Accepted);
    std::this_thread::sleep_for(std::chrono::milliseconds(220));
    unsigned count=injections.load(); assert(count>0 && count<45);assert(result.load()<0);
    const std::string payload="another flow unaffected";
    assert(Send(c[0],payload.data(),payload.size())==(int)payload.size());assert(HalfClose(c[0])==0);
    assert(ReadToEof(d[0])==payload);assert(HalfClose(d[0])==0);assert(ReadToEof(c[0]).empty());
    for(int i=0;i<200&&result2.load()<0;++i)std::this_thread::sleep_for(std::chrono::milliseconds(5));
    assert(result2==static_cast<int>(Lane::End::Clean));
    injection_mode=0;
    assert(Send(a[0],payload.data(),payload.size())==(int)payload.size());assert(HalfClose(a[0])==0);
    assert(ReadToEof(b[0])==payload);assert(HalfClose(b[0])==0);assert(ReadToEof(a[0]).empty());
    WaitClean(lane,result);for(int s:{a[0],b[0],c[0],d[0]})close(s);
    std::printf("PASS persistent ambiguous event backoff, %u synthetic events in 220ms, other flow preserved\n",count);
}
int main(){for(int i=0;i<20;++i)Once();std::puts("PASS ERR|HUP with zero SO_ERROR: 20/20 real TCP bidirectional FIN/data tests");Persistent();}
