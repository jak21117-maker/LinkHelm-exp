// v0.7.14: local I/O multiplexing of TCP pairs and UDP associations.
// No wire framing, no dialing/reconnect, no socket close ownership here.
// v0.8.1: Stop() is safe when invoked from a lane done callback (signal-only
// in that case; the join is left to a later cross-thread Stop).
#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include "link_coord.h"
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <process.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

namespace tcpio {
class Lane;
// v1.0.0 (review W02): the lane worker currently running on THIS thread.
// Published/cleared by Lane::Run, read by Lane::Stop for the portable
// self-join guard (a done callback must never join its own worker).
inline thread_local Lane* t_worker_self = nullptr;
#ifdef _WIN32
using Socket = SOCKET;
using PollFd = WSAPOLLFD;
constexpr short kRead = POLLRDNORM, kWrite = POLLWRNORM;
inline bool SetNonblocking(Socket s, bool enabled) { u_long v = enabled ? 1 : 0; return ioctlsocket(s, FIONBIO, &v) == 0; }
inline int LastError() { return WSAGetLastError(); }
inline bool Transient(int e) { return e == WSAEWOULDBLOCK || e == WSAEINTR; }
inline int SocketError(Socket s) { int e=0, n=sizeof(e); return getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&n)==0 ? e : LastError(); }
inline int Poll(PollFd* p, size_t n, int ms) { return WSAPoll(p, static_cast<ULONG>(n), ms); }
inline int Send(Socket s, const char* p, int n) { return send(s, p, n, 0); }
inline int HalfClose(Socket s) { return shutdown(s, SD_SEND); }
#else
using Socket = int;
using PollFd = pollfd;
constexpr short kRead = POLLIN, kWrite = POLLOUT;
inline bool SetNonblocking(Socket s, bool enabled) { int f = fcntl(s, F_GETFL); return f >= 0 && fcntl(s, F_SETFL, enabled ? f | O_NONBLOCK : f & ~O_NONBLOCK) == 0; }
inline int LastError() { return errno; }
inline bool Transient(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINTR; }
inline int SocketError(Socket s) { int e=0; socklen_t n=sizeof(e); return getsockopt(s,SOL_SOCKET,SO_ERROR,&e,&n)==0 ? e : LastError(); }
inline int Poll(PollFd* p, size_t n, int ms) { return poll(p, n, ms); }
inline int Send(Socket s, const char* p, int n) { return static_cast<int>(send(s, p, n, MSG_NOSIGNAL)); }
inline int HalfClose(Socket s) { return shutdown(s, SHUT_WR); }
#endif

class Lane {
public:
    // v1.0.0 (review W03): 16 KiB per direction (was 32). Backpressure,
    // partial-write and half-close logic are size-independent; at 300 TCP
    // sessions this saves ~9.4 MiB of resident payload buffers.
    static constexpr size_t kCap = 50, kBuffer = 16384;
    enum class Result { Accepted, Rejected };
    using End = coord::EndReason;
    using EndInfo = coord::EndInfo;
    using Done = std::function<void(EndInfo)>;
    // Two descriptors (TCP control and UDP relay), one logical admission.
    using Watch = std::function<bool(short,short)>;
    struct Snapshot {
        unsigned active;
        uint64_t accepted, rejected, errors, completed, cancelled;
        uint64_t reject_closed, reject_full, reject_setup;
        bool accepting;
    };
    Lane() = default;
    Lane(const Lane&) = delete;
    Lane& operator=(const Lane&) = delete;
    ~Lane() { Stop(); }
    // The Windows CRT thread API reports launch failure without exceptions.
    bool Start() {
        std::lock_guard<std::mutex> lifecycle(lifecycle_mtx_);
        std::lock_guard<std::mutex> lk(mtx_);
        if (started_ || active_.load() != 0 || !pending_.empty()) return false;
        accepted_=0; rejected_=0; errors_=0; completed_=0; cancelled_=0;
        reject_closed_=0; reject_full_=0; reject_setup_=0;
        pending_.reserve(kCap);
        if (!OpenWake()) return false;
        stop_requested_.store(false);
        open_ = true;
#ifdef _WIN32
        worker_ = reinterpret_cast<HANDLE>(_beginthreadex(nullptr, 0, &Entry, this, 0, nullptr));
        if (!worker_) { open_ = false; CloseWake(); return false; }
#else
        worker_ = std::thread([this] { Run(); });
#endif
        started_ = true;
        return true;
    }
    // The caller owns both sockets until Accepted, and never uses their I/O
    // after handoff. On Rejected no bytes were consumed; caller closes its socket pair.
    Result Submit(Socket a, Socket b, std::atomic<uint64_t>* up,
                  std::atomic<uint64_t>* down, Done done,
                  coord::IoDetail* detail = nullptr, std::atomic<uint64_t>* peer_rx = nullptr) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (detail) *detail = {};
        if (!open_) { ++rejected_; ++reject_closed_; return Result::Rejected; }
        if (active_.load() >= kCap) { ++rejected_; ++reject_full_; return Result::Rejected; }
        if (!SetNonblocking(a, true)) {
            const int e = LastError();
            if (detail) *detail = {coord::IoStage::Setup,0,e,0};
            ++rejected_; ++reject_setup_; return Result::Rejected;
        }
        if (!SetNonblocking(b, true)) {
            const int e = LastError();
            if (detail) *detail = {coord::IoStage::Setup,1,e,0};
            ++rejected_; ++reject_setup_; return Result::Rejected;
        }
        auto f = std::make_unique<Flow>();
        f->s = {a,b}; f->bytes = {up,down}; f->done = std::move(done); f->peer_rx=peer_rx;
        f->dir = std::make_unique<std::array<Direction,2>>();
        pending_.push_back(std::move(f)); ++active_; ++accepted_;
        SignalLocked();
        return Result::Accepted;
    }
    Result SubmitWatch(Socket a, Socket b, Watch watch, Done done) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!open_) { ++rejected_; ++reject_closed_; return Result::Rejected; }
        if (active_.load() >= kCap) { ++rejected_; ++reject_full_; return Result::Rejected; }
        if (!SetNonblocking(a,true) || !SetNonblocking(b,true)) {
            ++rejected_; ++reject_setup_; return Result::Rejected;
        }
        auto f=std::make_unique<Flow>(); f->s={a,b}; f->watch=std::move(watch); f->done=std::move(done);
        pending_.push_back(std::move(f)); ++active_; ++accepted_; SignalLocked();
        return Result::Accepted;
    }
    void Wake() { std::lock_guard<std::mutex> lk(mtx_); if (open_) SignalLocked(); }
    // Pool signals all shards before joining either one. No new admissions.
    void RequestStop() {
        std::lock_guard<std::mutex> lk(mtx_);
        stop_requested_.store(true);
        open_ = false;
        SignalLocked();
    }
    void Stop() {
        std::lock_guard<std::mutex> lifecycle(lifecycle_mtx_);
        RequestStop();
        // v1.0.0 (review W02): PORTABLE self-join guard. done callbacks run
        // ON the worker thread; a Stop() issued from inside one would join
        // its own thread (deadlock on every platform — the v0.8.1 guard
        // covered Windows only, and the thread id was read unsynchronized).
        // A lane worker publishes itself here before entering the loop, so
        // a signal-only return is correct on Windows AND POSIX.
        if (t_worker_self == this) return;
#ifdef _WIN32
        if (worker_) { WaitForSingleObject(worker_, INFINITE); CloseHandle(worker_); worker_ = nullptr; }
#else
        if (worker_.joinable()) worker_.join();
#endif
        { std::lock_guard<std::mutex> lk(mtx_); started_ = false; CloseWake(); }
    }
    Snapshot Observe() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return {active_.load(),accepted_.load(),rejected_.load(),errors_.load(),completed_.load(),cancelled_.load(),
                reject_closed_.load(),reject_full_.load(),reject_setup_.load(),open_};
    }
private:
    struct Direction {
        std::array<char,kBuffer> buffer{};
        size_t begin = 0, end = 0;
        bool eof = false, fin = false;
        bool empty() const { return begin == end; }
    };
    struct Flow {
        std::array<Socket,2> s{};
        std::array<std::atomic<uint64_t>*,2> bytes{};
        std::unique_ptr<std::array<Direction,2>> dir;
        Watch watch;
        bool initial_watch=true;
        std::atomic<uint64_t>* peer_rx=nullptr;
        std::array<short,2> ready{};
        // A repeated ambiguous HUP without I/O progress must not spin.
        std::array<std::chrono::steady_clock::time_point,2> retry_after{};
        Done done;
        bool bad = false;
        coord::IoDetail fault{};
        void Fail(coord::IoStage stage, int side, int code, int revents=0) {
            if (!bad) { bad=true; fault={stage,side,code,revents}; }
        }
    };
    std::mutex lifecycle_mtx_;
    mutable std::mutex mtx_;
    std::condition_variable cv_;
    bool open_ = false, started_ = false;
    std::atomic<bool> stop_requested_{false};
    std::vector<std::unique_ptr<Flow>> pending_;
    std::atomic<unsigned> active_{0};
    std::atomic<uint64_t> accepted_{0}, rejected_{0}, errors_{0}, completed_{0}, cancelled_{0};
    std::atomic<uint64_t> reject_closed_{0}, reject_full_{0}, reject_setup_{0};
#ifdef _WIN32
    HANDLE worker_ = nullptr;
    static unsigned __stdcall Entry(void* p) { static_cast<Lane*>(p)->Run(); return 0; }
#else
    std::thread worker_;
#endif
#ifdef _WIN32
    static constexpr Socket kInvalid=INVALID_SOCKET;
    static void CloseSocket(Socket s) { if(s!=kInvalid) closesocket(s); }
#else
    static constexpr Socket kInvalid=-1;
    static void CloseSocket(Socket s) { if(s!=kInvalid) close(s); }
#endif
    Socket wake_rx_=kInvalid,wake_tx_=kInvalid;
    bool wake_pending_=false;
    void CloseWake() { CloseSocket(wake_rx_); CloseSocket(wake_tx_); wake_rx_=wake_tx_=kInvalid; wake_pending_=false; }
    bool OpenWake() {
        CloseWake(); wake_rx_=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP); wake_tx_=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
        if(wake_rx_==kInvalid || wake_tx_==kInvalid) { CloseWake(); return false; }
        sockaddr_in a{}; a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
#ifdef _WIN32
        int n=sizeof(a);
#else
        socklen_t n=sizeof(a);
#endif
        sockaddr_in b=a;
        if(bind(wake_rx_,reinterpret_cast<sockaddr*>(&a),sizeof(a)) ||
           bind(wake_tx_,reinterpret_cast<sockaddr*>(&b),sizeof(b)) ||
           getsockname(wake_rx_,reinterpret_cast<sockaddr*>(&a),&n) ||
           getsockname(wake_tx_,reinterpret_cast<sockaddr*>(&b),&n) ||
           connect(wake_tx_,reinterpret_cast<sockaddr*>(&a),sizeof(a)) ||
           connect(wake_rx_,reinterpret_cast<sockaddr*>(&b),sizeof(b)) ||
           !SetNonblocking(wake_rx_,true) || !SetNonblocking(wake_tx_,true)) { CloseWake();return false; }
        return true;
    }
    void SignalLocked() {
        cv_.notify_one();
        if(!wake_pending_ && wake_tx_!=kInvalid) { const char c=1; wake_pending_=Send(wake_tx_,&c,1)==1; }
    }
    void DrainWake() {
        // Synchronize drain and pending-bit reset with producers: no lost wake.
        std::lock_guard<std::mutex> lk(mtx_); char b[64];
        while(recv(wake_rx_,b,sizeof(b),0)>0) {} wake_pending_=false;
    }
    void Finish(std::unique_ptr<Flow> f, EndInfo info) {
        // Capacity includes finalizing: do not admit another pair while the
        // old finalizer still owns sockets, its lease, or the flow buffers.
        f->done(info);
        f.reset();
        // Make the terminal counter and capacity release one snapshot transaction.
        std::lock_guard<std::mutex> lk(mtx_);
        if (info.why == End::Clean) ++completed_;
        else if (info.why == End::Cancelled) ++cancelled_;
        else ++errors_;
        --active_;
    }
    void Run() {
        // v1.0.0 (W02): publish this lane as the worker of the current
        // thread (and ALWAYS clear it on exit, including early returns).
        t_worker_self = this;
        struct SelfClear {
            ~SelfClear() { t_worker_self = nullptr; }
        } self_clear;
        std::vector<std::unique_ptr<Flow>> live;
        live.reserve(kCap);
        std::array<PollFd,2*kCap+1> pf{};
        std::array<Flow*,2*kCap+1> owner{};
        std::array<int,2*kCap+1> side{};
        auto maintenance=std::chrono::steady_clock::now()+std::chrono::seconds(1);
        for (;;) {
            bool open;
            {
                std::unique_lock<std::mutex> lk(mtx_);
                if (live.empty() && pending_.empty() && open_)
                    cv_.wait(lk,[&]{return !open_ || !pending_.empty();});
                for (auto& f:pending_) live.push_back(std::move(f));
                pending_.clear(); open = open_;
            }
            if (!open) {
                for (auto& f:live) {
                    const EndInfo info{f->bad ? End::SocketError : End::Cancelled,f->fault};
                    Finish(std::move(f),info);
                }
                return;
            }
            // Newly registered datagrams may already be queued. Drain the first
            // batch before sleeping, even if the admission wake was consumed.
            for(auto it=live.begin();it!=live.end();) {
                auto& f=**it;
                if(f.watch && f.initial_watch) {
                    f.initial_watch=false;
                    if(!f.watch(0,0)) { auto done=std::move(*it);it=live.erase(it);Finish(std::move(done),{End::Clean,{}});continue; }
                }
                ++it;
            }
            size_t count = 0;
            pf[count++]={wake_rx_,kRead,0}; owner[0]=nullptr;
            bool deferred=false, woke=false;
            const auto scan_time=std::chrono::steady_clock::now();
            for (auto& p:live) for(int i=0;i<2;++i) {
                auto& f=*p;
                if(f.watch) { f.ready[i]=0; pf[count]={f.s[i],kRead,0}; owner[count]=&f; side[count++]=i; continue; }
                auto& out=(*f.dir)[i]; auto& in=(*f.dir)[1-i];
                // One fixed-size pending chunk per direction. Stop reading
                // when queued; never discard or overwrite a partial write.
                short events = 0;
                if (!out.eof && out.empty()) events |= kRead;
                if (!in.empty()) events |= kWrite;
                if(events && scan_time<f.retry_after[i]) { deferred=true; continue; }
                if (events) { pf[count]={f.s[i],events,0}; owner[count]=&f; side[count++]=i; }
            }
            if (!count) { // Wake descriptor normally keeps count nonzero.
                if(deferred) std::this_thread::sleep_for(std::chrono::milliseconds(5));
                else for(auto& p:live) p->Fail(coord::IoStage::PollEvent,-1,0);
            } else {
                const auto until=std::chrono::duration_cast<std::chrono::milliseconds>(maintenance-std::chrono::steady_clock::now()).count();
                const int timeout=static_cast<int>(std::max<int64_t>(0,std::min<int64_t>(deferred?10:1000,until)));
                int n = Poll(pf.data(),count,timeout);
                const int poll_error=n<0?LastError():0;
                if (stop_requested_.load()) continue;
                if (n < 0) {
                    const int e=poll_error;
                    if (Transient(e)) continue;
                    // A poll backend failure disables NEW handoffs, not the
                    // other lanes. Existing lane flows cannot be replayed.
                    { std::lock_guard<std::mutex> lk(mtx_);
                      if(stop_requested_.load()) continue;
                      open_=false;
                      for(auto& p:pending_) live.push_back(std::move(p));
                      pending_.clear(); }
                    for(auto& p:live) Finish(std::move(p),{End::PollError,{coord::IoStage::Poll,-1,e,0}});
                    return;
                }
                bool progressed = false;
                for(size_t j=0;j<count;++j) {
                    if(stop_requested_.load()) break;
                    if(!owner[j]) { if(pf[j].revents) { DrainWake(); progressed=woke=true; } continue; }
                    auto& f=*owner[j]; int i=side[j]; short ev=pf[j].revents;
                    if(f.watch) { f.ready[i]=ev; if(ev) progressed=true; continue; }
                    if (!ev || f.bad) continue;
                    if(ev & POLLNVAL) { f.Fail(coord::IoStage::PollEvent,i,SocketError(f.s[i]),ev); continue; }
                    bool ambiguous=false;
                    if(ev & POLLERR) {
                        const int e=SocketError(f.s[i]);
                        // ERR|HUP with zero SO_ERROR is not proof of failure.
                        // Drain readable bytes and use real nonblocking I/O/EOF.
                        if(e!=0 || !(ev & POLLHUP)) {
                            f.Fail(coord::IoStage::PollEvent,i,e,ev); continue;
                        }
                        ambiguous=true;
                    }
                    bool side_progress=false;
                    auto& out=(*f.dir)[i]; auto& in=(*f.dir)[1-i];
                    if(!in.empty() && (ev & (kWrite|POLLHUP))) {
                        int r=Send(f.s[i],in.buffer.data()+in.begin,static_cast<int>(in.end-in.begin));
                        if(r>0) { in.begin+=static_cast<size_t>(r); f.bytes[1-i]->fetch_add(static_cast<uint64_t>(r)); progressed=side_progress=true; if(in.empty()) in.begin=in.end=0; }
                        else { const int e=r<0?LastError():0; if(r==0 || !Transient(e)) f.Fail(coord::IoStage::Send,i,e,ev); }
                    }
                    if(!stop_requested_.load() && !f.bad && !out.eof && out.empty() && (ev & (kRead|POLLHUP))) {
                        int r=static_cast<int>(recv(f.s[i],out.buffer.data(),static_cast<int>(kBuffer),0));
                        if(r>0) {
                            out.begin=0; out.end=static_cast<size_t>(r); progressed=side_progress=true;
                            if(i==1 && f.peer_rx) {
#ifdef _WIN32
                                const uint64_t now=GetTickCount64();
#else
                                const uint64_t now=static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
#endif
                                coord::RecordPeerRx(*f.peer_rx,now);
                            }
                        }
                        else if(r==0) { out.eof=true; progressed=side_progress=true; }
                        else { const int e=LastError(); if(!Transient(e)) f.Fail(coord::IoStage::Receive,i,e,ev); }
                    }
                    if(!f.bad && !side_progress && (ambiguous || (ev & POLLHUP)))
                        f.retry_after[i]=std::chrono::steady_clock::now()+std::chrono::milliseconds(10);
                }
                // Some providers report HUP even while a pending write would
                // block. Avoid a busy loop; other ready flows still progress.
                if(n>0 && !progressed) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            if(stop_requested_.load()) continue;
            const auto now=std::chrono::steady_clock::now();
            const bool due=now>=maintenance;
            if(due) maintenance=now+std::chrono::seconds(1);
            for(auto it=live.begin();it!=live.end();) {
                if(stop_requested_.load()) break;
                auto& f=**it;
                if(f.watch) {
                    if((woke || due || f.ready[0] || f.ready[1]) && !f.watch(f.ready[0],f.ready[1])) { auto done=std::move(*it); it=live.erase(it); Finish(std::move(done),{End::Clean,{}}); } else ++it;
                    continue;
                }
                if(!f.bad) for(int i=0;i<2;++i) {
                    auto& d=(*f.dir)[i];
                    if(d.eof && d.empty() && !d.fin) {
                        if(HalfClose(f.s[1-i]) != 0) f.Fail(coord::IoStage::HalfClose,1-i,LastError());
                        else d.fin=true;
                    }
                }
                if(f.bad || ((*f.dir)[0].fin && (*f.dir)[1].fin)) {
                    EndInfo info{f.bad?End::SocketError:End::Clean,f.fault};
                    auto done=std::move(*it); it=live.erase(it); Finish(std::move(done),info);
                } else ++it;
            }
        }
    }
};
} // namespace tcpio
