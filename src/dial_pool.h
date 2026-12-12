#pragma once
// One bounded, generation-local executor for TCP CONNECT and UDP ASSOCIATE.
// Jobs own their reserved resources until run, expiry or stop. No retries.
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <process.h>
#endif
namespace dial {
enum class Disposition { Run, Overload, Expired, Stopped };
class Pool {
    using Clock=std::chrono::steady_clock;
public:
    using Job=std::function<void(Disposition)>;
    struct Snapshot { size_t workers, active, queued; bool open; };
    explicit Pool(size_t maximum=32,size_t queue=128,
                  std::chrono::milliseconds wait=std::chrono::milliseconds(5000))
        : max_(maximum), cap_(queue), wait_(wait) {}
    ~Pool(){RequestStop();Join();}
    bool Start(){
        std::lock_guard<std::mutex> lk(m_);
        if(open_||!workers_.empty()||!queue_.empty()||active_)return false;
        workers_.reserve(max_);open_=true;
        for(size_t i=0;i<max_&&i<4;++i)if(!Launch())break;
        if(workers_.empty())open_=false;
        return open_;
    }
    bool Submit(Job job){
        std::lock_guard<std::mutex> lk(m_);
        if(!open_||queue_.size()>=cap_)return false;
        queue_.push_back({Clock::now(),std::move(job)});
        if(queue_.size()>workers_.size()-active_ && workers_.size()<max_)Launch();
        cv_.notify_one();return true;
    }
    void Expire(){
        std::deque<Item> expired;
        {std::lock_guard<std::mutex> lk(m_); const auto now=Clock::now();
         while(!queue_.empty()&&now-queue_.front().at>=wait_){expired.push_back(std::move(queue_.front()));queue_.pop_front();}}
        for(auto& x:expired)x.job(Disposition::Expired);
    }
    void RequestStop(){
        std::deque<Item> remaining;
        {std::lock_guard<std::mutex> lk(m_);open_=false;remaining.swap(queue_);cv_.notify_all();}
        for(auto& x:remaining)x.job(Disposition::Stopped);
    }
    // Called only by the engine lifecycle manager after closing admission.
    void Join(){
#ifdef _WIN32
        for(auto h:workers_){WaitForSingleObject(h,INFINITE);CloseHandle(h);}
#else
        for(auto& t:workers_)if(t.joinable())t.join();
#endif
        std::lock_guard<std::mutex> lk(m_);workers_.clear();
    }
    Snapshot Observe()const{std::lock_guard<std::mutex> lk(m_);return {workers_.size(),active_,queue_.size(),open_};}
private:
    struct Item{Clock::time_point at;Job job;};
    const size_t max_,cap_;
    const std::chrono::milliseconds wait_;
    mutable std::mutex m_;std::condition_variable cv_;
    std::deque<Item> queue_;size_t active_=0;bool open_=false;
#ifdef _WIN32
    std::vector<HANDLE> workers_;
    static unsigned __stdcall Entry(void* p){static_cast<Pool*>(p)->Run();return 0;}
    bool Launch(){auto h=reinterpret_cast<HANDLE>(_beginthreadex(nullptr,0,Entry,this,0,nullptr));if(!h)return false;workers_.push_back(h);return true;}
#else
    std::vector<std::thread> workers_;
    bool Launch(){workers_.emplace_back([this]{Run();});return true;}
#endif
    void Run(){
        for(;;){
            Item item;Disposition why;
            {std::unique_lock<std::mutex> lk(m_);cv_.wait(lk,[&]{return !open_||!queue_.empty();});
             if(!open_)return;
             item=std::move(queue_.front());queue_.pop_front();++active_;
             why=Clock::now()-item.at>=wait_?Disposition::Expired:Disposition::Run;}
            item.job(why);
            {std::lock_guard<std::mutex> lk(m_);--active_;}
        }
    }
};
}
