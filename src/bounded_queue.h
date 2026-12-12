#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <utility>
// Drop oldest on saturation. The consumer always sees the number lost.
// No I/O while holding this mutex.
template<class T, size_t Cap> class BoundedQueue {
    static_assert(Cap>0,"nonzero capacity");
    std::mutex mutex_;
    std::deque<T> q_;
    uint64_t dropped_=0;
public:
    struct Batch {std::deque<T> items;uint64_t dropped=0;};
    void Push(T item){std::lock_guard<std::mutex> l(mutex_);if(q_.size()==Cap){q_.pop_front();++dropped_;}q_.push_back(std::move(item));}
    Batch Take(size_t max=Cap){std::lock_guard<std::mutex> l(mutex_);Batch b;b.dropped=std::exchange(dropped_,0);while(!q_.empty()&&b.items.size()<max){b.items.push_back(std::move(q_.front()));q_.pop_front();}return b;}
    bool Empty(){std::lock_guard<std::mutex> l(mutex_);return q_.empty();}
};
