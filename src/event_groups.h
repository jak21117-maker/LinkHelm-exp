#pragma once
#include <cstddef>
#include <map>
#include <type_traits>
#include <utility>

namespace coord {
struct EventGroup { size_t count=0, first=0, last=0; };
// Batch is already detached from the producer ring. Only the log consumer
// groups it; retained indices permit a first/last representative without copying payloads.
template<class Batch, class KeyFn>
auto GroupEvents(const Batch& batch, KeyFn key) {
    using Key=std::decay_t<decltype(key(batch.events[0]))>;
    std::map<Key,EventGroup> groups;
    for(size_t i=0;i<batch.count;++i) {
        auto& g=groups[key(batch.events[i])];
        if(!g.count)g.first=i;
        ++g.count;g.last=i;
    }
    return groups;
}
} // namespace coord
