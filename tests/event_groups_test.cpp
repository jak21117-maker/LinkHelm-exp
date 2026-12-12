#include <cassert>
#include <cstdio>
#include <tuple>
#include "link_coord.h"
#include "event_groups.h"
int main() {
    coord::RecentRing<coord::TcpEndEvent,64> ring;
    for(unsigned i=0;i<80;++i){
        coord::TcpEndEvent e{}; e.flow=i; e.lane=i%2==0;
        e.end={coord::EndReason::SocketError,{coord::IoStage::PollEvent, int(i%2), 0, 3}};
        ring.Push(e);
    }
    auto batch=ring.Drain();assert(batch.count==64 && batch.overwritten==16);
    auto groups=coord::GroupEvents(batch,[](const coord::TcpEndEvent& e){return std::make_tuple(e.lane,e.end.detail.side,e.end.detail.code,e.end.detail.revents);});
    assert(groups.size()==2);size_t total=0;
    for(const auto& item:groups){const auto& g=item.second;total+=g.count;assert(g.count==32);assert(batch.events[g.last].flow-batch.events[g.first].flow==62);}
    assert(total==batch.count);
    assert(coord::GroupEvents(ring.Drain(),[](const coord::TcpEndEvent& e){return e.flow;}).empty());
    std::puts("PASS grouped event counts, first/last, overwrite reporting and empty drain");
}
