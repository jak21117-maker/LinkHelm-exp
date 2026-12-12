#pragma once
#include "cancel_io.h"
namespace dns_pool_check {
// A reusable DNS stream must be young and completely quiet. Readable FIN,
// errors and unexpected bytes all retire the connection without reading it.
inline bool Reusable(cancel_io::Socket s,uint64_t returned_ms,uint64_t now_ms,uint64_t ttl_ms=10000) {
    if(now_ms<returned_ms || now_ms-returned_ms>=ttl_ms) return false;
    return cancel_io::Ready(s,false,0)==0;
}
}
