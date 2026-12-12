// v1.0.0: TCP/UDP session workers, extracted verbatim from
// exp_engine.cpp (source de-entanglement; behavior unchanged).
// Included from exp_engine.cpp at the original position.
// One mutually exclusive classification of a COMPLETED failed dial.
// No running check, no socket close, no logging: the caller commits the
// terminal state once, after all lifecycle checks are done (review P0).
void CountDialFailure(EngineStats& stats, ExpConnectFail reason) {
    switch (reason) {
        case ExpConnectFail::UpstreamTimeout:
            stats.fail_upstream_timeout.fetch_add(1); break;
        case ExpConnectFail::UpstreamRefused:
            stats.fail_upstream_refused.fetch_add(1); break;
        case ExpConnectFail::UpstreamUnreachable:
            stats.fail_upstream_unreachable.fetch_add(1); break;
        case ExpConnectFail::ReplyUnknown:
            stats.fail_reply_unknown.fetch_add(1); break;
        case ExpConnectFail::ReplyProtocol:
            stats.fail_reply_protocol.fetch_add(1); break;
        case ExpConnectFail::ReplyInvalidRep:
            stats.fail_reply_invalid.fetch_add(1); break;
        case ExpConnectFail::Auth:          stats.fail_auth.fetch_add(1); break;
        case ExpConnectFail::None:
        default:                            stats.fail_internal.fetch_add(1); break;
        case ExpConnectFail::ReplyTimeout:  stats.fail_timeout.fetch_add(1); break;
        case ExpConnectFail::ReplyEof:      stats.fail_eof.fetch_add(1); break;
        case ExpConnectFail::Protocol:      stats.fail_protocol.fetch_add(1); break;
        case ExpConnectFail::Dial:          stats.fail_dial.fetch_add(1); break;
        case ExpConnectFail::Io:            stats.fail_io.fetch_add(1); break;
    }
}

// Release the session lease only after all shared engine access is complete.
void SessionFinalize(const std::shared_ptr<TcpSession>& s, TcpRegistry* reg,
                     const std::shared_ptr<EngineStats>& stats) {
    if (s->finalized.exchange(true)) return;
    s->phase.store(coord::TcpPhase::Closing);
    // Remove registry entry and close before releasing the lease.
    {
        std::lock_guard<std::mutex> lk(reg->mtx);
        for (auto it = reg->live.begin(); it != reg->live.end(); ++it) {
            if (it->get() == s.get()) { reg->live.erase(it); break; }
        }
    }
    s->CloseOnce();
    stats->bytes_up.fetch_add(s->up.load());
    stats->bytes_down.fetch_add(s->down.load());
    if(s->reservation_pool) s->reservation_pool->Release(s->io_ticket);
    s->lease.Release(); // final engine-owned access
}

void TcpWorker(std::shared_ptr<TcpSession> s, NatEntry entry,
               std::string phone_ip, uint16_t phone_port, ExpAuth auth,
               uint64_t flow_id,
               std::function<void(const std::wstring&)> log,
               TcpRegistry* reg, std::shared_ptr<EngineStats> stats,
               std::atomic<bool>* running,
               tcpio::Pool* pool,
               std::atomic<uint64_t>* verified_io_ms = nullptr) {
    const cancel_io::Scope cancellation({running,&s->abort_io});
    std::wstring dstw = IpW(htonl(entry.orig_dst_ip)) + L":" +
                        std::to_wstring(entry.orig_dst_port);
    if (!running->load()) {
        stats->dial_cancel.fetch_add(1);
        WarnLog(log, L"[exp] #" + std::to_wstring(flow_id) +
            L" cancelled before dial (engine stopped) -> " + dstw, WarnCat::kConnect);
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats);
        return;
    }
    // a new SYN starts a fresh flow. Failure = immediate RST to the app
    // own schedule instead of waiting out its 5s business timeout.
    auto t0 = std::chrono::steady_clock::now();
    std::string err;
    ExpSocks5Timing tm{};
    uint32_t local_ip = 0;
    SOCKET r = INVALID_SOCKET;
    ExpConnectFail reason = ExpConnectFail::None;
    // reply budget is kConnectReplyMs = 18 s (exp_socks5.cpp), above the
    // phone's 15 s upstream dial budget, so a slow-but-winnable dial is no
    // longer RST before the phone answers.
    // v0.7.0: mux OpenTcp is gone; SOCKS5 CONNECT is the only dial.
    if (running->load()) {
        r = ExpSocks5TcpConnect(phone_ip, phone_port, auth,
                                htonl(entry.orig_dst_ip),
                                htons(entry.orig_dst_port), &err, &tm,
                                &local_ip, &reason);
        // Failed-dial accounting is committed ONCE in the terminal block
        // below, after `running` is sampled a single time (v0.6.3 P0).
    } else {
        stats->dial_cancel.fetch_add(1);
        // A normal Stop is not an error: keep this in the detailed log only.
        if (g_flow_log.load())
            log(L"[exp] #" + std::to_wstring(flow_id) +
                L" cancelled during dial (engine stopped) -> " + dstw);
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats);
        return;
    }
    int dial_ms = static_cast<int>(std::chrono::duration_cast<
        std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
        .count());

    // v1.0.0: single backend verdict. A failed CONNECT is classified and
    // the app-side socket reset exactly as the verified serial path requires.
    const bool opened = (r != INVALID_SOCKET);
    if (!opened) {
        // One terminal decision: success / failure / cancel are exclusive.
        const bool cancelled = !running->load();
        if (cancelled) {
            stats->dial_cancel.fetch_add(1);
            if (g_flow_log.load())
                log(L"[exp] #" + std::to_wstring(flow_id) +
                    L" cancelled during dial (engine stopped) -> " + dstw);
        } else {
            stats->socks_fail.fetch_add(1);
            CountDialFailure(*stats, reason);
            stats->recent_dial.Push({flow_id,s->lease.Id(),reason,tm,dial_ms,local_ip,entry.orig_dst_ip,entry.orig_dst_port,err.substr(0,256)});

        }
        // ProxyBridge reset_close: fail FAST so the app reconnects instead of
        // waiting out its own 5 s timeout.
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats);
        return;
    }
    // A Stop that ran while the dial was in flight must never see this
    // session publish afterwards (it would publish an I/O pair against
    // an already-closed client leg). Re-check under the single finalize path.
    if (!running->load()) {
        closesocket(r);
        stats->dial_cancel.fetch_add(1);  // the dial succeeded; Stop cancelled it
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats);
        return;
    }
    bool published = s->PublishRemote(r, running->load());
    if (!published) closesocket(r);
    if (!published) {
        stats->dial_cancel.fetch_add(1);
        s->want_reset.store(true);
        SessionFinalize(s, reg, stats);
        return;
    }
    stats->socks_ok.fetch_add(1);
    // v0.7.4: a completed SOCKS5 CONNECT is verified phone IO — it vetoes a
    // phone-loss stop request for the next window.
    if (verified_io_ms)
        coord::RecordPeerRx(*verified_io_ms,GetTickCount64());
    if (g_flow_log.load()) {
        stats->AddDial(dial_ms);
    }
    // ProxyBridge pb_relay.c:640-649, 704-718 / Tqk NoDelay: disable Nagle,
    // enlarge buffers, CLEAR the control-plane timeouts, enable keep-alive.
    ConfigureRelaySocket(s->client.load(), true);
    ConfigureRelaySocket(r, true);
    if (g_flow_log.load())
        log(L"[exp] #" + std::to_wstring(flow_id) + L" phone connected -> " +
            dstw + L" (CONNECT " + std::to_wstring(dial_ms) + L"ms)");
    // Exactly one relay owner. The primary I/O pool starts AFTER the unchanged
    // SOCKS5 handshake, and may decline before touching stream bytes.
    auto finish = [s,reg,stats,flow_id,entry,t0,dial_ms](coord::EndInfo info) {
        stats->RecordTcp(info.why);
        const bool lane_owned=s->phase.load()==coord::TcpPhase::Relaying;
        if (g_flow_log.load() || (info.why!=coord::EndReason::Clean && info.why!=coord::EndReason::Cancelled)) {
            const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now()-t0).count();
            stats->recent_tcp.Push({flow_id,lane_owned,info,s->up.load(),s->down.load(),
                entry.orig_dst_ip,entry.orig_dst_port,dial_ms,static_cast<uint64_t>(elapsed),s->lease.Id()});
        }
        SessionFinalize(s,reg,stats);
    };
    if (!running->load()) { finish(coord::EndReason::Cancelled); return; }
    s->lease.SetOwner(coord::LeaseOwner::Io);
    s->phase.store(coord::TcpPhase::Relaying);
    coord::IoDetail detail;
    const auto result=pool->SubmitReserved(s->io_ticket,s->client.load(),r,&s->up,&s->down,finish,&detail,verified_io_ms);
    if (result==tcpio::Pool::Result::Accepted) return;
    // No alternate relay backend. A failed lane affects this session only.
    finish(running->load()?coord::EndInfo{coord::EndReason::HandoffError,detail}:
                           coord::EndInfo{coord::EndReason::Cancelled});
}

// -------------------------------------------------------------- UDP session
// WinDivert capture loop: the first datagram from a new source port blocked
// every other packet — TCP SYNs, DNS, other UDP flows — for as long as the
// phone took to answer (3-5s on a loaded ProxyServer), and the whole engine
// looked dead. Now MainLoop only does lookup / enqueue / count; a worker
// performs the handshake and flushes the bounded queue afterwards.
enum UdpState { kUdpInit = 0, kUdpReady = 1, kUdpInactive = 2,
                kUdpFlushing = 3 };

struct UdpPending {
    uint32_t dst_ip = 0;    // network order
    uint16_t dst_port = 0;  // network order
    std::vector<uint8_t> data;
};

struct UdpSession {
    std::atomic<int> state{kUdpInit};
    std::atomic<bool> retired{false};
    std::atomic<int> fails{0};
    // by the associate worker and read by MainLoop WITHOUT a common lock —
    // a genuine C++ data race (torn read on the 64-bit tick count on
    // 32-bit builds, and undefined behaviour per the standard). It is now
    // an atomic millisecond tick, so the two sides never need the same lock.
    std::atomic<int64_t> retry_at_ms{0};
    ExpUdpAssoc assoc;
    uint32_t app_ip = 0;     // network order
    uint16_t app_port = 0;   // network order
    uint32_t if_idx = 0;
    uint32_t sub_if_idx = 0;
    std::atomic<uint64_t> last_ms{0};
    std::atomic<int> lane{-1};
    // Some relays put 0.0.0.0:0 in the reply's DST header. Remember the last
    // destination we sent to (port stored in NETWORK order, exactly as the
    // SOCKS5 header carries it) so the injected reply can still carry a
    // source endpoint the application socket will accept.
    std::atomic<uint32_t> last_dst_ip{0};
    std::atomic<uint32_t> last_dst_port_net{0};
    // first datagrams captured while the handshake is in flight (bounded)
    std::mutex q_mtx;
    std::vector<UdpPending> pending;
};

constexpr size_t kUdpPendingMax = 8;

// treated EVERY n<=0 as fatal, so one fragmented / domain-ATYP / wrong-port
// reply ended the session's receive thread permanently. Only a genuine
// socket failure (-1) may end it; everything else skips one datagram.
enum class UdpRecvDecision { kForward, kSkip, kExit };
UdpRecvDecision ClassifyUdpRecv(int n) {
    if (n == -1) return UdpRecvDecision::kExit;
    if (n <= 0) return UdpRecvDecision::kSkip;
    return UdpRecvDecision::kForward;
}

// Shared tail of the two UDP send paths (queued flush after READY and the
// direct send): relay one datagram, then on success record the last
// destination endpoint and count it. On failure only udp_drop moves; the
// endpoint is intentionally left untouched.
static bool UdpSendAndUpdate(const std::shared_ptr<UdpSession>& sess,
                             const std::shared_ptr<EngineStats>& stats,
                             uint32_t dst_ip, uint16_t dst_port_net,
                             const uint8_t* data, int len) {
    // v0.7.0: mux SendUdp is gone — the SOCKS5 UDP ASSOCIATE is the only path.
    const bool sent =
        ExpSocks5UdpSend(sess->assoc, dst_ip, dst_port_net, data, len);
    if (!sent) {
        stats->udp_drop.fetch_add(1);
        return false;
    }
    sess->last_dst_ip.store(dst_ip);
    sess->last_dst_port_net.store(dst_port_net);
    sess->last_ms.store(GetTickCount64());
    stats->udp_sent.fetch_add(1);
    return true;
}

// Queue one datagram into a session's bounded pending queue (8 packets).
// Returns false and counts one drop when the cap is reached; state selection
// stays at the call site.
static bool TryQueueUdpLocked(const std::shared_ptr<UdpSession>& sess,
                              uint32_t dst_ip, uint16_t dst_port,
                              const uint8_t* data, size_t dlen,
                              const std::shared_ptr<EngineStats>& stats) {
    // Caller holds q_mtx across state decision and enqueue.
    size_t bytes=0; for(const auto& packet:sess->pending) bytes+=packet.data.size();
    if (sess->pending.size() >= kUdpPendingMax || dlen>128*1024 || bytes+dlen>128*1024) {
        stats->udp_drop.fetch_add(1);
        return false;
    }
    sess->pending.push_back(UdpPending{
        dst_ip, dst_port,
        std::vector<uint8_t>(data, data + dlen)});
    return true;
}

// Executed by the same event lane as TCP, never by a resident UDP thread.
static bool UdpIoStep(HANDLE divert, const WD& wd, const std::shared_ptr<UdpSession>& sess,
                   const std::shared_ptr<EngineStats>& stats,
                   const std::function<void(const std::wstring&)>& log,
                   std::atomic<bool>* alive, short ctrl, short udp, UdpEnd& end, int& end_code,
                   std::atomic<uint64_t>* verified_io_ms) {
    if(!alive->load() || sess->retired.load()) return false;
    if(ctrl) {
        char byte=0; const int n=recv(sess->assoc.ctrl,&byte,1,0);
        const int e=n==SOCKET_ERROR?WSAGetLastError():0;
        if(n>=0 || (e!=WSAEWOULDBLOCK && e!=WSAEINTR) || (ctrl & POLLNVAL)) {
            end=UdpEnd::CtrlClosed;end_code=e;return false;
        }
    }
    // One bounded batch per turn; all data sends now run on the IO owner.
    std::vector<UdpPending> batch;
    {
        std::lock_guard<std::mutex> lk(sess->q_mtx);
        batch.swap(sess->pending);
        sess->state.store(kUdpReady);
    }
    for(auto& p:batch) {
        if(!alive->load() || sess->retired.load()) return false;
        UdpSendAndUpdate(sess,stats,p.dst_ip,p.dst_port,p.data.data(),static_cast<int>(p.data.size()));
    }
    if(!udp) return true;
    if(udp & POLLNVAL) {end=UdpEnd::RecvError;end_code=WSAENOTSOCK;return false;}
    uint8_t payload[65535];
    for(int budget=0;budget<8;++budget) {
        uint32_t sip=0;uint16_t sport=0;int recv_code=0;
        int n=ExpSocks5UdpRecv(sess->assoc,&sip,&sport,payload,sizeof(payload),&recv_code);
        if(!alive->load() || sess->retired.load()) return false;
        UdpRecvDecision d=ClassifyUdpRecv(n);
        if(d==UdpRecvDecision::kExit) {
            if(recv_code==WSAECONNRESET || recv_code==WSAEMSGSIZE) {stats->udp_reply_bad.fetch_add(1);break;}
            end=UdpEnd::RecvError;end_code=recv_code;return false;
        }
        if(d==UdpRecvDecision::kSkip) {if(n < -1) {stats->udp_reply_bad.fetch_add(1);continue;} break;}
        sess->last_ms.store(GetTickCount64());
        if(verified_io_ms) coord::RecordPeerRx(*verified_io_ms,GetTickCount64());
        // A relay may answer with 0.0.0.0:0 in the DST header. Restore the
        // endpoint we last sent to, otherwise the app drops the reply.
        if (sip == 0) sip = sess->last_dst_ip.load();
        if (sport == 0)
            sport = static_cast<uint16_t>(sess->last_dst_port_net.load());
        // Rebuild the UDP packet as if it came from the ORIGINAL destination
        // and inject inbound so the app socket accepts it. udp_reply counts
        // only successful injections so "发送 N / 回包 N" stays a real
        // UDP round-trip census.
        if (InjectUdpReply(divert, wd, sip, sport, sess->app_ip,
                           sess->app_port, payload, (size_t)n,
                           sess->if_idx, sess->sub_if_idx, stats, log,
                           L"UDP reply")) {
            // One successful injection == one reply. No second counter.
            stats->udp_reply.fetch_add(1);
        } else {
            stats->udp_inject_fail.fetch_add(1);
        }
    }
    return true;
}
static void UdpIoFinish(const std::shared_ptr<UdpSession>& sess,
                   const std::shared_ptr<EngineStats>& stats,
                   const std::function<void(const std::wstring&)>& log,
                   std::atomic<bool>* alive, uint64_t lease_id, UdpEnd end, int end_code) {
    end=coord::ClassifyUdpEnd(end,alive->load(),sess->retired.load());
    stats->RecordUdp(end);
    if (end==UdpEnd::CtrlClosed) stats->udp_assoc_dead.fetch_add(1);
    if (end==UdpEnd::CtrlClosed || end==UdpEnd::RecvError || end==UdpEnd::TimeoutSetup) {
        const wchar_t* reason=end==UdpEnd::CtrlClosed?L"control-closed":end==UdpEnd::RecvError?L"recv-error":L"timeout-setup";
        WarnLogLazy(log,[&]{return L"[coord] gen=" + std::to_wstring(stats->generation) + L" UDP lease=" + std::to_wstring(lease_id) + L" end=" + reason +
            L" port=" + std::to_wstring(ntohs(sess->app_port)) + L" WSA=" + std::to_wstring(end_code) +
            L"; association inactive, next datagram may use the original rebuild path";},WarnCat::kUdp);
    }
    // One socket close owner, including idle expiry and explicit Stop.
    // Serialize against a ready-session send; publish retry time BEFORE Failed.
    {
        std::lock_guard<std::mutex> plk(sess->q_mtx);
        ExpSocks5UdpClose(&sess->assoc);
        sess->retry_at_ms.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count() + 200);
        stats->udp_drop.fetch_add(sess->pending.size());
        sess->pending.clear();
        sess->lane.store(-1);
        sess->state.store(kUdpInactive);
    }
}

// Dial executor establishes ASSOCIATE; the selected I/O lane owns forwarding.
void UdpAssociateWorker(std::shared_ptr<UdpSession> sess, std::string phone8,
                        uint16_t phone_port, ExpAuth auth,
                        std::function<void(const std::wstring&)> log,
                        std::shared_ptr<EngineStats> stats,
                        coord::SessionLease lease, HANDLE divert, WD wd,
                        std::atomic<bool>* stop, tcpio::Pool* pool, int ticket,
                        std::atomic<uint64_t>* verified_io_ms = nullptr) {
    struct ReturnTicket { tcpio::Pool* pool; int& ticket; ~ReturnTicket(){if(ticket>=0)pool->Release(ticket);} } guard{pool,ticket};
    const cancel_io::Scope cancellation({stop,&sess->retired});
    auto t0 = std::chrono::steady_clock::now();
    std::string err;
    ExpUdpAssoc local_assoc;
    bool ok = stop->load() && !sess->retired.load() &&
        ExpSocks5UdpAssociate(phone8, phone_port, auth, &local_assoc, &err);
    if (ok && !cancel_io::SetNonblocking(local_assoc.udp,true)) {
        err="udp nonblocking setup WSA "+std::to_string(WSAGetLastError());
        ExpSocks5UdpClose(&local_assoc);ok=false;
    }
    int ms = static_cast<int>(std::chrono::duration_cast<
        std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
        .count());
    const bool cancelled = !stop->load() || sess->retired.load();
    if (!ok || cancelled) {
        if (ok) ExpSocks5UdpClose(&local_assoc);
        std::lock_guard<std::mutex> plk(sess->q_mtx);
        if (cancelled) {
            sess->state.store(kUdpInactive);
            // Normal Stop is not a failed association: one cancel, no retry,
            // no demand for a UDP drop that never happened.
            stats->udp_cancel.fetch_add(1);
            stats->RecordUdp(!stop->load()?UdpEnd::Stop:UdpEnd::Idle);
            return;
        }
        int f = sess->fails.fetch_add(1) + 1;
        int backoff_ms = (f < 4 ? 3000 : 15000);
        sess->retry_at_ms.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count() +
            backoff_ms);
        stats->udp_assoc_fail.fetch_add(1);
        stats->RecordUdp(UdpEnd::AssocFailed);
        if (f <= 3 || f % 20 == 0) {
            WarnLog(log, L"[exp] UDP lease=" + std::to_wstring(lease.Id()) + L" ASSOCIATE failed #" + std::to_wstring(f) + L" (" +
                FromUtf8(err) + L", " + std::to_wstring(ms) +
                L"ms) - fail-closed drop, never direct-egress;" +
                std::to_wstring(backoff_ms) + L"ms, retrying");
        }
        stats->udp_drop.fetch_add(sess->pending.size());
        sess->pending.clear();
        sess->state.store(kUdpInactive);  // after retry_at_ms is published
        return;
    }
    stats->udp_assoc_ok.fetch_add(1);
    // v0.7.4: ASSOCIATE success is a verified phone round-trip.
    if (verified_io_ms)
        coord::RecordPeerRx(*verified_io_ms,GetTickCount64());
    // Publish the whole association under the same lock used by endpoint
    // matching and capture-side sends; never hold it over the handshake.
    {
        std::lock_guard<std::mutex> plk(sess->q_mtx);
        sess->assoc = local_assoc;
        sess->state.store(kUdpFlushing);
    }
    // The dial owner transfers the one reservation and lease to the shared lane.
    // On rejection, close here before giving the lease back.
    sess->lane.store(ticket);
    lease.SetOwner(coord::LeaseOwner::Io);
    auto owned=std::make_shared<coord::SessionLease>(std::move(lease));
    struct Terminal { UdpEnd why=UdpEnd::Idle; int code=0; };
    auto terminal=std::make_shared<Terminal>();
    const auto result=pool->SubmitWatchReserved(ticket,local_assoc.ctrl,local_assoc.udp,
        [=](short ctrl,short udp){return UdpIoStep(divert,wd,sess,stats,log,stop,ctrl,udp,terminal->why,terminal->code,verified_io_ms);},
        [=](tcpio::Pool::EndInfo info){
            if(info.why==tcpio::Pool::End::PollError){terminal->why=UdpEnd::RecvError;terminal->code=info.detail.code;}
            UdpIoFinish(sess,stats,log,stop,owned->Id(),terminal->why,terminal->code);
            // Lease destructor runs after the IO flow's final callback and buffers are gone.
        });
    if(result!=tcpio::Pool::Result::Accepted) {
        UdpIoFinish(sess,stats,log,stop,owned->Id(),UdpEnd::TimeoutSetup,0);
    }

}
