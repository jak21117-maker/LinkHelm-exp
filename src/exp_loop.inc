// v1.0.0: ExpEngine::Impl loop methods, extracted from
// exp_engine.cpp (source de-entanglement; same translation unit,
// no behavior change).
void ExpEngine::Impl::AcceptLoop() {
    while (running.load()) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(listener, &r);
        timeval tv{0, 300 * 1000};
        int ret = select(0, &r, nullptr, nullptr, &tv);
        if (ret == 0) continue;                 // quiet timeout — normal
        if (ret < 0) {                          // real error: do not spin
            if (!running.load() || listener == INVALID_SOCKET)
                break;                          // Stop closed the listener
            WarnLog(log, L"[exp] listener select failed (WSA " +
                std::to_wstring(WSAGetLastError()) + L"), backing off",
                WarnCat::kConnect);
            Sleep(100);
            continue;
        }
        sockaddr_in ca{};
        int cl = sizeof(ca);
        SOCKET cs = accept(listener, reinterpret_cast<sockaddr*>(&ca), &cl);
        if (cs == INVALID_SOCKET) {
            if (!running.load() || listener == INVALID_SOCKET) break;
            continue;                           // transient accept error
        }
        // A nonblocking listener prevents accept from hanging during Stop.
        // Accepted sockets enter the handshake in blocking mode.
        if (!tcpio::SetNonblocking(cs, false)) { closesocket(cs); continue; }
        // Validate the NAT mapping BEFORE admission (P0): acquiring a budget
        // slot for a flow we are about to refuse would leak the slot — each
        // NAT miss must never leave a permanently occupied slot behind.
        NatKey key{ntohl(ca.sin_addr.s_addr), ntohs(ca.sin_port)};
        NatEntry entry;
        bool nat_miss = false;
        {
            std::lock_guard<std::mutex> lk(nat_mtx);
            auto it = nat.find(key);
            if (it == nat.end()) {
                nat_miss = true;
            } else {
                entry = it->second;
                entry.last = std::chrono::steady_clock::now();
            }
        }
        if (nat_miss) {
            WarnLog(log, L"[exp] no NAT entry, connection refused (forged/stale reflected flow)", WarnCat::kNat);
            closesocket(cs);
            continue;
        }
        auto lease=sessions.AcquireShared(coord::Protocol::Tcp, relay::kTcpSessionCap);
        if (!lease) {
            stats->dial_reject.fetch_add(1);
            if (running.load())
                WarnLog(log, L"[exp] TCP admission closed or cap reached", WarnCat::kConnect);
            closesocket(cs);
            continue;
        }
        int ticket=tcp_pool.Reserve();
        if(ticket<0){stats->dial_reject.fetch_add(1);ResetClose(cs);continue;}
        auto s = std::make_shared<TcpSession>();
        s->reservation_pool=&tcp_pool;s->io_ticket=ticket;
        s->lease=std::move(lease);
        s->client.store(cs);
        s->flow_id = entry.flow_id;   // NAT-mapping ownership
        uint64_t flow_id = entry.flow_id;
        {
            std::lock_guard<std::mutex> lk(tcp_reg.mtx);
            tcp_reg.live.push_back(s);
        }
        auto job=[this,s,entry,flow_id](dial::Disposition d){
            if(d==dial::Disposition::Run && running.load()) {
                TcpWorker(s,entry,phone8,cfg.phone_port,auth,flow_id,log,&tcp_reg,stats,&running,&tcp_pool,&last_verified_phone_io_ms);
            } else {
                if(d==dial::Disposition::Stopped || !running.load()) ++stats->dial_cancel;
                else { ++stats->dial_reject; WarnLog(log,L"[coord] TCP dial queue full/expired",WarnCat::kConnect); }
                s->want_reset.store(true); SessionFinalize(s,&tcp_reg,stats);
            }
        };
        if(!dial_pool.Submit(job))job(dial::Disposition::Overload);
    }
    // The listener has exactly ONE close owner: Stop(). Closing it here as
    // well would double-close the handle value, which Windows may already
    // have reissued to an unrelated socket.
}

//
// The engine's own "未代理泄漏 0" is self-referential: it only counts packets
// WinDivert actually handed us. A packet that never matched the capture
// filter is invisible to EVERY internal counter, so leak==0 cannot prove
// "everything was proxied" — it merely proves "we handled what we saw".
// This audit reads a different data source (the OS TCP table) and matches
// every established public connection against our NAT table. Anything
// unmatched is a REAL unproxied egress and the physical cause of "IP 跳动".
void ExpEngine::Impl::AuditTcpTakeover() {
    ULONG sz = 0;
    if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) !=
            ERROR_INSUFFICIENT_BUFFER ||
        sz == 0)
        return;
    std::vector<uint8_t> buf(sz);
    auto* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    if (GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return;
    const DWORD self = GetCurrentProcessId();
    uint64_t total = 0, managed = 0, unmanaged = 0;
    // Mode 0 relays everyone: the process classification would never be
    // consumed, so skip the name query entirely on the default path.
    const bool classify = policy.relay_mode != 0;
    const bool want_detail = g_flow_log.load();
    std::wstring detail;
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID& r = tbl->table[i];
        if (r.dwState != MIB_TCP_STATE_ESTAB) continue;
        if (r.dwOwningPid == self) continue;   // our own relay/control sockets
        // NOT leaks. Under mode 1 (default) these are the NON-listed processes;
        // under legacy mode 2 they are the listed ones. Exclude them from the
        // audit so "unmanaged (expected 0)" stays meaningful.
        if (classify) {
            bool listed = anticheat::IsDirectProcess(r.dwOwningPid);
            bool native_direct = (policy.relay_mode == 1) ? !listed : listed;
            if (native_direct) continue;
        }
        uint32_t remote_net = static_cast<uint32_t>(r.dwRemoteAddr);
        if (IsBypassDst(remote_net)) continue;  // LAN / multicast / loopback
        ++total;
        NatKey key{ntohl(remote_net),
                   ntohs(static_cast<uint16_t>(r.dwLocalPort))};
        bool found = false;
        {
            std::lock_guard<std::mutex> lk(nat_mtx);
            found = nat.find(key) != nat.end();
        }
        if (found) { ++managed; continue; }
        ++unmanaged;
        if (want_detail && unmanaged <= 3) {
            in_addr a;
            a.s_addr = remote_net;
            char ip[32] = "";
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            detail += L" " + FromUtf8(ip) + L":" +
                std::to_wstring(ntohs(static_cast<uint16_t>(r.dwRemotePort))) +
                L"(pid " + std::to_wstring(r.dwOwningPid) + L")";
        }
    }
    stats->audit_total.store(total);
    stats->audit_managed.store(managed);
    stats->audit_unmanaged.store(unmanaged);
    if (!want_detail) return;
    std::wstring line = L"[exp] takeover audit: local public TCP established " +
        std::to_wstring(total) + L" flows | via engine " +
        std::to_wstring(managed) + L" flows | ";
    if (unmanaged > 0)
        log(line + L"unmanaged " + std::to_wstring(unmanaged) +
            L" flows -> direct egress, IP differs from phone: " + detail);
    else
        log(line + L"all via engine (unmanaged 0)");
}

void ExpEngine::Impl::ExpireLoop() {
    int ticks = 0;
    while (running.load()) {
        for (int i = 0; i < 10 && running.load(); ++i)
            Sleep(100);
        if (!running.load()) break;
        ++ticks;
        dial_pool.Expire();
        dns_pool.Expire();
        auto now = std::chrono::steady_clock::now();
        // mappings must never be erased by the idle clock: ProxyBridge
        // pb_conntrack keeps a conntrack entry for the lifetime of the
        // CONNECTION it backs, not for "30 seconds without packets".
        // live browser keep-alive connections: the audit reported
        // "未代理 5-7" with EXACTLY the targets of the 91-second proxied
        // flows, 87 packets were dropped fail-closed (their sockets stayed
        // ESTABLISHED but the next request found no mapping), and the
        // browser then killed the hung connections ("应用侧先关闭" — the
        // intermittent-connectivity symptom).
        const bool stats_tick = ticks % 5 == 0;
        const bool detail_tick = ticks % g_stats_interval_s.load() == 0;
        coord::TcpCensus census;
        std::array<unsigned,4> udp_census{};
        std::set<uint64_t> live_flows;
        {
            std::lock_guard<std::mutex> lk(tcp_reg.mtx);
            for (auto& sp : tcp_reg.live) {
                live_flows.insert(sp->flow_id);
                if (stats_tick || detail_tick) {
                    census.Observe(sp->phase.load());
                }
            }
        }
        {
            std::lock_guard<std::mutex> lk(nat_mtx);
            for (auto it = nat.begin(); it != nat.end();) {
                // ProxyBridge cleanup_worker: a mapping whose flow is gone
                // must not survive until the ephemeral port is recycled.
                // `last` is refreshed by EVERY packet of a live flow, so 30s
                // of silence is safe for mappings WITHOUT a live session.
                // FIN-marked entries retire after 5s (ProxyBridge
                // connection_fin) — but only once their session is gone too.
                auto age = std::chrono::duration_cast<std::chrono::seconds>(
                    now - it->second.last).count();
                bool retired = it->second.retire_at !=
                    std::chrono::steady_clock::time_point::max() &&
                    now >= it->second.retire_at;
                if ((age > 30 || retired) &&
                        !live_flows.count(it->second.flow_id))
                    it = nat.erase(it);
                else
                    ++it;
            }
        }
        {
            std::lock_guard<std::mutex> lk(udp_mtx);
            for (auto it = udp.begin(); it != udp.end();) {
                const auto last_ms=it->second->last_ms.load();
                auto age = (GetTickCount64() - last_ms) / 1000;
                // v1.0.0 (review A05 — protocol ladder, PC side): the chain
                // now uses ONE documented set of idle lifetimes instead of
                // four disagreeing values:
                //   UDP target endpoint (phone) ... 30 s
                //   PC UDP mapping (this loop) ..... 300 s (was 120 s)
                //   UDP association (phone) ........ 900 s (all profiles)
                //   TCP control/session (phone) .... 3 h
                // The PC rebuilds a mapping (cheap, one ASSOCIATE) far less
                // often than the phone tears the association down.
                if (age > 300) {
                    it->second->retired.store(true);
                    tcp_pool.Wake(it->second->lane.load());
                    it = udp.erase(it);
                } else {
                    if (stats_tick || detail_tick) {
                        int phase = it->second->state.load();
                        if (phase >= 0 && phase < static_cast<int>(udp_census.size()))
                            ++udp_census[static_cast<size_t>(phase)];
                    }
                    ++it;
                }
            }
        }
        // plan §5.3: aggregate session-closure evidence every ~10s
        if (stats_tick || detail_tick) {
            if(detail_tick) AuditTcpTakeover();   // independent, OS-table-based proof
            const wchar_t* st = StateName(state.load());
            // One prefix for both log modes; detailed mode only appends fields.
            // v0.6.3: a target verdict is not a reply/protocol error.
            // `upstream_fail` survives only in detailed mode for reconcil-
            // iation with older logs; it is not a link-health verdict.
            // v0.6.4: load every leaf ONCE, derive all totals locally. No
            // mixed counters inside a single stats line; no duplicate store.
            const uint64_t up_timeout = stats->fail_upstream_timeout.load();
            const uint64_t up_refused = stats->fail_upstream_refused.load();
            const uint64_t up_unreach = stats->fail_upstream_unreachable.load();
            const uint64_t reply_unknown = stats->fail_reply_unknown.load();
            const uint64_t reply_protocol = stats->fail_reply_protocol.load();
            const uint64_t reply_invalid = stats->fail_reply_invalid.load();
            const uint64_t proxy_auth = stats->fail_auth.load();
            const uint64_t proxy_timeout = stats->fail_timeout.load();
            const uint64_t proxy_eof = stats->fail_eof.load();
            const uint64_t proxy_protocol = stats->fail_protocol.load();
            const uint64_t proxy_io = stats->fail_io.load();
            const uint64_t proxy_dial = stats->fail_dial.load();
            const uint64_t proxy_internal = stats->fail_internal.load();
            const uint64_t target_fail = up_timeout + up_refused + up_unreach;
            const uint64_t reply_other =
                reply_unknown + reply_protocol + reply_invalid;
            const uint64_t proxy_error =
                proxy_auth + proxy_timeout + proxy_eof + proxy_protocol +
                proxy_io + proxy_dial + proxy_internal;
            // v0.7.2: timestamp the aggregate row (the log writer itself is
            // timestamp-free, so consecutive samples could not be compared
            // against probe/traffic events) and surface the three existing
            // target-failure leaf buckets in the NORMAL row too — detailed
            // mode keeps its full breakdown, but triage no longer requires
            // a FlowLog=1 session to tell timeout/refused/unreachable apart.
            // Output only: no counter is re-read or modified.
            SYSTEMTIME stime{};
            GetLocalTime(&stime);
            wchar_t ts[16];
            swprintf(ts, 16, L"%02u:%02u:%02u",
                     stime.wHour, stime.wMinute, stime.wSecond);
            const long long uptime_s = std::chrono::duration_cast<
                std::chrono::seconds>(std::chrono::steady_clock::now() -
                                      stats_origin).count();
            const auto io = tcp_pool.Observe();
            const bool detailed=g_flow_log.load();
            const auto enderr=stats->tcp_end_socket.load()+stats->tcp_end_poll.load()+stats->tcp_end_handoff.load()+
                stats->udp_end[static_cast<size_t>(UdpEnd::RecvError)].load()+stats->udp_end[static_cast<size_t>(UdpEnd::TimeoutSetup)].load();
            const std::wstring hs=probe_sampled.load()?coord::HealthName(health.load()):L"unobserved";
            if(stats_tick && running.load()) status(std::wstring(st)+L"/"+hs+
                L" | IO="+std::to_wstring(io.active)+L" Dial="+std::to_wstring(io.reserved)+
                L" Slots="+std::to_wstring(sessions.Slots(coord::Protocol::Tcp).load()+sessions.Slots(coord::Protocol::Udp).load())+L"/"+std::to_wstring(tcpio::Pool::kCap)+
                L" | Open/Fail="+std::to_wstring(stats->socks_ok.load()+stats->udp_assoc_ok.load())+L"/"+std::to_wstring(target_fail+proxy_error+reply_other+stats->udp_assoc_fail.load())+L" EndErr="+std::to_wstring(enderr)+
                L" DNS="+std::to_wstring(stats->dns_ok.load())+L"/"+std::to_wstring(stats->dns_fail.load()));
            if(stats_tick) DrainTcpEvents(*stats,log,detailed);
            if(!detailed || !detail_tick) continue;
            std::wstring line = std::wstring(ts) +
                L" [exp] stats[" + std::wstring(st) +
                L"] up=" + std::to_wstring(uptime_s) + L"s" +
                L": TCP slots=" + std::to_wstring(sessions.Slots(coord::Protocol::Tcp).load()) +
                L" | connected=" + std::to_wstring(stats->socks_ok.load()) +
                L" | target_fail=" + std::to_wstring(target_fail) +
                L" [timeout=" + std::to_wstring(up_timeout) +
                L" refused=" + std::to_wstring(up_refused) +
                L" unreachable=" + std::to_wstring(up_unreach) + L"]" +
                L" | reply_other=" + std::to_wstring(reply_other) +
                L" | cancelled=" + std::to_wstring(stats->dial_cancel.load()) +
                L" | proxy_error=" + std::to_wstring(proxy_error) +
                L" | admission_reject=" +
                std::to_wstring(stats->dial_reject.load()) +
                L" | DNS ok=" + std::to_wstring(stats->dns_ok.load()) +
                L" fail=" + std::to_wstring(stats->dns_fail.load());
            line += L" | coord gen=" + std::to_wstring(generation) +
                L" health=" + (probe_sampled.load() ?
                    std::wstring(coord::HealthName(health.load())) : L"unobserved") +
                L" DNS slots=" + std::to_wstring(sessions.Slots(coord::Protocol::Dns).load()) +
                L" UDP slots=" + std::to_wstring(sessions.Slots(coord::Protocol::Udp).load());
            line += L" | TCP phase dial/io/close=" +
                std::to_wstring(census.dialing) + L"/" +
                std::to_wstring(census.relaying) + L"/" + std::to_wstring(census.closing);
            line += L" | UDP phase init/flush/ready/inactive=" +
                std::to_wstring(udp_census[kUdpInit]) + L"/" +
                std::to_wstring(udp_census[kUdpFlushing]) + L"/" +
                std::to_wstring(udp_census[kUdpReady]) + L"/" +
                std::to_wstring(udp_census[kUdpInactive]);
            {
                line += L" | TCP io workers=" + std::to_wstring(io.workers) +
                    L" cap=" + std::to_wstring(io.capacity) +
                    L" loads=" + IoLoads(io.loads) +
                    L" active=" + std::to_wstring(io.active) +
                    L" accepted=" + std::to_wstring(io.accepted) + L" rejected=" + std::to_wstring(io.rejected) +
                    L" errors=" + std::to_wstring(io.errors) + L" clean=" + std::to_wstring(io.completed) +
                    L" cancelled=" + std::to_wstring(io.cancelled) +
                    L" rejected closed/full/setup=" + std::to_wstring(io.reject_closed) + L"/" +
                    std::to_wstring(io.reject_full) + L"/" + std::to_wstring(io.reject_setup) +
                    L" reserved=" + std::to_wstring(io.reserved);
            }
            line += TerminalSummary(*stats);
            {
                // Handshake percentiles are detailed-only: do not copy/sort
                // the 512-sample window on every normal stats tick.
                int p50 = 0, p95 = 0, cmax = 0;
                {
                    std::vector<int> v = stats->CopyDial();
                    if (!v.empty()) {
                        std::sort(v.begin(), v.end());
                        p50 = v[v.size() / 2];
                        p95 = v[(v.size() * 95) / 100];
                        cmax = v.back();
                    }
                }
                line += L" | reasons: up-timeout=" + std::to_wstring(up_timeout) +
                    L" up-refused=" + std::to_wstring(up_refused) +
                    L" up-unreachable=" + std::to_wstring(up_unreach) +
                    L" reply-other=" + std::to_wstring(reply_other) +
                    L" reply-unknown=" + std::to_wstring(reply_unknown) +
                    L" reply-protocol=" + std::to_wstring(reply_protocol) +
                    L" reply-invalid=" + std::to_wstring(reply_invalid) +
                    L" auth=" + std::to_wstring(proxy_auth) +
                    L" timeout=" + std::to_wstring(proxy_timeout) +
                    L" eof=" + std::to_wstring(proxy_eof) +
                    L" protocol=" + std::to_wstring(proxy_protocol) +
                    L" io=" + std::to_wstring(proxy_io) +
                    L" dial=" + std::to_wstring(proxy_dial) +
                    L" internal=" + std::to_wstring(proxy_internal) +
                    L" | dial p50=" + std::to_wstring(p50) +
                    L"ms p95=" + std::to_wstring(p95) +
                    L"ms";
                static const StatField kV1[] = {
                    {L" | captured ", &EngineStats::recv_ok},
                    {L" recv-err ", &EngineStats::recv_err},
                    {L" | inject ok ", &EngineStats::inject_ok},
                    {L" fail ", &EngineStats::inject_fail},
                    {L" | UDP ready ", &EngineStats::udp_assoc_ok},
                    {L" handshake-fail ", &EngineStats::udp_assoc_fail},
                    {L" sent ", &EngineStats::udp_sent},
                    {L" replies ", &EngineStats::udp_reply},
                    {L" dropped ", &EngineStats::udp_drop},
                    {L" malformed-skip ", &EngineStats::udp_reply_bad},
                    {L" ctrl dead ", &EngineStats::udp_assoc_dead},
                    {L" | UDP443 proxied ", &EngineStats::udp443_seen},
                    {L" | NAT collision ", &EngineStats::nat_collision},
                    {L" | DNS pool reuse fail ", &EngineStats::dns_pool_reuse_fail},
                    {L" redial connected ", &EngineStats::dns_pool_redial_connected},
                    {L" redial query ok ", &EngineStats::dns_pool_redial_query_ok},
                    {L" cache hit ", &EngineStats::dns_cache_hit},
                    {L" admit-reject ", &EngineStats::dns_admit_reject},
                    {L" | DNS upstream unreachable ", &EngineStats::dns_up_connect_fail},
                    {L" send-fail ", &EngineStats::dns_up_send_fail},
                    {L" recv-fail ", &EngineStats::dns_up_recv_fail},
                    {L" proto-fail ", &EngineStats::dns_up_proto_fail},
                    {L" | IPv6 blocked ", &EngineStats::ipv6_drop},
                    {L" | UDP captured ", &EngineStats::udp_capture},
                    {L" LAN ", &EngineStats::udp_lan_pass},
                    {L" proxied ", &EngineStats::udp_proxy},
                };
                static const StatField kV2[] = {
                    {L" | UDP inject fail ", &EngineStats::udp_inject_fail},
                    {L" | SYN reset ", &EngineStats::nat_syn_reset},
                    {L" SYN retransmit ", &EngineStats::nat_syn_retransmit},
                    {L" FIN/RST retired ", &EngineStats::nat_fin_retire},
                    {L" orphan-drop ", &EngineStats::nat_orphan_drop},
                    {L" proxy endpoint bypass ", &EngineStats::endpoint_bypass},
                    {L" | blocked ", &EngineStats::blocked},
                    {L" | anti-cheat direct ", &EngineStats::anticheat_direct_flows},
                    {L" flows/", &EngineStats::anticheat_direct_packets},
                    {L" | leak ", &EngineStats::leak},
                    {L" (expected 0) | takeover audit via engine ",
                        &EngineStats::audit_managed},
                    {L"/", &EngineStats::audit_total},
                    {L" unmanaged ", &EngineStats::audit_unmanaged},
                };
                line += L" | tx" + HUMAN_BYTES(stats->bytes_up.load()) +
                        L" rx" + HUMAN_BYTES(stats->bytes_down.load());
                line = AppendFields(std::move(line), *stats, kV1,
                                    std::size(kV1));
                line += L" | dial max " + std::to_wstring(cmax) + L"ms";
                log(AppendFields(std::move(line), *stats, kV2,
                                 std::size(kV2)) + L"(expected 0)");
            }
        }
    }
}

// Probe separates endpoint and upstream health. Sustained endpoint failure may
// submit an opt-in manager stop request; it never stops itself or reconnects.
void ExpEngine::Impl::LivenessLoop() {
    const cancel_io::Scope cancellation({&running,nullptr});
    coord::Decision previous;
    coord::EndpointLoss loss;
    for (int i = 0; i < 20 && running.load(); ++i) Sleep(100);
    while (running.load()) {
        std::string perr;
        LivenessStage stage = LivenessStage::Ok;
        const bool ok = ExpSocks5Liveness(phone8,
            static_cast<uint16_t>(phone_port_h), auth, &perr, &stage);
        if (!running.load()) break;
        const bool auth_rejected = !ok && stage == LivenessStage::Auth &&
            perr.find("rejected by phone") != std::string::npos;
        const auto result = ok ? coord::ProbeResult::Ok :
            stage == LivenessStage::Upstream ? coord::ProbeResult::UpstreamFailed :
            auth_rejected ? coord::ProbeResult::AuthRejected :
                            coord::ProbeResult::LanOrAuthFailed;
        const auto decision = coord::EvaluateProbe(result, previous, policy.probe_strikes);
        previous = decision;
        const uint64_t now = GetTickCount64();
        if(ok || stage==LivenessStage::Upstream) coord::RecordPeerRx(last_verified_phone_io_ms,now);
        const auto peer_rx=last_verified_phone_io_ms.load();
        const bool recent = peer_rx>now || coord::HasRecentIo(now, peer_rx, relay::kVerifiedIoWindowMs);
        const bool unreachable = !ok && stage == LivenessStage::Lan;
        const bool lost = loss.Observe(now, unreachable, peer_rx,
            static_cast<unsigned>(policy.probe_strikes), 30000,
            static_cast<uint64_t>(policy.probe_interval_s)*3000+15000,relay::kVerifiedIoWindowMs);
        const auto observed = lost ? coord::Health::LinkLost : decision.health;
        const auto before = health.exchange(observed);
        probe_sampled.store(true);
        // The probe never stops the engine. The UI manager consumes this
        // request from the CURRENT engine and serializes Stop on its worker.
        if(lost && policy.stop_on_link_loss) link_stop_requested.store(now);
        else if(!unreachable || recent) link_stop_requested.store(0);
        if (before != observed && running.load()) {
            std::wstring line = L"[coord] gen=" + std::to_wstring(generation) +
                L" health=" + coord::HealthName(observed) +
                L" strikes=" + std::to_wstring(decision.strikes) +
                L" TCP/DNS/UDP=" + std::to_wstring(sessions.Slots(coord::Protocol::Tcp).load()) + L"/" +
                std::to_wstring(sessions.Slots(coord::Protocol::Dns).load()) + L"/" + std::to_wstring(sessions.Slots(coord::Protocol::Udp).load()) +
                (recent ? L" recent-phone-io=yes" : L" recent-phone-io=no") +
                (unreachable ? L" fresh-lan-fail=yes" : L" fresh-lan-fail=no") +
                (lost && policy.stop_on_link_loss ? L"; manager stop requested (no reconnect)" : L"; observe only");
            if (!ok) line += L" [" + FromUtf8(perr) + L"]";
            log(line);
            if (observed == coord::Health::LinkLost)
                status(L"phone endpoint unreachable (link lost)");
            else if (observed == coord::Health::UpstreamDegraded)
                status(L"phone reachable; upstream degraded");
            else if (observed == coord::Health::AuthRequired)
                status(L"phone authentication required");
            else if (observed == coord::Health::Healthy)
                status(L"connected (transparent proxy running, no virtual adapter)");
            else status(L"phone health check required");
        }
        for (int i = 0; i < policy.probe_interval_s * 10 && running.load(); ++i) Sleep(100);
    }
}

void ExpEngine::Impl::MainLoop() {
    constexpr UINT kBuf = 65535 + 40;
    std::vector<uint8_t> pkt(kBuf);
    WINDIVERT_ADDRESS addr{};
    UINT len = 0;
    while (running.load()) {
        if (!wd.recv(divert, pkt.data(), kBuf, &len, &addr)) {
            DWORD e = GetLastError();
            if (running.load()) {
                stats->recv_err.fetch_add(1);
                running.store(false);
                SetFault(L"WinDivert capture stopped (err=" +
                         std::to_wstring((unsigned long long)e) +
                         L") - data plane no longer forwarding");
            }
            break;
        }
        if (!running.load()) break; // explicit Stop has closed admission
        stats->recv_ok.fetch_add(1);
        // Defence in depth: an injected packet that somehow still reaches
        // this handle must be released EXACTLY ONCE and never re-processed
        // (otherwise a LAN-bypass reinjection loops forever). Reinjecting
        // here with the same address lets it continue up the stack; the
        // !impostor filter branch above normally prevents this entirely.
        if (addr.Impostor) {
                    UINT sent = 0;
            BOOL ok = wd.send(divert, pkt.data(), len, &sent, &addr);
            if (ok && sent == len) stats->inject_ok.fetch_add(1);
            else stats->inject_fail.fetch_add(1);
            continue;
        }
        WINDIVERT_IPHDR* iph = nullptr;
        WINDIVERT_IPV6HDR* ip6 = nullptr;
        WINDIVERT_TCPHDR* tcph = nullptr;
        WINDIVERT_UDPHDR* udph = nullptr;
        UINT8 proto = 0;
        PVOID data = nullptr;
        UINT dlen = 0;
        PVOID next = nullptr;
        UINT nlen = 0;
        const BOOL parsed = wd.parse(pkt.data(), len, &iph, &ip6, &proto,
                                     nullptr, nullptr, &tcph, &udph, &data,
                                     &dlen, &next, &nlen);
        if (!parsed) {
            // v0.7.4: malformed packet — never parse garbage into a NAT
            // decision. Drop fail-closed; do NOT reinject (an unparsed
            // outbound packet must not get a native egress).
            stats->ipv6_drop.fetch_add(1);  // reuse drop bucket (no new counter)
            continue;
        }
        if (!iph) {
            // filter was "ip", so EVERY IPv6 packet bypassed the engine and
            // went out natively — that is the egress-IP flap. The phone's
            // SOCKS5 only speaks ATYP=IPv4, so keep LAN-scope IPv6 and drop
            // global IPv6 to force a clean IPv4 fallback (AAAA is also
            // suppressed in the local DNS proxy).
            if (!ip6 || !addr.Outbound || IsIpv6Local(ip6->DstAddr)) {
                WdInject(divert, wd, pkt.data(), len, &addr, L"IPv6 local pass", 0,
                         stats, log);
                continue;
            }
            if (policy.ipv6_allow) {
                // Explicit opt-in compatibility test ONLY. The phone's SOCKS5
                // speaks ATYP=IPv4, so this is a DIRECT pass-through and will
                // show up as an unproxied egress — that is the experiment.
                WdInject(divert, wd, pkt.data(), len, &addr,
                         L"IPv6 policy pass (test)", 0, stats, log);
                continue;
            }
            stats->ipv6_drop.fetch_add(1);
            continue;  // fail-closed: never leak
        }
        uint32_t dst_ip = iph->DstAddr;          // network order
        uint16_t sport = tcph ? tcph->SrcPort : (udph ? udph->SrcPort : 0);
        uint16_t dport = tcph ? tcph->DstPort : (udph ? udph->DstPort : 0);
        if (udph) stats->udp_capture.fetch_add(1);

        // DNS is handled by its own branch below and MUST stay on the A route
        // (SOCKS5 TCP DNS) regardless of process — the phone is a proxy, not a
        // resolver, so native-route DNS would fail. Never B-route UDP:53.
        //
        // — LOL client, browser, ACE/Guard/Vanguard — falls through to the
        // WinDivert local-reflection -> phone SOCKS5 route below. Equal
        // treatment is the point: no process gets a distinguishable path,
        // which is the lowest-fingerprint option for anti-cheat.
        //
        // The B route (verbatim native reinjection) is OFF by default because
        // it has NO Internet on this host. Modes 1/2 are kept ONLY as explicit
        // opt-in for a machine that really has a native default route.
        bool is_dns = (udph && ntohs(dport) == 53);
        if (addr.Outbound && (tcph || udph) && !is_dns &&
            policy.relay_mode != 0) {
            std::wstring hit_name;
            bool listed = IsListedProcess(tcph != nullptr, iph->SrcAddr,
                                          sport, dst_ip, dport, &hit_name);
            // mode 1 (opt-in): listed -> A (SOCKS5 relay), others -> B (native)
            // mode 2 (legacy):  listed -> B (native),    others -> A (SOCKS5)
            bool go_native = (policy.relay_mode == 1) ? !listed : listed;
            if (go_native) {
                stats->anticheat_direct_packets.fetch_add(1);
                WarnLog(log, L"[exp] NATIVE DIRECT " + hit_name +
                    L" -> " + IpW(dst_ip) + L":" +
                    std::to_wstring(ntohs(dport)) +
                    L" (" + (tcph ? L"TCP" : L"UDP") +
                    L") bypassing SOCKS5, native route (opt-in mode "
                    + std::to_wstring(policy.relay_mode) + L")");
                stats->anticheat_direct_flows.fetch_add(1);
                WdInject(divert, wd, pkt.data(), len, &addr,
                         L"native direct (opt-in)", 0, stats, log);
                continue;
            }
            if (listed && !hit_name.empty())
                WarnLog(log, L"[exp] RELAY " + hit_name +
                    L" via SOCKS5 (opt-in redirect back to A route)");
        }

        // ---- DNS (UDP:53) BEFORE the underlay exclusion ----
        // "phone endpoint bypass" test, so a query addressed to the phone's
        // own DHCP-offered resolver (192.168.49.1:53) was classified as
        // underlay traffic and released verbatim — it never reached the DNS
        // relay. Combined with the filter excluding the phone IP, the
        // "WinDivert intercepts DNS" fallback was unreachable by
        // construction and the Wi-Fi "Internet" icon (NCSI) flickered.
        // DNS is now handled BEFORE any underlay decision, and the filter
        // lets UDP/53 to the phone through (BuildCaptureFilter).
        if (udph && ntohs(dport) == 53 && data && dlen > 0) {
            stats->udp_proxy.fetch_add(1);  // relayed over SOCKS5 TCP DNS
            // vector is copied into the thread — the packet buffer itself
            // must never be referenced after MainLoop moves on
            std::vector<uint8_t> q(static_cast<const uint8_t*>(data),
                                   static_cast<const uint8_t*>(data) + dlen);
            // the (now default-disabled) loopback proxy did. Without this,
            // browsers get real AAAA answers for IPv6 we then block, causing
            // Happy-Eyeballs stalls. Answer NOERROR/0 locally, no phone hop.
            if (g_aaaa_suppress.load() &&
                IsAaaaOnlyQuery(q.data(), q.size())) {
                std::vector<uint8_t> r = MakeEmptyDnsReply(q.data(), q.size());
                if (!r.empty() &&
                    InjectUdpReply(divert, wd, dst_ip, dport, iph->SrcAddr,
                                   sport, r.data(), r.size(),
                                   addr.Network.IfIdx, addr.Network.SubIfIdx,
                                   stats, log, L"AAAA suppress")) {
                    stats->RecordDns(DnsEnd::Local,&r);
                    continue;
                }
            }
            // to its own :53 and never answers. Send the query to a public
            // resolver instead, but keep the original address as the reply
            uint32_t up = PickDnsUpstream(dst_ip, phone_net);
            if (up != dst_ip && !dns_remap_logged.exchange(true)) {
                WarnLog(log, L"[exp] DNS upstream redirect: " + IpW(dst_ip) +
                    L":53 is phone/private, using " + IpW(up) + L":53 (reply still sourced from " +
                    IpW(dst_ip) + L" as source)");
            }
            // Fast path: a fresh cache hit is answered right here in the
            // capture thread — no worker thread, no phone round trip.
            {
                std::vector<uint8_t> creply;
                if (DnsCacheLookup(&g_app_dns_cache, q, &creply, up) &&
                    !creply.empty()) {
                    if (InjectUdpReply(divert, wd, dst_ip, dport, iph->SrcAddr,
                                       sport, creply.data(), creply.size(),
                                       addr.Network.IfIdx, addr.Network.SubIfIdx,
                                       stats, log, L"DNS reply")) {
                        stats->dns_cache_hit.fetch_add(1);
                        stats->RecordDns(DnsEnd::Cache,&creply);
                    } else {
                        stats->RecordDns(DnsEnd::CacheInject);
                    }
                    continue;
                }
            }
            // Bounded admission: the slot is taken BEFORE the worker exists
            // and released on the worker's single exit path. At the cap the
            // phone link is saturated — answer SERVFAIL (explainable) instead
            // of queueing unboundedly; the app's resolver retries on its own.
            auto lease=sessions.Acquire(coord::Protocol::Dns, relay::kDnsWorkerCap);
            if (!lease) {
                std::vector<uint8_t> r = MakeDnsErrorResponse(q.data(), q.size(), 2);
                if (!r.empty())
                    InjectUdpReply(divert, wd, dst_ip, dport, iph->SrcAddr,
                                   sport, r.data(), r.size(),
                                   addr.Network.IfIdx, addr.Network.SubIfIdx,
                                   stats, log, L"DNS servfail");
                stats->dns_admit_reject.fetch_add(1);
                continue;
            }
            auto st = stats;
            auto logfn = log;
            std::string ph = phone8;
            uint16_t pp = cfg.phone_port;
            ExpAuth au = auth;
            auto* vioms = &last_verified_phone_io_ms;
            HANDLE job_divert = divert;  // member: capture via local copy
            WD job_wd = wd;              // member: capture via local copy
            // v1.0.0 (W04): the DNS executor owns the lease for the job's
            // whole life. On Expired/Stopped the explicit Release is
            // idempotent (the lease destructor releases again safely); on a
            // failed Submit the destroyed function object releases the slot
            // via ~SessionLease, so no path can strand admission.
            // The lease is move-only but std::function must be copyable,
            // so it rides inside a shared_ptr (destroyed exactly once).
            auto shared_lease = std::make_shared<coord::SessionLease>(std::move(lease));
            auto job = [job_divert, job_wd, ph, pp, au, st, logfn,
                        q = std::move(q), up, dst_ip, dport,
                        src = iph->SrcAddr, sport,
                        ifidx = addr.Network.IfIdx, subif = addr.Network.SubIfIdx,
                        shared_lease, vioms,
                        running = &running](dial::Disposition d) mutable {
                if (d == dial::Disposition::Run) {
                    DnsWorker(job_divert, job_wd, ph, pp, au, st, logfn, std::move(q),
                              up, dst_ip, dport, src, sport, ifidx, subif,
                              std::move(*shared_lease), vioms, running);
                }
                // Expired/Stopped: shared_lease's destructor releases the
                // lease (SessionLease::~SessionLease calls Release()).
            };
            if (!dns_pool.Submit(std::move(job)))
                stats->dns_admit_reject.fetch_add(1);
            continue;  // captured packet consumed; reply is synthesized
        }

        // The underlay exclusion must therefore be an ENDPOINT match:
        bool socks_ctrl = (dst_ip == phone_net && tcph &&
                           ntohs(dport) == cfg.phone_port);
        bool socks_ctrl_rev = (iph->SrcAddr == phone_net && tcph &&
                               ntohs(sport) == cfg.phone_port);
        bool socks_udp = false;
        if (udph) {
            // The UDP relay endpoint is discovered per session (BND.ADDR /
            // BND.PORT). Match it exactly; when the phone answered
            // BND.ADDR=0.0.0.0 the relay lives on the phone IP itself.
            std::lock_guard<std::mutex> lk(udp_mtx);
            for (auto& kv : udp) {
                std::lock_guard<std::mutex> plk(kv.second->q_mtx);
                const ExpUdpAssoc& a = kv.second->assoc;
                if (a.udp == INVALID_SOCKET) continue;
                if (dst_ip == a.relay_ip &&
                    ntohs(dport) == ntohs(a.relay_port)) {
                    socks_udp = true;
                    break;
                }
            }
            // Fallback for the (rare) case where the session table is empty
            // but the phone's own UDP port is the destination: only when the
            // IP matches the phone too.
            if (!socks_udp && dst_ip == phone_net &&
                ntohs(dport) == cfg.phone_port)
                socks_udp = true;
        }
        if (socks_ctrl || socks_ctrl_rev || socks_udp) {
            stats->endpoint_bypass.fetch_add(1);
            WdInject(divert, wd, pkt.data(), len, &addr, L"proxy endpoint bypass", 0,
                     stats, log);
            continue;
        }

        // ---- listener return path (loopback, SrcPort == local_port) ----
        if (tcph && ntohs(sport) == local_port) {
            NatKey key{ntohl(dst_ip), ntohs(dport)};
            NatEntry entry;
            {
                std::lock_guard<std::mutex> lk(nat_mtx);
                auto it = nat.find(key);
                if (it == nat.end()) {
                    // Fail-closed: a reflected packet whose mapping is gone
                    // must never be reinjected unproxied. TCP retransmits recover.
                    uint64_t n = stats->nat_orphan_drop.fetch_add(1) + 1;
                    if (n <= 3)
                        WarnLog(log, L"[exp] orphan reflected packet dropped (mapping gone)" +
                            IpW(dst_ip) + L":" +
                            std::to_wstring(ntohs(dport)));
                    continue;
                }
                it->second.last = std::chrono::steady_clock::now();
                entry = it->second;
            }
            // Pin the reply's destination to the app address captured on the
            // first SYN. Previously this used iph->SrcAddr — whatever source
            // INADDR_ANY picked for the listener's reply. With two default
            // routes that address drifts between 192.168.49.74 and 10.0.0.2,
            // so the app got a SYN-ACK addressed to the wrong local IP and
            // immediately reset the connection ("IP 跳动").
            tcph->SrcPort = htons(entry.orig_dst_port);
            iph->DstAddr = entry.app_ip;             // pinned
            iph->SrcAddr = htonl(entry.orig_dst_ip);  // pretend orig server
            addr.Outbound = FALSE;
            addr.Loopback = FALSE;
            addr.Network.IfIdx = entry.if_idx;
            addr.Network.SubIfIdx = entry.sub_if_idx;
            wd.checksums(pkt.data(), len, &addr, 0);
            WdInject(divert, wd, pkt.data(), len, &addr, L"loopback reflection", 0, stats,
                     log);
            continue;
        }

        // ---- policy: never capture LAN/multicast/broadcast ----
        if (IsBypassDst(dst_ip)) {
            if (udph) stats->udp_lan_pass.fetch_add(1);
            WdInject(divert, wd, pkt.data(), len, &addr, L"LAN pass", 0, stats,
                     log);
            continue;
        }

        if (tcph) {
            NatKey key{ntohl(dst_ip), ntohs(sport)};
            bool have = false;
            bool collision = false;
            NatEntry entry;
            bool syn = tcph->Syn && !tcph->Ack;
            bool fin_or_rst = tcph->Fin || tcph->Rst;
            auto nat_now = std::chrono::steady_clock::now();
            {
                std::lock_guard<std::mutex> lk(nat_mtx);
                auto it = nat.find(key);
                if (syn && it != nat.end()) {
                    // mapping on EVERY fresh SYN. A TCP SYN RETRANSMIT also
                    // satisfies "syn && !ack", so a retransmission could
                    // replace the flow_id and the mapping generation while
                    // the reflected connection was still being set up.
                    //
                    // The TCP initial sequence number tells the two apart:
                    //   * same ISN  -> the SAME connection retransmitting
                    //     -> KEEP the mapping, refresh the observation time
                    //   * different ISN -> a NEW connection that reused the
                    //     ephemeral port -> replace the mapping (the old one
                    //     belongs to a dead flow; splicing them would mix
                    //     two destinations).
                    uint32_t isn = ntohl(tcph->SeqNum);
                    if (it->second.isn == isn && !it->second.retired) {
                        stats->nat_syn_retransmit.fetch_add(1);
                        it->second.last = nat_now;
                    } else {
                        nat.erase(it);
                        stats->nat_syn_reset.fetch_add(1);
                        it = nat.end();
                    }
                }
                if (it != nat.end()) {
                    // A non-SYN packet may only reuse a mapping that belongs
                    // to the SAME flow (local address + destination port).
                    // Otherwise two TCP flows would be spliced together.
                    bool clash = NatEntryClashes(it->second, iph->SrcAddr,
                                                 ntohs(dport));
                    it->second.last = nat_now;
                    entry = it->second;
                    if (!clash) {
                        have = true;
                        if (fin_or_rst) {
                            // ProxyBridge :856-871 remove_connection (RST)
                            // / connection_fin (FIN). Copy the entry first:
                            // THIS packet still has to be reflected.
                            stats->nat_fin_retire.fetch_add(1);
                            if (tcph->Rst) {
                                it->second.retired = true;
                                nat.erase(it);
                            } else {
                                it->second.retire_at = nat_now +
                                 std::chrono::seconds(5);
                                it->second.retired = true;
                            }
                        }
                    } else {
                        collision = true;
                    }
                }
            }
            if (collision) {
                uint64_t n = stats->nat_collision.fetch_add(1) + 1;
                if (n <= 3)
                    WarnLog(log, L"[exp] NAT key collision: reuse refused local=" +
                        IpW(iph->SrcAddr) + L":" +
                        std::to_wstring(ntohs(sport)) + L" -> dst=" +
                        IpW(dst_ip) + L":" +
                        std::to_wstring(ntohs(dport)) +
                        L"; existing mapping dst=" + IpW(htonl(entry.orig_dst_ip)) +
                        L":" + std::to_wstring(entry.orig_dst_port) +
                        L" local=" + IpW(entry.app_ip) +
                        L"(full 5-tuple mismatch), packet dropped");
                stats->blocked.fetch_add(1);
                continue;
            }
            if (!have && !syn) {
                // An already-established flow whose SYN we never saw CANNOT
                stats->blocked.fetch_add(1);
                continue;
            }
            if (!have) {
                entry.orig_dst_ip = ntohl(dst_ip);
                entry.orig_dst_port = ntohs(dport);
                entry.app_ip = iph->SrcAddr;
                entry.if_idx = addr.Network.IfIdx;
                entry.sub_if_idx = addr.Network.SubIfIdx;
                entry.flow_id = next_flow.fetch_add(1);
                entry.last = nat_now;
                entry.isn = ntohl(tcph->SeqNum);   // §07: remember the ISN
                entry.retire_at = std::chrono::steady_clock::time_point::max();
                uint64_t flow_id = entry.flow_id;
                {
                    std::lock_guard<std::mutex> lk(nat_mtx);
                    nat[key] = entry;
                }
                if (g_flow_log.load())
                log(L"[exp] #" + std::to_wstring(flow_id) + L" TCP captured " +
                    IpW(iph->SrcAddr) + L":" +
                    std::to_wstring(ntohs(sport)) + L" -> " +
                    IpW(dst_ip) + L":" + std::to_wstring(ntohs(dport)));
            }
            // Address reflection: the packet becomes INBOUND from the orig
            // server to the app itself, dst port = our local listener.
            // Every packet of the flow is normalised onto the pinned app_ip,
            // so a later OS route change cannot re-address this connection.
            tcph->DstPort = htons(local_port);
            iph->DstAddr = entry.app_ip;             // pinned local address
            iph->SrcAddr = htonl(entry.orig_dst_ip);  // pretend orig server
            addr.Outbound = FALSE;
            addr.Loopback = FALSE;
            addr.Network.IfIdx = entry.if_idx;
            addr.Network.SubIfIdx = entry.sub_if_idx;
            wd.checksums(pkt.data(), len, &addr, 0);
            WdInject(divert, wd, pkt.data(), len, &addr, L"TCP reflection", entry.flow_id,
                     stats, log);
            continue;
        }

        if (udph && data && dlen > 0) {
            stats->udp_proxy.fetch_add(1);  // handed to UDP ASSOCIATE
            // fail-closed path drops it — visibly, via udp_assoc_fail /
            if (IsQuicPort(ntohs(dport))) {
                uint64_t n = stats->udp443_seen.fetch_add(1) + 1;
                if (n == 1)
                    WarnLog(log, L"[exp] policy: UDP/443 seen (QUIC or game traffic) - " +
                        std::wstring(policy.udp443_drop
                            ? L"exp_policy.ini Udp443=drop -> explicit discard"
                            : L"handed to SOCKS5 UDP ASSOCIATE;"
                              L"fail-closed drop and count if phone does not support it"));
                if (policy.udp443_drop) {
                    stats->udp_drop.fetch_add(1);
                    continue;   // opt-in compatibility switch, never default
                }
            }
            uint64_t key = (static_cast<uint64_t>(ntohl(iph->SrcAddr)) << 16) |
                           ntohs(sport);
            std::shared_ptr<UdpSession> sess;
            coord::SessionLease lease;
            bool spawn = false;
            int udp_ticket=-1;
            int wake_lane=-1;
            {
                std::lock_guard<std::mutex> lk(udp_mtx);
                auto it = udp.find(key);
                if (it == udp.end()) {
                    if(udp.size()>=2*tcpio::Pool::kCap){stats->udp_drop.fetch_add(1);continue;}
                    lease=sessions.AcquireShared(coord::Protocol::Udp, relay::kTcpSessionCap);
                    if (!lease || (udp_ticket=tcp_pool.Reserve())<0) {
                        stats->udp_drop.fetch_add(1);
                        continue;
                    }
                    // Create the session in INITIALIZING and hand the
                    // handshake to a worker — the capture loop NEVER blocks
                    // on the phone (an inline ASSOCIATE stalled every TCP
                    // SYN / DNS / UDP flow for as long as the phone took).
                    auto ns = std::make_shared<UdpSession>();
                    ns->app_ip = iph->SrcAddr;
                    ns->app_port = sport;
                    ns->if_idx = addr.Network.IfIdx;
                    ns->sub_if_idx = addr.Network.SubIfIdx;
                    ns->last_ms.store(GetTickCount64());
                    ns->state.store(kUdpInit);
                    // Not yet published: no other thread can access ns.
                    TryQueueUdpLocked(ns, dst_ip, dport,
                                      static_cast<const uint8_t*>(data), dlen,
                                      stats);
                    udp[key] = ns;
                    sess = ns;
                    spawn = true;
                } else {
                    sess = it->second;
                    std::lock_guard<std::mutex> plk(sess->q_mtx);
                    int st = sess->state.load();
                    if (st == kUdpReady || st==kUdpFlushing) {
                        TryQueueUdpLocked(sess,dst_ip,dport,static_cast<const uint8_t*>(data),dlen,stats);
                        wake_lane=sess->lane.load();
                    } else if (st == kUdpInactive) {
                        int64_t now_ms =
                            std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count();
                        if (now_ms >= sess->retry_at_ms.load() &&
                            (lease=sessions.AcquireShared(coord::Protocol::Udp, relay::kTcpSessionCap)) &&
                            (udp_ticket=tcp_pool.Reserve())>=0) {
                            // backoff expired: retry the handshake once more
                            sess->state.store(kUdpInit);
                            spawn = true;
                        }
                        if(spawn) TryQueueUdpLocked(sess,dst_ip,dport,static_cast<const uint8_t*>(data),dlen,stats);
                        else stats->udp_drop.fetch_add(1);
                    } else {
                        // still handshaking: bounded queue
                        TryQueueUdpLocked(sess, dst_ip, dport,
                                          static_cast<const uint8_t*>(data),
                                          dlen, stats);
                    }
                }
            }
            if (spawn) {
                auto held=std::make_shared<coord::SessionLease>(std::move(lease));
                auto job=[this,sess,held,udp_ticket](dial::Disposition d) mutable {
                    if(d==dial::Disposition::Run && running.load()) {
                        UdpAssociateWorker(sess,phone8,cfg.phone_port,auth,log,stats,std::move(*held),divert,wd,&running,&tcp_pool,udp_ticket,&last_verified_phone_io_ms);
                        return;
                    }
                    const bool stopped=d==dial::Disposition::Stopped || !running.load();
                    if(stopped){++stats->udp_cancel;stats->RecordUdp(UdpEnd::Stop);}
                    else {++stats->dial_reject;WarnLog(log,L"[coord] UDP dial queue full/expired",WarnCat::kUdp);}
                    {std::lock_guard<std::mutex> lk(sess->q_mtx);
                     stats->udp_drop.fetch_add(sess->pending.size());sess->pending.clear();
                     sess->retry_at_ms.store(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()+1000);
                     sess->state.store(kUdpInactive);}
                    tcp_pool.Release(udp_ticket);held->Release();
                };
                if(!dial_pool.Submit(job))job(dial::Disposition::Overload);
            } else if(wake_lane>=0) {
                tcp_pool.Wake(wake_lane);
            }
            // captured packet is NOT reinjected outbound — it travels via
            // the SOCKS5 relay now
            continue;
        }

        // public-destination packet must have been consumed by one of the
        // branches above (TCP reflection / DNS relay / UDP relay). Passing
        // it through would be an unproxied egress — the IP flap. Count it as
        // an unhandled packet so the 10s statistics can prove "0 leaks".
        // v0.8.1: deliberate policy drops — 0-length UDP datagrams and
        // non-first IP fragments (no L4 header in the captured snap) — are
        // not "leaks"; they are counted in blocked only, so the leak metric
        // keeps meaning "a proxiable packet that no branch consumed".
        const bool l4_with_payload =
            tcph != nullptr || (udph != nullptr && dlen > 0);
        if (!IsBypassDst(dst_ip) && l4_with_payload)
            stats->leak.fetch_add(1);
        stats->blocked.fetch_add(1);
        // fail-closed: drop, never reinject
    }
}

// ------------------------------------------------------------ engine API
ExpEngine::ExpEngine(LogFn log, StateFn status)
    : impl_(new Impl()) {
    impl_->log = std::move(log);
    impl_->status = std::move(status);
}

ExpEngine::~ExpEngine() {
    Stop();
    // Explicit UI Stop remains bounded; destruction cannot free Impl while
    // detached workers still retain its counters and WinDivert functions.
    while (!IsDrained()) { Sleep(100); Stop(); }
}

