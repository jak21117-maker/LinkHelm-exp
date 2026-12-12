// Private engine implementation fragment: statistics, terminal summaries and events.
// Included inside linkhelm engine namespace; also used by source-including selftests.
struct DialEvent {
    uint64_t flow=0, lease=0;
    ExpConnectFail reason=ExpConnectFail::None;
    ExpSocks5Timing timing{};
    int total_ms=0;
    uint32_t local_ip=0, dst_ip_host=0;
    uint16_t dst_port=0;
    std::string error;
};
struct EngineStats {
    uint64_t generation=0; // immutable after publication
    std::atomic<uint64_t> dns_next_id{1};
    std::array<std::atomic<uint64_t>,static_cast<size_t>(DnsEnd::Count)> dns_end{};
    std::array<std::atomic<uint64_t>,static_cast<size_t>(UdpEnd::Count)> udp_end{};
    std::atomic<uint64_t> dns_rcode_nonzero{0};
    std::atomic<uint64_t> tcp_end_clean{0}, tcp_end_cancel{0}, tcp_end_socket{0},
                          tcp_end_poll{0}, tcp_end_handoff{0};
    coord::RecentEnds recent_tcp;
    coord::RecentRing<DialEvent,128> recent_dial;
    EngineStats() {
        for (auto& n : dns_end) n.store(0);
        for (auto& n : udp_end) n.store(0);
    }
    void RecordDns(DnsEnd end, const std::vector<uint8_t>* reply=nullptr) {
        dns_end[static_cast<size_t>(end)].fetch_add(1);
        const auto disposition=coord::ClassifyDnsEnd(end);
        if (disposition==coord::DnsDisposition::Success) {
            dns_ok.fetch_add(1);
            if (reply && reply->size()>=12 && ((*reply)[3]&0x0f)!=0) dns_rcode_nonzero.fetch_add(1);
        } else if (disposition==coord::DnsDisposition::Failure) dns_fail.fetch_add(1);
    }
    void RecordUdp(UdpEnd end) { udp_end[static_cast<size_t>(end)].fetch_add(1); }
    void RecordTcp(coord::EndReason end) {
        switch (end) {
            case coord::EndReason::Clean: ++tcp_end_clean; break;
            case coord::EndReason::Cancelled: ++tcp_end_cancel; break;
            case coord::EndReason::SocketError: ++tcp_end_socket; break;
            case coord::EndReason::PollError: ++tcp_end_poll; break;
            case coord::EndReason::HandoffError: ++tcp_end_handoff; break;
        }
    }
    std::atomic<uint64_t> bytes_up{0};
    std::atomic<uint64_t> bytes_down{0};
    std::atomic<uint64_t> socks_ok{0};
    std::atomic<uint64_t> socks_fail{0};
    std::atomic<uint64_t> dns_ok{0};
    std::atomic<uint64_t> dns_fail{0};
    std::atomic<uint64_t> udp_drop{0};   // fail-closed drops (QUIC etc.)
    std::atomic<uint64_t> udp_cancel{0}; // normal Stop during ASSOCIATE
    std::atomic<uint64_t> ipv6_drop{0};  // IPv6 egress denied (no IPv6 SOCKS5)
    std::atomic<uint64_t> blocked{0};    // deliberately dropped, never leaked
    // Proof of full capture: anything neither proxied nor deliberately
    // exempted (LAN) increments this; it must stay 0.
    std::atomic<uint64_t> leak{0};

    // F02/F05 observability: "captured" is not "forwarded".
    std::atomic<uint64_t> recv_ok{0};
    std::atomic<uint64_t> recv_err{0};
    std::atomic<uint64_t> inject_ok{0};
    std::atomic<uint64_t> inject_fail{0};
    std::atomic<uint64_t> dns_cache_hit{0};
    std::atomic<uint64_t> dns_admit_reject{0};
    std::atomic<uint64_t> udp_capture{0};    // all UDP packets captured
    std::atomic<uint64_t> udp_lan_pass{0};   // LAN/multicast, intentionally not proxied
    std::atomic<uint64_t> udp_proxy{0};      // handed to SOCKS5 UDP ASSOCIATE
    // Outside-the-engine evidence of full TCP takeover (OS TCP table audit):
    // leak==0 only counts packets the engine saw.
    std::atomic<uint64_t> audit_total{0};
    std::atomic<uint64_t> audit_managed{0};
    std::atomic<uint64_t> audit_unmanaged{0};
    std::atomic<uint64_t> udp_assoc_ok{0};
    std::atomic<uint64_t> udp_assoc_fail{0};
    std::atomic<uint64_t> udp_sent{0};
    std::atomic<uint64_t> udp_reply{0};
    // A malformed relay datagram must never end the receive thread.
    std::atomic<uint64_t> udp_reply_bad{0};   // skipped datagrams (thread lives)
    std::atomic<uint64_t> udp_assoc_dead{0};  // control conn died -> rebuilt
    // Rolling dial-latency window (512): p50/p95 track the current period.
    mutable std::mutex dial_mtx;
    std::vector<int> dial_samples;
    size_t dial_next = 0;
    static constexpr size_t kDialWindow = 512;
    void AddDial(int ms) {
        std::lock_guard<std::mutex> lk(dial_mtx);
        if (dial_samples.size() < kDialWindow) dial_samples.push_back(ms);
        else { dial_samples[dial_next] = ms; dial_next = (dial_next + 1) % kDialWindow; }
    }
    std::vector<int> CopyDial() const {
        std::lock_guard<std::mutex> lk(dial_mtx);
        return dial_samples;  // sort outside the lock
    }
    // Cancelled/admission-refused flows never enter the failure denominator.
    std::atomic<uint64_t> dial_cancel{0};
    std::atomic<uint64_t> dial_reject{0};
    std::atomic<uint64_t> fail_timeout{0};
    std::atomic<uint64_t> fail_eof{0};
    std::atomic<uint64_t> fail_protocol{0};
    std::atomic<uint64_t> fail_io{0};
    std::atomic<uint64_t> fail_dial{0};       // LAN dial, not generic I/O
    std::atomic<uint64_t> fail_internal{0};   // unknown/internal classification
    // v0.6.0: target-side failures are NOT link failures. A single slow
    // destination must never inflate the phone/link outage counters.
    std::atomic<uint64_t> fail_upstream_timeout{0};
    std::atomic<uint64_t> fail_upstream_refused{0};
    std::atomic<uint64_t> fail_upstream_unreachable{0};
    // v0.6.4: no duplicate "other REP" bucket is stored. The
    // upstream_fail figure is DERIVED from these leaf buckets when logged.
    std::atomic<uint64_t> fail_reply_unknown{0};      // REP=0x01
    std::atomic<uint64_t> fail_reply_protocol{0};     // REP=0x02/0x07/0x08
    std::atomic<uint64_t> fail_reply_invalid{0};      // undefined REP
    std::atomic<uint64_t> fail_auth{0};
    std::atomic<uint64_t> nat_collision{0};
    // A pooled SOCKS5 link closed by the peer: first reuse fails, one redial.
    std::atomic<uint64_t> dns_pool_reuse_fail{0};
    std::atomic<uint64_t> dns_pool_redial_connected{0};
    std::atomic<uint64_t> dns_pool_redial_query_ok{0};
    std::atomic<uint64_t> dns_up_connect_fail{0};
    std::atomic<uint64_t> dns_up_send_fail{0};
    std::atomic<uint64_t> dns_up_recv_fail{0};
    std::atomic<uint64_t> dns_up_proto_fail{0};
    std::atomic<uint64_t> udp443_seen{0};

    // Conntrack: fresh SYN kills stale per-port state, FIN/RST retires it,
    // retransmitted SYNs are dropped (never reflected twice).
    std::atomic<uint64_t> nat_syn_reset{0};
    std::atomic<uint64_t> nat_syn_retransmit{0};
    std::atomic<uint64_t> nat_fin_retire{0};
    std::atomic<uint64_t> nat_orphan_drop{0};
    // ProxyBridge is_proxy_server_endpoint / is_proxy_udp_endpoint: the
    // relay's OWN traffic must never re-enter the redirector.
    std::atomic<uint64_t> endpoint_bypass{0};
    // because their owning process is on the anti-cheat direct denylist.
    std::atomic<uint64_t> anticheat_direct_packets{0};
    std::atomic<uint64_t> anticheat_direct_flows{0};
    // UDP reply injection, split out of the global inject counters.
    std::atomic<uint64_t> udp_inject_fail{0};
    // Close-reason census: which side actually terminated the flow.
};

std::wstring HUMAN_BYTES(uint64_t b) {
    wchar_t buf[32];
    if (b >= 1024 * 1024)
        swprintf(buf, 32, L"%.1fMB", (double)b / (1024 * 1024));
    else if (b >= 1024)
        swprintf(buf, 32, L"%.1fKB", (double)b / 1024);
    else
        swprintf(buf, 32, L"%lluB", (unsigned long long)b);
    return buf;
}

// Field descriptor for the low-frequency diagnostics lines (periodic stats
// and the Stop summary). The label carries its own separator so the original
// wording is preserved verbatim; each atomic is loaded exactly once. Fixed
// arrays only — no map/std::function — and NEVER used in the capture path.
struct StatField {
    const wchar_t* label;
    std::atomic<uint64_t> EngineStats::* value;
};
static std::wstring AppendFields(std::wstring line, const EngineStats& s,
                                 const StatField* fs, size_t n) {
    for (size_t i = 0; i < n; ++i)
        line += std::wstring(fs[i].label) +
                std::to_wstring((s.*fs[i].value).load());
    return line;
}

static std::wstring TerminalSummary(const EngineStats& stats) {
    std::wstring line = L" | TCP end clean/cancel/socket/poll/handoff=" +
        std::to_wstring(stats.tcp_end_clean.load()) + L"/" + std::to_wstring(stats.tcp_end_cancel.load()) + L"/" +
        std::to_wstring(stats.tcp_end_socket.load()) + L"/" + std::to_wstring(stats.tcp_end_poll.load()) + L"/" +
        std::to_wstring(stats.tcp_end_handoff.load());
    line += L" | DNS terminal";
    for (size_t i=0;i<stats.dns_end.size();++i)
        line += L" " + std::wstring(DnsEndName(static_cast<DnsEnd>(i))) + L"=" + std::to_wstring(stats.dns_end[i].load());
    line += L" rcode-nonzero=" + std::to_wstring(stats.dns_rcode_nonzero.load()) +
        L" admit-reject=" + std::to_wstring(stats.dns_admit_reject.load());
    line += L" | DNS attempt dial/send/recv/proto/pool-reuse-fail=" +
        std::to_wstring(stats.dns_up_connect_fail.load()) + L"/" + std::to_wstring(stats.dns_up_send_fail.load()) + L"/" +
        std::to_wstring(stats.dns_up_recv_fail.load()) + L"/" + std::to_wstring(stats.dns_up_proto_fail.load()) + L"/" +
        std::to_wstring(stats.dns_pool_reuse_fail.load());
    line += L" | UDP end stop/idle/ctrl/recv/setup/assoc-fail=";
    for (size_t i=0;i<stats.udp_end.size();++i) {
        if (i) line += L"/";
        line += std::to_wstring(stats.udp_end[i].load());
    }
    return line;
}
static void DrainTcpEvents(EngineStats& stats, const std::function<void(const std::wstring&)>& log, bool detailed) {
    auto dial=stats.recent_dial.Drain();
    if (dial.overwritten)
        log(L"[coord] gen=" + std::to_wstring(stats.generation) + L" dial events overwritten=" + std::to_wstring(dial.overwritten));
    if(detailed) for (size_t i=0;i<dial.count;++i) {
        const auto& ev=dial.events[i]; const auto& tm=ev.timing;
        log(L"[coord] gen=" + std::to_wstring(stats.generation) + L" dial failed #" + std::to_wstring(ev.flow) +
            L" lease=" + std::to_wstring(ev.lease) + L" reason=" + std::to_wstring(static_cast<int>(ev.reason)) +
            L" total=" + std::to_wstring(ev.total_ms) + L"ms tcp/auth/CONNECT=" +
            std::to_wstring(tm.tcp_ms) + L"/" + std::to_wstring(tm.auth_ms) + L"/" + std::to_wstring(tm.connect_ms) +
            L"ms peer=" + IpW(ev.local_ip) + L":" + std::to_wstring(tm.local_port) + L" dst=" + IpW(htonl(ev.dst_ip_host)) + L":" +
            std::to_wstring(ev.dst_port) + L" detail=" + FromUtf8(ev.error));
    }
    if(!detailed) {
        const auto groups=coord::GroupEvents(dial,[](const DialEvent& e){return std::make_pair(static_cast<int>(e.reason),e.dst_port);});
        for(const auto& kv:groups) {
            const auto& g=kv.second; const auto& first=dial.events[g.first]; const auto& last=dial.events[g.last];
            log(L"[warn] g="+std::to_wstring(stats.generation)+L" dial reason="+std::to_wstring(kv.first.first)+
                L" port="+std::to_wstring(kv.first.second)+L" count="+std::to_wstring(g.count)+
                L" first/last="+std::to_wstring(first.flow)+L"/"+std::to_wstring(last.flow)+
                L" last="+std::to_wstring(last.total_ms)+L"ms "+FromUtf8(last.error));
        }
    }
    auto batch = stats.recent_tcp.Drain();
    if (batch.overwritten)
        log(L"[coord] gen=" + std::to_wstring(stats.generation) + L" TCP recent events overwritten=" + std::to_wstring(batch.overwritten));
    if(detailed) for (size_t i=0;i<batch.count;++i) {
        const auto& ev=batch.events[i];
        const auto& d=ev.end.detail;
        log(L"[coord] gen=" + std::to_wstring(stats.generation) + L" TCP #" + std::to_wstring(ev.flow) +
            L" lease=" + std::to_wstring(ev.lease) + L" backend=" + (ev.lane ? L"io" : L"dial") + L" end=" + coord::EndName(ev.end.why) +
            L" stage=" + coord::StageName(d.stage) + L" side=" + std::to_wstring(d.side) +
            L" WSA=" + std::to_wstring(d.code) + L" revents=" + std::to_wstring(d.revents) +
            L" sent-up=" + std::to_wstring(ev.up) + L" sent-down=" + std::to_wstring(ev.down) +
            L" dst=" + IpW(htonl(ev.dst_ip_host)) + L":" + std::to_wstring(ev.dst_port) +
            L" CONNECT=" + std::to_wstring(ev.connect_ms) + L"ms duration=" + std::to_wstring(ev.duration_ms) + L"ms");
    }
    if(!detailed) {
        const auto groups=coord::GroupEvents(batch,[](const coord::TcpEndEvent& ev){
            const auto& d=ev.end.detail;
            return std::make_tuple(ev.lane,static_cast<int>(ev.end.why),static_cast<int>(d.stage),d.side,d.code,d.revents);
        });
        for(const auto& kv:groups) {
            const auto& g=kv.second; const auto& first=batch.events[g.first]; const auto& last=batch.events[g.last];
            const auto& d=last.end.detail;
            log(L"[warn] g="+std::to_wstring(stats.generation)+L" TCP "+(last.lane?L"io ":L"dial ")+
                coord::EndName(last.end.why)+L"/"+coord::StageName(d.stage)+L" side="+std::to_wstring(d.side)+
                L" WSA="+std::to_wstring(d.code)+L" revents="+std::to_wstring(d.revents)+
                L" count="+std::to_wstring(g.count)+L" first/last="+std::to_wstring(first.flow)+L"/"+std::to_wstring(last.flow));
        }
    }
}

template<class Loads> static std::wstring IoLoads(const Loads& loads) {
    std::wstring out;
    for(auto n:loads){if(!out.empty())out+=L"/";out+=std::to_wstring(n);}
    return out;
}
