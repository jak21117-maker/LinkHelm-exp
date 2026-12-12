// LinkHelm-exp — WinDivert + SOCKS5 transparent data plane.
//
// Replaces v1.1.x's Wintun + lwIP (hev-socks5-tunnel) data plane:
//   App -> Windows native TCP/IP -> WinDivert (NETWORK layer, selective
//   capture) -> TCP local reflection bridge / SOCKS5 UDP ASSOCIATE relay
//   -> phone Android Host (RFC 1929) -> phone uplink.
//
// No virtual adapter is created and the system route table is NEVER touched
// (beta0.1.2 installed 0.0.0.0/1 + 128.0.0.0/1 half-routes; they failed to
// install yet WinDivert still captured 30+ flows, so they were both useless
// and a source of route pollution). WinDivert's NETWORK layer observes every
// packet Windows routes, and the engine consumes EVERY public-destination
// packet: TCP reflection, DNS relay, or UDP relay. Nothing is ever passed
// through unproxied (fail-closed), because on a host with two default routes
// a passthrough is an unproxied egress that makes the public IP flap.
//
// Name resolution (beta0.4.1 DEFAULT) is served ENTIRELY at the application
// layer: WinDivert captures UDP:53 queries and DnsWorker relays each one over
// SOCKS5 (TCP DNS, RFC 7766) to a public resolver, synthesising the reply so
// it looks like it came from the originally queried server. NO adapter DNS is
// changed (no netsh, no 127.0.0.1), so the system resolver is never touched.
//
// beta0.4.1 also passes anti-cheat / protected services (ACE, Vanguard, EAC,
// BattlEye, TenProtect, ...) straight through on the native route: their
// packets are matched by owning process name (port -> PID -> name, cached)
// and reinjected verbatim, never sent to the SOCKS5 plane. Configurable via
// exp_policy.ini AntiCheatDirect and linkhelm_direct_exes.txt.
//
// Interface mirrors the old TunnelManager so the UI wiring stays minimal:
//   Start(cfg, &err) / Stop().
#pragma once

#include "dns_shared.h"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace linkhelm {

struct ExpConfig {
    std::wstring phone_ip;       // e.g. 192.168.49.1 (Wi-Fi Direct GO)
    int phone_port = 8080;       // SOCKS5 on the phone
    std::wstring socks_user;     // RFC 1929
    std::wstring socks_pass;
};

class ExpEngine {
public:
    using LogFn = std::function<void(const std::wstring&)>;
    using StateFn = std::function<void(const std::wstring&)>;

    ExpEngine(LogFn log, StateFn status);
    ~ExpEngine();

    // Blocking until the data plane is up (or failed). Safe to call once;
    // further Start calls without Stop return false.
    bool Start(const ExpConfig& cfg, std::wstring* error,
               const std::atomic<bool>* cancel_start = nullptr);
    // Explicit Stop is the only teardown owner; it closes admission, shuts
    // down capture receive and drains sessions before closing the handle.
    // Caller serializes Start/Stop; never call from a data-plane worker.
    void Stop();
    // v0.7.4: true only when every budget proved zero and resources were
    // released. The UI must not reset/destroy the engine or start a new
    // generation while this is false (detached tasks still hold Impl state).
    bool IsDrained() const;
    // Only the serialized UI manager calls this, never the probe worker.
    bool ConsumeLinkStopRequest();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace linkhelm
