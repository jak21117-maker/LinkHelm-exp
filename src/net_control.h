// LinkHelm - Windows network control.
// Retained since v0.6.2: only the shared non-core child executor. The legacy
// WLAN-profile sweep, NetworkList ghost cleanup and NCSI/NLA write chains had
// no reachable callers anywhere in src/ or tests/ and were removed (see the
// v0.6.1 engineering review, "confirm dead code first" table).
#pragma once

#include <windows.h>

#include <string>

namespace linkhelm {

// Shared non-core child executor: inheritable stdout(+stderr) pipe, bounded
// poll-drain with termination on overrun, uniform handle cleanup, exit code.
// Returns true only when the child completed and its exit code is available.
// Used by app_main (PowerShell / ICS module / route print) and by the engine
// (RunNetsh).
bool RunChild(const std::wstring& cmd, bool inherit_err, DWORD timeout_ms,
              std::string* out, DWORD* exit_code = nullptr);

// v1.0.0 (source de-entanglement): netsh and the opt-in inbound firewall
// rule are system-control concerns, not data-plane concerns — moved here
// from exp_engine.cpp. Behavior is unchanged.
bool RunNetsh(const std::wstring& args);

// Best-effort, elevation-required, opt-in (exp_policy.ini
// FirewallInboundAllow=1): scoped inbound allow rule for this exe on ALL
// profiles — a Public-classified adapter otherwise silently drops the
// redirected SYN (see the original comment in exp_engine.cpp v0.5.x).
bool EnsureFirewallInboundRule(std::wstring* detail);

}  // namespace linkhelm
