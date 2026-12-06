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
// Used by app_main (PowerShell / ICS module / route print) and by the engine
// (RunNetsh).
bool RunChild(const std::wstring& cmd, bool inherit_err, DWORD timeout_ms,
              std::string* out, DWORD* exit_code = nullptr);

}  // namespace linkhelm
