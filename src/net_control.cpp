// LinkHelm - Windows network control (see net_control.h).
#include "net_control.h"

#define _WIN32_WINNT 0x0601
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>

namespace linkhelm {

bool RunChild(const std::wstring& cmd, bool inherit_err, DWORD timeout_ms,
              std::string* out, DWORD* exit_code) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE r = nullptr, w = nullptr;
    if (!CreatePipe(&r, &w, &sa, 0)) return false;
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = w;
    if (inherit_err) si.hStdError = w;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmdline(cmd.begin(), cmd.end());
    cmdline.push_back(L'\0');
    if (!CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(r);
        CloseHandle(w);
        return false;
    }
    CloseHandle(w);
    CloseHandle(pi.hThread);
    // One absolute monotonic deadline covers spawn + every drain slice.
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    std::string buf;
    char tmp[4096];
    // Bounded final drain: a short-lived helper can exit with output still
    // queued in the pipe. Reading it once after WAIT_OBJECT_0 prevents the
    // old "break on exit" truncation without adding a blocking wait.
    auto drain = [&]() {
        for (int i = 0; i < 64; ++i) {
            DWORD avail = 0;
            if (!PeekNamedPipe(r, nullptr, 0, nullptr, &avail, nullptr) ||
                avail == 0) break;
            DWORD got = 0;
            if (!ReadFile(r, tmp, sizeof(tmp), &got, nullptr) || got == 0)
                break;
            buf.append(tmp, got);
        }
    };
    bool finished = false;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) break;
        const DWORD slice = static_cast<DWORD>(std::min<int64_t>(left, 200));
        const DWORD wr = WaitForSingleObject(pi.hProcess, slice);
        if (wr == WAIT_OBJECT_0) { finished = true; break; }
        if (wr == WAIT_FAILED) break;
        drain();
    }
    if (finished) drain();
    if (!finished) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 1000);  // reap before reading the code
    }
    DWORD code = STILL_ACTIVE;
    const bool got_code = GetExitCodeProcess(pi.hProcess, &code) != FALSE;
    CloseHandle(r);
    CloseHandle(pi.hProcess);
    if (out) *out = buf;
    if (exit_code) *exit_code = code;
    return finished && got_code; // true only for a completed child; inspect exit code
}


// v1.0.0: moved verbatim from exp_engine.cpp (anonymous namespace) —
// system-control concerns belong with the child executor.
bool RunNetsh(const std::wstring& args) {
    // Shared non-core executor (net_control.cpp): 8s bounded drain, the
    // process is terminated on overrun so it cannot apply its change after
    // we reported failure, and the exit code decides success.
    DWORD code = 1;
    if (!RunChild(L"netsh.exe " + args, false, 8000, nullptr, &code))
        return false;
    return code == 0;
}

// Reference: ProxyBridge Windows/src/ProxyBridge.c:1153-1215 (fw_ensure_thread).
// Redirected connections reach the local listener as INBOUND traffic on the
// app's original interface. Windows only auto-prompts for the Private profile,
// so on a Public-classified adapter (Wi-Fi Direct / VPN often are) the
// firewall silently drops the redirected SYN — the capture log looks normal
// but the app times out. Best effort, elevation required, opt-in via
// exp_policy.ini FirewallInboundAllow=1; the rule is scoped to this exe only.
bool EnsureFirewallInboundRule(std::wstring* detail) {
    BOOL elevated = FALSE;
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_ELEVATION te{};
        DWORD n = 0;
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &n))
            elevated = te.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    if (!elevated) {
        *detail = L"not elevated -> skipped (Public profile may drop inbound SYN)";
        return false;
    }
    wchar_t exe[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        *detail = L"cannot resolve exe path";
        return false;
    }
    unsigned h = 2166136261u;
    for (const wchar_t* p = exe; *p; ++p) {
        wchar_t c = *p;
        if (c >= L'A' && c <= L'Z') c += 32;
        h = (h ^ static_cast<unsigned>(c)) * 16777619u;
    }
    wchar_t name[96];
    swprintf(name, 96, L"LinkHelm-exp relay %08x", h);
    std::wstring rname(name);
    if (RunNetsh(L"advfirewall firewall show rule name=\"" + rname + L"\"")) {
        *detail = L"rule already exists";
        return true;
    }
    bool ok = RunNetsh(
        L"advfirewall firewall add rule name=\"" + rname +
        L"\" dir=in action=allow program=\"" + std::wstring(exe) +
        L"\" enable=yes profile=any description=\"LinkHelm-exp local relay "
        L"inbound allow (all profiles)\"");
    *detail = ok ? L"inbound allow rule added for all profiles" : L"add failed (check privileges/firewall service)";
    return ok;
}
}  // namespace linkhelm
