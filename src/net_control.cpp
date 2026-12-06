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
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(r);
    CloseHandle(pi.hProcess);
    if (out) *out = buf;
    if (exit_code) *exit_code = code;
    return true;   // spawned; exit code + partial output tell the rest
}

}  // namespace linkhelm
