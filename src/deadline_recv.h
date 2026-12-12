// v0.7.7: exact DNS read with one monotonic deadline. No socket ownership.
#pragma once
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <cerrno>
#include <sys/socket.h>
#include <poll.h>
#endif
namespace deadline_io {
#ifdef _WIN32
using Socket = SOCKET;
inline int LastError() noexcept { return WSAGetLastError(); }
inline bool Interrupted(int e) noexcept { return e == WSAEINTR; }
inline bool TimedOut(int e) noexcept { return e == WSAETIMEDOUT || e == WSAEWOULDBLOCK; }
inline int WaitReadable(Socket s, int ms) {
    fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    return select(0, &rd, nullptr, nullptr, &tv);
}
#else
using Socket = int;
inline int LastError() noexcept { return errno; }
inline bool Interrupted(int e) noexcept { return e == EINTR; }
inline bool TimedOut(int e) noexcept { return e == ETIMEDOUT || e == EAGAIN || e == EWOULDBLOCK; }
inline int WaitReadable(Socket s, int ms) {
    pollfd p{s, POLLIN, 0};
    return poll(&p, 1, ms);
}
#endif
// A silent reused DNS socket must not consume the whole transaction budget.
// Initial conservative 3s pool-response window, not a measured optimum.
// The existing one-time stale-pool retry may use the remaining overall time.
inline std::chrono::steady_clock::time_point ResponseDeadline(
    std::chrono::steady_clock::time_point overall,
    std::chrono::steady_clock::time_point now, bool pooled) noexcept {
    return pooled ? std::min(overall, now + std::chrono::seconds(3)) : overall;
}
enum class Kind { Ok, Timeout, Eof, Error, Cancelled };
struct Result {
    Kind kind = Kind::Ok;
    int code = 0;
    int bytes = 0;
    bool ok() const noexcept { return kind == Kind::Ok; }
};
inline Result ReadExact(Socket s, uint8_t* buf, int len,
                        std::chrono::steady_clock::time_point deadline,
                        const std::atomic<bool>* running = nullptr) {
    Result result;
    while (result.bytes < len) {
        if (running && !running->load()) { result.kind = Kind::Cancelled; return result; }
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) { result.kind = Kind::Timeout; return result; }
        const int n = WaitReadable(s, static_cast<int>(std::min<int64_t>(left, running ? 100 : 1000)));
        if (n == 0) continue; // slice expiration is NOT the absolute deadline
        if (n < 0) {
            const int e = LastError();
            if (Interrupted(e)) continue;
            result.kind = Kind::Error; result.code = e; return result;
        }
        if (running && !running->load()) { result.kind = Kind::Cancelled; return result; }
        const int got = static_cast<int>(recv(s, reinterpret_cast<char*>(buf) + result.bytes,
                                              len - result.bytes, 0));
        if (got > 0) { result.bytes += got; continue; }
        if (got == 0) { result.kind = Kind::Eof; return result; }
        const int e = LastError();
        if (Interrupted(e)) continue;
        // A real socket timeout (not a select slice) terminates this socket's
        // transaction. The owner retires it rather than reusing partial data.
        result.kind = TimedOut(e) ? Kind::Timeout : Kind::Error;
        result.code = e; return result;
    }
    return result;
}
} // namespace deadline_io
