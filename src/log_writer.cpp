// v1.0.0: bounded file log writer (see log_writer.h).
#include "log_writer.h"

#include "bounded_queue.h"

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <thread>
#include <vector>

namespace linkhelm {
namespace ui_log {

namespace {

constexpr long long kMaxBytes = 8LL * 1024 * 1024;

BoundedQueue<std::wstring, 4096> g_queue;
std::mutex g_m;
std::condition_variable g_cv;
std::atomic<bool> g_stop{false};
std::thread g_thread;

std::string ToUtf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n,
                        nullptr, nullptr);
    return out;
}

FILE* OpenAppend(const std::wstring& path) {
    // Rotation: only a log already beyond the cap is truncated; otherwise
    // append so a crash/restart session keeps its history (v0.8.1 behavior).
    bool rotate = true;
    HANDLE probe = CreateFileW(path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (probe != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(probe, &sz)) rotate = sz.QuadPart > kMaxBytes;
        CloseHandle(probe);
    }
    return _wfopen(path.c_str(), rotate ? L"wb" : L"ab");
}

void WriterLoop(std::wstring path) {
    FILE* f = nullptr;
    long long written = 0;
    for (;;) {
        std::unique_lock<std::mutex> lk(g_m);
        // v1.0.0 (W06): wake on data or stop; the timeout is only a safety
        // net (a lost notification can delay at most 500 ms, never poll).
        g_cv.wait_for(lk, std::chrono::milliseconds(500),
                      [] { return g_stop.load() || !g_queue.Empty(); });
        auto batch = g_queue.Take();
        const bool stop = g_stop.load();
        lk.unlock();
        if (!batch.items.empty() || batch.dropped) {
            if (!f) f = OpenAppend(path);
            if (f) {
                if (batch.dropped)
                    fprintf(f, "[log] disk queue dropped=%llu\n",
                            static_cast<unsigned long long>(batch.dropped));
                for (const auto& line : batch.items) {
                    const std::string u = ToUtf8(line);
                    fwrite(u.data(), 1, u.size(), f);
                    fputc('\n', f);
                    written += static_cast<long long>(u.size()) + 1;
                }
                fflush(f);
                if (written > kMaxBytes) {
                    // v1.0.0 (W06): runtime rotation.
                    fclose(f);
                    f = _wfopen(path.c_str(), L"wb");
                    written = 0;
                }
            }
        }
        if (stop && batch.items.empty() && g_queue.Empty()) break;
    }
    if (f) fclose(f);
}

}  // namespace

void Start(const std::wstring& path) {
    g_stop.store(false);
    g_thread = std::thread(WriterLoop, path);
}

void Stop() {
    g_stop.store(true);
    { std::lock_guard<std::mutex> lk(g_m); }
    g_cv.notify_all();
    if (g_thread.joinable()) g_thread.join();
}

void Write(const std::wstring& line) {
    g_queue.Push(line);
    { std::lock_guard<std::mutex> lk(g_m); }
    g_cv.notify_one();
}

}  // namespace ui_log
}  // namespace linkhelm
