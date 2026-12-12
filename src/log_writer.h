// v1.0.0: file log writer, extracted from app_main.cpp (one shell module).
// Reviewer W06 fixes: a condition variable wakes the writer (no 100 ms
// polling), and the 8 MiB rotation is enforced at WRITE time, not only
// when the file is opened.
#pragma once

#include <string>

namespace linkhelm {
namespace ui_log {

// Starts the writer thread. `path` is opened in append mode, rotated
// (truncated) when it already exceeds kMaxBytes.
void Start(const std::wstring& path);
// Flushes and stops; idempotent, safe after a failed Start.
void Stop();
// Thread-safe, non-blocking: enqueues one line (bounded, drops oldest).
void Write(const std::wstring& line);

}  // namespace ui_log
}  // namespace linkhelm
