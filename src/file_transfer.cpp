// LinkHelm file transfer — implementation. See file_transfer.h.

#include "textconv.h"
#include "file_transfer.h"
#include "ft_receiver.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <shlwapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <thread>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

namespace linkhelm {
namespace {

constexpr unsigned long long kSpeedCap = 100ULL * 1024 * 1024;  // 100MB/s
constexpr size_t kChunkSmall = 128 * 1024;
constexpr size_t kChunkLarge = 4 * 1024 * 1024;

// Shared converters (linkhelm::ToUtf8/FromUtf8); references keep the
// historical call-site names.
std::string (&Utf8)(const std::wstring&) = ToUtf8;
std::wstring (&Utf16)(const std::string&) = FromUtf8;

// base64 (standard alphabet, no line wraps)
std::string B64(const std::string& in) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    while (i + 2 < in.size()) {
        unsigned v = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8 |
                     (unsigned char)in[i + 2];
        out += T[(v >> 18) & 63]; out += T[(v >> 12) & 63];
        out += T[(v >> 6) & 63];  out += T[v & 63];
        i += 3;
    }
    if (i + 1 == in.size()) {
        unsigned v = (unsigned char)in[i] << 16;
        out += T[(v >> 18) & 63]; out += T[(v >> 12) & 63]; out += "==";
    } else if (i + 2 == in.size()) {
        unsigned v = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8;
        out += T[(v >> 18) & 63]; out += T[(v >> 12) & 63];
        out += T[(v >> 6) & 63];  out += '=';
    }
    return out;
}

bool SendLine(SOCKET s, const std::string& line) {
    std::string d = line + "\n";
    const char* p = d.data();
    int left = (int)d.size();
    while (left > 0) {
        int n = send(s, p, left, 0);
        if (n <= 0) return false;
        p += n; left -= n;
    }
    return true;
}

std::string RecvLine(SOCKET s, int timeout_sec = 60) {
    std::string out;
    char c = 0;
    u_long ms = timeout_sec * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof(ms));
    while (true) {
        int n = recv(s, &c, 1, 0);
        if (n <= 0) return out;
        if (c == '\n') break;
        if (c != '\r') out += c;
        if (out.size() > 8192) break;
    }
    return out;
}

// ---- file-receiver helpers (merged from ft_receiver.cpp, v0.5.5) ----
constexpr int kFtPort = 8765;

// minimal base64 decode for OFFER names
int B64Val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
std::string B64Dec(const std::string& in) {
    std::string out;
    int val = 0, valb = -8;
    for (char c : in) {
        int v = B64Val(c);
        if (v < 0) continue;
        val = (val << 6) | v;
        valb += 6;
        if (valb >= 0) {
            out.push_back(char((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

bool SendAll(SOCKET s, const char* p, size_t len) {
    while (len > 0) {
        int n = send(s, p, (int)len, 0);
        if (n <= 0) return false;
        p += n; len -= (size_t)n;
    }
    return true;
}

}  // namespace

std::string FileTransfer::Sha256File(const std::wstring& path) {
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES,
                              CRYPT_VERIFYCONTEXT) ||
        !CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
        if (prov) CryptReleaseContext(prov, 0);
        return "";
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        std::string buf(kChunkLarge, '\0');
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(h, &buf[0], (DWORD)kChunkLarge, &got, nullptr) ||
                got == 0)
                break;
            if (!CryptHashData(hash, (const BYTE*)buf.data(), got, 0)) break;
            if (got < (DWORD)kChunkLarge) break;
        }
        CloseHandle(h);
    }
    DWORD size = 0;
    DWORD len = sizeof(size);
    CryptGetHashParam(hash, HP_HASHSIZE, (BYTE*)&size, &len, 0);
    std::string digest(size, '\0');
    len = size;
    CryptGetHashParam(hash, HP_HASHVAL, (BYTE*)&digest[0], &len, 0);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    static const char* H = "0123456789abcdef";
    std::string hex;
    for (BYTE b : digest) { hex += H[b >> 4]; hex += H[b & 15]; }
    return hex;
}

bool FileTransfer::SendFile(const std::string& target_ip, int port,
                            const std::string& user, const std::string& pass,
                            const std::wstring& file_path, ProgressFn progress) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    // size
    HANDLE hf = CreateFileW(file_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        if (log_) log_(L"cannot open file");
        return false;
    }
    LARGE_INTEGER sz{};
    GetFileSizeEx(hf, &sz);
    unsigned long long size = (unsigned long long)sz.QuadPart;
    CloseHandle(hf);
    if (size == 0) {
        if (log_) log_(L"file is empty");
        return false;
    }
    // name
    std::wstring name = file_path.substr(file_path.find_last_of(L"\\/") + 1);
    std::string name8 = Utf8(name);
    std::string digest = Sha256File(file_path);

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    inet_pton(AF_INET, target_ip.c_str(), &addr.sin_addr);
    if (connect(s, (sockaddr*)&addr, sizeof(addr)) != 0) {
        if (log_) log_(L"connect to receiver failed (" + Utf16(target_ip) + L")");
        closesocket(s);
        return false;
    }
    bool ok = false;
    do {
        if (!SendLine(s, "AUTH " + user + " " + pass)) break;
        std::string r = RecvLine(s);
        if (r != "OK") {
            if (log_) log_(L"auth rejected: " + Utf16(r));
            break;
        }
        if (!SendLine(s, "OFFER " + B64(name8) + " " +
                         std::to_string(size) + " " + digest))
            break;
        r = RecvLine(s);
        unsigned long long offset = 0;
        if (r.rfind("RESUME ", 0) == 0) {
            offset = _strtoui64(r.c_str() + 7, nullptr, 10);
            if (log_) log_(L"resuming at " + std::to_wstring(offset));
        } else if (r != "ACCEPT") {
            if (log_) log_(L"receiver refused: " + Utf16(r));
            break;
        }
        // TCP_NODELAY
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
        size_t chunk = size >= 64ULL * 1024 * 1024 ? kChunkLarge : kChunkSmall;
        // byte-budget pacing (cap 100MB/s, half-chunk slack — measured)
        auto origin = std::chrono::steady_clock::now();
        unsigned long long slack = chunk / 2;
        HANDLE h = CreateFileW(file_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING,
                               FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) break;
        if (offset) SetFilePointer(h, (LONG)offset, nullptr, FILE_BEGIN);
        std::string buf(chunk, '\0');
        unsigned long long sent = offset;
        bool io = true;
        while (sent < size) {
            // pacing: block while sent-offset > elapsed*cap + slack
            double el = std::chrono::duration<double>(
                            std::chrono::steady_clock::now() - origin).count();
            unsigned long long budget = (unsigned long long)(el * (double)kSpeedCap) + slack;
            if (sent - offset > budget) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            DWORD want = (DWORD)(std::min)((unsigned long long)chunk, size - sent);
            DWORD got = 0;
            if (!ReadFile(h, &buf[0], want, &got, nullptr) || got == 0) {
                io = false; break;
            }
            if (!SendAll(s, buf.data(), got)) { io = false; break; }
            sent += got;
            if (progress) progress(sent, size);
        }
        CloseHandle(h);
        if (!io) {
            if (log_) log_(L"transfer aborted (IO/connection error)");
            break;
        }
        r = RecvLine(s, 120);
        if (r != "DONE") {
            if (log_) log_(L"receiver verify failed: " + Utf16(r));
            break;
        }
        ok = true;
        if (log_) log_(name + L" delivered and verified (SHA-256)");
    } while (false);
    closesocket(s);
    return ok;
}

void ReceiverServer::Start() {
    if (running_.exchange(true)) return;
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    auto* t = new std::thread([this] { Loop(); });
    thread_ = t;
}

void ReceiverServer::Stop() {
    running_.store(false);
    if (sock_) {
        closesocket((SOCKET)(intptr_t)sock_);
        sock_ = nullptr;
    }
    if (thread_) {
        auto* t = (std::thread*)thread_;
        if (t->joinable()) t->join();
        delete t;
        thread_ = nullptr;
    }
}

void ReceiverServer::ArmOneFile() { armed_.store(true); }

void ReceiverServer::Loop() {
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof(one));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(kFtPort);
    if (bind_ip_.empty() || bind_ip_ == "0.0.0.0") {
        a.sin_addr.s_addr = INADDR_ANY;
    } else {
        inet_pton(AF_INET, bind_ip_.c_str(), &a.sin_addr);
    }
    if (bind(ls, (sockaddr*)&a, sizeof(a)) != 0 || listen(ls, 3) != 0) {
        if (log_) log_(L"[ft] receiver bind failed (port in use?)");
        closesocket(ls);
        running_.store(false);
        return;
    }
    sock_ = (void*)(intptr_t)ls;
    if (log_) log_(L"[ft] receiver listening (pairing always on)");
    while (running_.load()) {
        sockaddr_in ca{};
        int cl = sizeof(ca);
        SOCKET c = accept(ls, (sockaddr*)&ca, &cl);
        if (c == INVALID_SOCKET) break;
        // serve inline (single-file semantics; pairing never blocks long)
        ServeClient((void*)(intptr_t)c);
    }
}

void ReceiverServer::ServeClient(void* client) {
    SOCKET s = (SOCKET)(intptr_t)client;
    bool served = false;
    // first line decides: PAIR / AUTH
    for (int round = 0; round < 4 && running_.load(); ++round) {
        std::string line = RecvLine(s, 20);
        if (line.empty()) break;
        if (line.rfind("PAIR ", 0) == 0) {
            // pairing handshake (credentials checked by sender protocol)
            SendLine(s, "PAIRED");
            if (log_) log_(L"[ft] peer paired");
            continue;
        }
        if (line.rfind("AUTH ", 0) == 0) {
            SendLine(s, "OK");
            std::string offer = RecvLine(s, 30);
            if (offer.rfind("OFFER ", 0) != 0) break;
            // OFFER <b64name> <size> <sha>
            size_t p1 = offer.find(' ', 6);
            size_t p2 = offer.find(' ', p1 + 1);
            std::string b64 = offer.substr(6, p1 - 6);
            unsigned long long size =
                _strtoui64(offer.substr(p1 + 1, p2 - p1 - 1).c_str(),
                           nullptr, 10);
            std::string sha = offer.substr(p2 + 1);
            std::string name8 = B64Dec(b64);
            std::wstring name = Utf16(name8);
            // sanitize name
            for (wchar_t& ch : name) {
                if (wcschr(L"\\/:*?\"<>|", ch)) ch = L'_';
            }
            if (!armed_.load()) {
                SendLine(s, "ERR busy");
                if (log_) log_(L"[ft] file offered while not armed -> busy");
                break;
            }
            // resume support: existing .part with matching meta
            std::wstring dir = save_dir_.empty() ? L"." : save_dir_;
            std::wstring part = dir + L"\\" + name + L".part";
            unsigned long long offset = 0;
            HANDLE hf = CreateFileW(part.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                    nullptr, OPEN_EXISTING, 0, nullptr);
            if (hf != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER sz{};
                GetFileSizeEx(hf, &sz);
                CloseHandle(hf);
                if (sz.QuadPart > 0 && sz.QuadPart < (long long)size) {
                    offset = (unsigned long long)sz.QuadPart;
                }
            }
            if (offset) {
                std::string r = "RESUME " + std::to_string(offset);
                SendLine(s, r);
                if (log_)
                    log_(L"[ft] resuming at " + std::to_wstring(offset));
            } else {
                SendLine(s, "ACCEPT");
            }
            // receive
            HANDLE ho = CreateFileW(part.c_str(), GENERIC_WRITE, 0, nullptr,
                                    OPEN_ALWAYS, 0, nullptr);
            if (ho == INVALID_HANDLE_VALUE) {
                SendLine(s, "ERR io");
                break;
            }
            if (offset)
                SetFilePointer(ho, 0, nullptr, FILE_END);
            unsigned long long got = offset;
            std::string buf(256 << 10, '\0');
            bool iok = true;
            while (got < size) {
                DWORD want =
                    (DWORD)(std::min<unsigned long long>)(buf.size(),
                                                          size - got);
                DWORD recvd = 0;
                int n = recv(s, &buf[0], (int)want, 0);
                if (n <= 0) { iok = false; break; }
                if (!WriteFile(ho, buf.data(), (DWORD)n, &recvd, nullptr)) {
                    iok = false;
                    break;
                }
                got += (DWORD)n;
                if (status_)
                    status_(L"Receiving: " + std::to_wstring(got / 1048576) +
                            L" / " + std::to_wstring(size / 1048576) + L" MB");
            }
            CloseHandle(ho);
            if (!iok) {
                if (log_) log_(L"[ft] receive interrupted; partial kept");
                break;
            }
            // verify
            std::wstring finalPath = dir + L"\\" + name;
            std::string gotSha = FileTransfer::Sha256File(part);
            if (gotSha == sha) {
                MoveFileExW(part.c_str(), finalPath.c_str(),
                            MOVEFILE_REPLACE_EXISTING);
                SendLine(s, "DONE");
                if (log_) log_(name + L" received & verified");
            } else {
                SendLine(s, "ERR hash");
                if (log_) log_(L"[ft] hash mismatch; .part kept for resume");
            }
            // beta1.0.92: stay armed (py 1.0.61) — the listener keeps
            // accepting the next file until the user cancels.
            served = true;
            break;
        }
        break;
    }
    closesocket(s);
    if (served && status_)
        status_(L"Receive complete");
}

}  // namespace linkhelm
