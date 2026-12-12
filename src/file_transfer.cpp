// LinkHelm file transfer — implementation. See file_transfer.h.

#include "textconv.h"
#include "file_transfer.h"
#include "ft_receiver.h"
#include "cancel_io.h"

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

bool SendLine(SOCKET s,const std::string& line) {
    std::string d=line+"\n";
    return cancel_io::Transfer(s,d.data(),static_cast<int>(d.size()),true,
        cancel_io::Clock::now()+std::chrono::seconds(60),cancel_io::current).ok();
}
std::string RecvLine(SOCKET s,int timeout_sec=60) {
    std::string out;
    const auto deadline=cancel_io::Clock::now()+std::chrono::seconds(timeout_sec);
    while(out.size()<=8192){
        char c=0;
        auto r=cancel_io::Transfer(s,&c,1,false,deadline,cancel_io::current);
        if(!r.ok())return {};
        if(c=='\n')return out;
        if(c!='\r')out+=c;
    }
    return {};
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

// v0.8.1: length-independent comparison time for the credential checks.
bool FtCredEqual(const std::string& a, const std::string& b) {
    const size_t n = a.size() < b.size() ? b.size() : a.size();
    unsigned diff = static_cast<unsigned>(a.size() ^ b.size());
    for (size_t i = 0; i < n; ++i) {
        const unsigned char ca = i < a.size() ? (unsigned char)a[i] : 0;
        const unsigned char cb = i < b.size() ? (unsigned char)b[i] : 0;
        diff |= static_cast<unsigned>(ca ^ cb);
    }
    return diff == 0;
}

bool SendAll(SOCKET s,const char* p,size_t len){
    if(len>0x7fffffff)return false;
    return cancel_io::Transfer(s,const_cast<char*>(p),static_cast<int>(len),true,
        cancel_io::Clock::now()+std::chrono::seconds(60),cancel_io::current).ok();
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
            if(cancel_io::current.Stopped())break;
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
    return cancel_io::current.Stopped()?std::string{}:hex;
}

bool FileTransfer::SendFile(const std::string& target_ip, int port,
                            const std::string& user, const std::string& pass,
                            const std::wstring& file_path, ProgressFn progress) {
    WSADATA wsa;
    if(WSAStartup(MAKEWORD(2, 2), &wsa)!=0)return false;
    struct WsaGuard{~WsaGuard(){WSACleanup();}} guard;
    if(cancel_io::current.Stopped())return false;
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
    if(digest.empty()||cancel_io::current.Stopped())return false;

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    inet_pton(AF_INET, target_ip.c_str(), &addr.sin_addr);
    if (s==INVALID_SOCKET||!cancel_io::Connect(s,(sockaddr*)&addr,sizeof(addr),
            cancel_io::Clock::now()+std::chrono::seconds(10),cancel_io::current)) {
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
        if (offset) {
            // v0.8.1: SetFilePointer truncates >2 GB offsets to LONG — use
            // the 64-bit API so large-file resumes seek to the right spot.
            LARGE_INTEGER off{};
            off.QuadPart = static_cast<LONGLONG>(offset);
            SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
        }
        std::string buf(chunk, '\0');
        unsigned long long sent = offset;
        bool io = true;
        while (sent < size) {
            if(cancel_io::current.Stopped()){io=false;break;}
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

void ReceiverServer::Start(){
    if(thread_||running_.exchange(true))return;
    WSADATA wsa{};
    if(WSAStartup(MAKEWORD(2,2),&wsa)!=0){running_.store(false);return;}
    thread_=new std::thread([this]{Loop();WSACleanup();});
}
void ReceiverServer::Stop(){
    running_.store(false);
    if(thread_){auto* t=static_cast<std::thread*>(thread_);if(t->joinable())t->join();delete t;thread_=nullptr;}
}
void ReceiverServer::ArmOneFile(){armed_.store(true);}
void ReceiverServer::Loop(){
    const cancel_io::Scope cancellation({&running_,nullptr});
    SOCKET ls=socket(AF_INET,SOCK_STREAM,0);
    if(ls==INVALID_SOCKET){running_.store(false);return;}
    int one=1;setsockopt(ls,SOL_SOCKET,SO_REUSEADDR,reinterpret_cast<const char*>(&one),sizeof(one));
    sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(kFtPort);
    if(bind_ip_.empty()||bind_ip_=="0.0.0.0")a.sin_addr.s_addr=INADDR_ANY;
    else inet_pton(AF_INET,bind_ip_.c_str(),&a.sin_addr);
    if(bind(ls,(sockaddr*)&a,sizeof(a))!=0||listen(ls,3)!=0||!cancel_io::SetNonblocking(ls,true)){
        if(log_)log_(L"[ft] receiver bind/listen failed");closesocket(ls);running_.store(false);return;
    }
    if(log_)log_(L"[ft] receiver listening (pairing always on)");
    while(running_.load()){
        auto r=cancel_io::Wait(ls,false,cancel_io::Deadline::max(),cancel_io::current);
        if(!r.ok())break;
        sockaddr_in ca{};int cl=sizeof(ca);
        SOCKET c=accept(ls,(sockaddr*)&ca,&cl);
        if(c==INVALID_SOCKET){if(cancel_io::Transient(WSAGetLastError()))continue;break;}
        if(!cancel_io::SetNonblocking(c,true)||!running_.load()){closesocket(c);continue;}
        ServeClient((void*)(intptr_t)c);
    }
    closesocket(ls);running_.store(false);
}

void ReceiverServer::ServeClient(void* client) {
    SOCKET s = (SOCKET)(intptr_t)client;
    bool served = false;
    // first line decides: PAIR / AUTH
    for (int round = 0; round < 4 && running_.load(); ++round) {
        std::string line = RecvLine(s, 20);
        if (line.empty()) break;
        if (line.rfind("PAIR ", 0) == 0) {
            // v0.8.1: pairing verifies the credentials too — the old comment
            // claimed "credentials checked by sender protocol", but the
            // receiver never checked anything and "PAIR x y" always paired.
            const std::string given =
                line.size() > 5 ? line.substr(5) : std::string();
            const size_t sp = given.find(' ');
            const std::string gu = sp == std::string::npos ? given : given.substr(0, sp);
            const std::string gp = sp == std::string::npos ? std::string() : given.substr(sp + 1);
            if (!FtCredEqual(gu, user_) || !FtCredEqual(gp, pass_)) {
                SendLine(s, "ERR auth");
                if (log_) log_(L"[ft] receiver rejected PAIR (bad credentials)");
                break;
            }
            SendLine(s, "PAIRED");
            if (log_) log_(L"[ft] peer paired");
            continue;
        }
        if (line.rfind("AUTH ", 0) == 0) {
            // v0.8.1: v0.8.0 replied OK to ANY "AUTH ..." line — an
            // unauthenticated arbitrary file drop on port 8765 for every
            // host that could reach the machine. Verify for real now.
            const std::string given =
                line.size() > 5 ? line.substr(5) : std::string();
            const size_t sp = given.find(' ');
            const std::string gu = sp == std::string::npos ? given : given.substr(0, sp);
            const std::string gp = sp == std::string::npos ? std::string() : given.substr(sp + 1);
            if (!FtCredEqual(gu, user_) || !FtCredEqual(gp, pass_)) {
                SendLine(s, "ERR auth");
                if (log_) log_(L"[ft] receiver rejected AUTH (bad credentials)");
                break;
            }
            SendLine(s, "OK");
            std::string offer = RecvLine(s, 30);
            if (offer.rfind("OFFER ", 0) != 0) break;
            // OFFER <b64name> <size> <sha>
            size_t p1 = offer.find(' ', 6);
            if(p1==std::string::npos)break;
            size_t p2 = offer.find(' ', p1 + 1);
            if(p2==std::string::npos)break;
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
                auto rr=cancel_io::Transfer(s,buf.data(),static_cast<int>(want),false,
                    cancel_io::Clock::now()+std::chrono::seconds(60),cancel_io::current,true);
                int n=rr.bytes;
                if(!rr.ok()||n<=0){iok=false;break;}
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
            if (!gotSha.empty() && !cancel_io::current.Stopped() && gotSha == sha) {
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
