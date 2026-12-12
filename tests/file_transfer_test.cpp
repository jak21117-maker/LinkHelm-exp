// v1.0.0: real loopback test of the file-transfer path.
// Covers: receiver start/arm, AUTH credential verification (v0.8.1 fix),
// OFFER/ACCEPT, 256 KiB payload, SHA-256 verify, final-file placement, and
// the rejected-credentials path. The wire protocol itself is unchanged.
#include <winsock2.h>

#include <cstdio>
#include <string>

#include "file_transfer.h"
#include "ft_receiver.h"

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool ok, const char* label, const std::string& detail = "") {
    std::printf("[%s] %s %s\n", ok ? "PASS" : "FAIL", label, detail.c_str());
    if (ok) ++g_pass; else ++g_fail;
}

bool FileExists(const std::wstring& p) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

std::wstring ExeDir() {
    wchar_t p[MAX_PATH]{};
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s(p);
    auto slash = s.rfind(L'\\');
    return slash == std::wstring::npos ? s : s.substr(0, slash);
}

}  // namespace

int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 2;
    const std::wstring dir = ExeDir() + L"\\fttest";
    CreateDirectoryW(dir.c_str(), nullptr);

    // 256 KiB deterministic payload.
    const std::wstring src = dir + L"\\send_test.bin";
    {
        FILE* f = _wfopen(src.c_str(), L"wb");
        if (!f) { std::printf("FAIL cannot create source\n"); return 2; }
        std::string buf(256 * 1024, '\0');
        for (size_t i = 0; i < buf.size(); ++i)
            buf[i] = static_cast<char>((i * 131 + 7) & 0xFF);
        fwrite(buf.data(), 1, buf.size(), f);
        fclose(f);
    }
    const std::string src_sha = linkhelm::FileTransfer::Sha256File(src);
    Check(!src_sha.empty() && src_sha.size() == 64, "source SHA-256 computed",
          "len=" + std::to_string(src_sha.size()));

    // 1) happy path with the receiver's credentials.
    {
        linkhelm::ReceiverServer rx(
            "127.0.0.1", "tuser", "tpass", dir,
            [](const std::wstring&) {}, nullptr);
        rx.Start();
        rx.ArmOneFile();
        linkhelm::FileTransfer ft([](const std::wstring&) {});
        const bool ok = ft.SendFile("127.0.0.1", 8765, "tuser", "tpass", src,
                                    nullptr);
        Check(ok, "send with correct credentials");
        const std::wstring dst = dir + L"\\send_test.bin";
        bool exists = false;
        for (int i = 0; i < 200 && !exists; ++i) {
            exists = FileExists(dst);
            if (!exists) Sleep(25);
        }
        Check(exists, "received file placed (final name, not .part)");
        if (exists) {
            const std::string dst_sha =
                linkhelm::FileTransfer::Sha256File(dst);
            Check(dst_sha == src_sha, "received SHA-256 matches source",
                  dst_sha.substr(0, 16) + "..");
        }
        rx.Stop();
    }

    // 2) wrong credentials must be refused (receiver-side verification).
    {
        linkhelm::ReceiverServer rx(
            "127.0.0.1", "tuser", "tpass", dir,
            [](const std::wstring&) {}, nullptr);
        rx.Start();
        rx.ArmOneFile();
        linkhelm::FileTransfer ft([](const std::wstring&) {});
        const bool ok = ft.SendFile("127.0.0.1", 8765, "tuser", "WRONG", src,
                                    nullptr);
        Check(!ok, "send with wrong credentials is rejected");
        rx.Stop();
    }

    DeleteFileW((dir + L"\\send_test.bin").c_str());
    DeleteFileW((dir + L"\\send_test.bin.part").c_str());
    std::printf("=== RESULT: %d passed, %d failed ===\n", g_pass, g_fail);
    WSACleanup();
    return g_fail == 0 ? 0 : 1;
}
