#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <commdlg.h>
#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <deque>
#include <fstream>
#include <map>
#include <memory>
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "textconv.h"
#include "file_transfer.h"
#include "ft_receiver.h"
#include "net_control.h"
#include "tray.h"
#include "exp_engine.h"

// One version constant for the window title and the About dialog.
#define LH_VERSION_W L"v0.6.7"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr int kWidth = 620;
constexpr int kHeight = 860;

enum class Ctl : int {
    // LinkHelm-exp: the store-boost controls (SubEdit..HostsFixBtn) are
    // deleted; LogBox keeps a stable id on the connect page.
    LogBox = 111,
    // beta1.0.85: connection page + transfer page (pure C++ shell)
    TabConn = 200, TabShare,
    PhoneIp, PhonePort, PhoneUser, PhonePass,
    ConnBtn, DiscBtn, ConnStatus,
    FtTarget, FtBrowse, FtSend, FtProgress, FtPairIp, FtPairBtn,
    UdpBtn, IcsBtn, SettingsBtn, AboutBtn, PassEye,
    FtDirBtn, FtRecvBtn, FtCancelBtn,
    TglAutostart = 30, TglAutoconnect = 31,
    IcsModeWifi, IcsModeEth, IcsEthCombo, IcsInfoLabel, IcsStartBtn, IcsStopBtn,
};

struct App {
    HWND hwnd = nullptr;
    HINSTANCE inst = nullptr;
    linkhelm::Tray* tray = nullptr;
    // LinkHelm-exp: WinDivert + SOCKS5 data plane (no virtual adapter)
    std::unique_ptr<linkhelm::ExpEngine> exp;

    HWND log_box = nullptr;
    // tabs & pages (LinkHelm-exp: Connect / Share-Transfer only)
    HWND tab_conn = nullptr, tab_share = nullptr;
    HWND page_conn = nullptr, page_share = nullptr;
    // connection page
    HWND phone_ip = nullptr, phone_port = nullptr, phone_user = nullptr,
        phone_pass = nullptr;
    HWND conn_btn = nullptr, disc_btn = nullptr, conn_status = nullptr;
    // transfer page
    HWND ft_target = nullptr, ft_browse = nullptr, ft_send = nullptr,
        ft_progress = nullptr, ft_pair_ip = nullptr, ft_pair_btn = nullptr;
    HWND ft_file = nullptr;
    HWND udp_btn = nullptr, ics_btn = nullptr;
    HWND settings_btn = nullptr, about_btn = nullptr;
    HWND ics_wifi = nullptr, ics_eth = nullptr, ics_eth_combo = nullptr;
    HWND ics_info = nullptr, ics_start = nullptr, ics_stop = nullptr;
    HWND ics_ssid = nullptr, ics_pass = nullptr;
    std::wstring pending_ssid, pending_pass;
    linkhelm::ReceiverServer* ft_rx = nullptr;
    std::wstring recv_dir;
    HWND pass_eye = nullptr;
    HWND ft_dir_label = nullptr, ft_dir_btn = nullptr;
    HWND ft_recv_btn = nullptr, ft_cancel_btn = nullptr, ft_local = nullptr;
    std::wstring ics_state;

    std::wstring workdir;   // log file lives next to the exe
    std::atomic<bool> ft_busy{false};
    // beta1.0.95: ICS start/stop double-click guard (racing PS scripts)
    std::atomic<bool> ics_busy{false};
    // LinkHelm-exp: connect double-click guard (engine start is not reentrant)
    std::atomic<bool> conn_busy{false};

    std::atomic<bool> abort_reconnect{false};
    std::atomic<bool> reconnect_busy{false};
    std::atomic<int>  connect_fail_streak{0};
    std::atomic<bool> quitting{false};
};

App g_app;

// beta1.0.85 i18n: default English (settings can switch to Chinese; applies
// to window titles and the main labels after a restart).
bool g_lang_zh = false;

constexpr COLORREF kBg = RGB(16, 24, 39);        // #101827
constexpr COLORREF kCard = RGB(27, 38, 56);      // #1B2638
constexpr COLORREF kText = RGB(240, 245, 252);   // #F0F5FC
constexpr COLORREF kMuted = RGB(169, 183, 201);  // #A9B7C9
constexpr COLORREF kAccent = RGB(0, 103, 192);   // #0067C0
constexpr COLORREF kAccentHover = RGB(0, 90, 171);  // #005AAB
constexpr COLORREF kBorder = RGB(52, 67, 89);    // #344359 card border
HBRUSH g_brBg = nullptr, g_brCard = nullptr;
const wchar_t* TR(const wchar_t* en, const wchar_t* zh) {
    return g_lang_zh ? zh : en;
}

// Shared converters live in exp_engine.cpp (linkhelm::ToUtf8/FromUtf8);
// these references keep the historical call-site names.
std::wstring (&Utf16)(const std::string&) = linkhelm::FromUtf8;
std::string (&Utf8)(const std::wstring&) = linkhelm::ToUtf8;

std::wstring GetText(HWND h) {
    int len = GetWindowTextLengthW(h);
    std::wstring out((size_t)len + 1, L'\0');
    GetWindowTextW(h, out.data(), len + 1);
    out.resize((size_t)len);
    return out;
}

// posted message, so workers never wait on the UI thread.
static std::mutex g_log_mtx;
static std::deque<std::wstring> g_log_q;
static FILE* g_log_file = nullptr;   // beta1.0.98: accel\linkhelm.log

// UTF-8 file sink: support can read exactly what the UI showed, and a
// crash mid-worker leaves the last step on disk instead of in a vanished
// window. Opened lazily on the first line, flushed every write.
static void LogToFileLocked(const std::wstring& line) {
    if (!g_log_file) {
        if (g_app.workdir.empty()) return;
        std::wstring p = g_app.workdir + L"\\linkhelm.log";
        g_log_file = _wfopen(p.c_str(), L"wb");
        if (!g_log_file) return;
    }
    std::string u = Utf8(line);
    fwrite(u.data(), 1, u.size(), g_log_file);
    fputc('\n', g_log_file);
    fflush(g_log_file);
}

void Log(const std::wstring& line) {
    {
        std::lock_guard<std::mutex> lk(g_log_mtx);
        g_log_q.push_back(line);
        LogToFileLocked(line);
    }
    if (g_app.hwnd && IsWindow(g_app.hwnd))
        PostMessageW(g_app.hwnd, WM_APP + 13, 0, 0);
}

// Runs on the UI thread only (WM_APP+13): drains the queue into the box.
void DrainLogQueue() {
    std::deque<std::wstring> batch;
    {
        std::lock_guard<std::mutex> lk(g_log_mtx);
        batch.swap(g_log_q);
    }
    if (batch.empty()) return;
    if (!g_app.log_box || !IsWindow(g_app.log_box)) return;
    for (const auto& line : batch) {
        int count = (int)SendMessageW(g_app.log_box, LB_GETCOUNT, 0, 0);
        while (count >= 400) {
            SendMessageW(g_app.log_box, LB_DELETESTRING, 0, 0);
            --count;
        }
        SendMessageW(g_app.log_box, LB_ADDSTRING, 0, (LPARAM)line.c_str());
    }
    int n = (int)SendMessageW(g_app.log_box, LB_GETCOUNT, 0, 0);
    if (n > 0) SendMessageW(g_app.log_box, LB_SETTOPINDEX, n - 1, 0);
}

// never crash the app (field: "太容易崩").
void UiText(HWND h, const wchar_t* s) {
    if (h && IsWindow(h)) SetWindowTextW(h, s);
}
void UiEnable(HWND h, BOOL on) {
    if (h && IsWindow(h)) EnableWindow(h, on);
}


// beta0.3.1: engine runtime LOGS are English-only, but the engine's state
// callback paints the UI status label. Keep that label bilingual so a Chinese
static std::wstring LocalizeStatus(const std::wstring& m) {
    if (!g_lang_zh) return m;
    struct Pair { const wchar_t* en; const wchar_t* zh; };
    static const Pair kMap[] = {
        {L"Loading WinDivert...",                    L"加载 WinDivert…"},
        {L"Checking phone SOCKS5 auth...",          L"检测手机 SOCKS5 认证…"},
        {L"Verifying phone egress (G0)...",         L"验证手机出口连通（G0）…"},
        {L"Opening WinDivert capture...",           L"打开 WinDivert 捕获…"},
        {L"connected (transparent proxy running, no virtual adapter)",
                                                    L"已连接（透明代理运行中 · 无虚拟网卡）"},
        {L"disconnecting...",                       L"断开中…"},
        {L"not connected",                          L"未连接"},
        {L"starting",                               L"启动中"},
        {L"running",                                L"运行中"},
        {L"stopped",                                L"已停止"},
    };
    for (const auto& p : kMap) if (m == p.en) return p.zh;
    if (m.find(L"FAULTED: ") == 0)
        return L"故障：" + m.substr(9) + L"（请断开后重连）";
    return m;
}

static void MarkAccent(HWND h);   // defined with the owner-draw section below

// Fonts are cached by (pixel height, weight) — several labels share each
// face, and WM_DESTROY releases the whole cache.
static std::map<std::pair<int, int>, HFONT> g_font_cache;
static HFONT CachedFont(int height, int weight) {
    HFONT& f = g_font_cache[{height, weight}];
    if (!f)
        f = CreateFontW(height, 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET,
                        0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                        L"Segoe UI");
    return f;
}
static void ReleaseUiFonts() {
    for (auto& kv : g_font_cache)
        if (kv.second) DeleteObject(kv.second);
    g_font_cache.clear();
}

HWND MakeLabel(HWND parent, const wchar_t* text, int x, int y, int w, int h) {
    HWND label = CreateWindowW(L"STATIC", text, WS_VISIBLE | WS_CHILD, x, y,
                               w, h, parent, nullptr, g_app.inst, nullptr);
    // beta1.0.87: bigger, less cramped (user feedback)
    SendMessageW(label, WM_SETFONT, (WPARAM)CachedFont(17, FW_NORMAL), TRUE);
    return label;
}

// Bigger/bold static text (page headers, card titles, badges).
HWND MakeTitle(HWND parent, const wchar_t* text, int x, int y, int w, int h,
               int px, int weight) {
    HWND c = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE, x, y, w, h,
                           parent, nullptr, g_app.inst, nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)CachedFont(px, weight), TRUE);
    return c;
}

// Single-line EDIT boilerplate: WS_VISIBLE | WS_CHILD plus per-control extras.
HWND MakeEdit(HWND parent, const wchar_t* text, int x, int y, int w, int h,
              int id = 0, DWORD extra = ES_AUTOHSCROLL) {
    return CreateWindowW(L"EDIT", text, WS_VISIBLE | WS_CHILD | extra,
                         x, y, w, h, parent, (HMENU)(INT_PTR)id, g_app.inst,
                         nullptr);
}

// BUTTON boilerplate: full style list is passed through (radio WS_GROUP,
// owner-draw, WS_DISABLED variants stay explicit); accent marking optional.
HWND MakeBtn(HWND parent, const wchar_t* text, DWORD style, int x, int y,
             int w, int h, int id, bool accent = false) {
    HWND b = CreateWindowW(L"BUTTON", text, style, x, y, w, h, parent,
                           (HMENU)(INT_PTR)id, g_app.inst, nullptr);
    if (accent) MarkAccent(b);
    return b;
}


// ============ beta1.0.86: CTk-style dark widgets (owner-draw) ============
constexpr COLORREF kInput = RGB(32, 45, 64);     // #202D40 input bg
constexpr COLORREF kBtnFill = RGB(42, 59, 81);   // #2A3B51 secondary
HBRUSH g_brInput = nullptr;

static bool IsAccentBtn(HWND h) { return GetPropW(h, L"lhAccent") != nullptr; }
static void MarkAccent(HWND h) { SetPropW(h, L"lhAccent", (HANDLE)1); }

// card rects per page (registered at build; painted in WM_PAINT)
struct CardRc { HWND page; RECT rc; };
static std::vector<CardRc> g_cards;
static void AddCard(HWND page, int x, int y, int w, int h) {
    CardRc c;
    c.page = page;
    c.rc = {x, y, x + w, y + h};
    g_cards.push_back(c);
}
static void PaintCards(HWND h) {
    HDC dc = GetDC(h);
    for (auto& c : g_cards) {
        if (c.page != h) continue;
        HRGN rg = CreateRoundRectRgn(c.rc.left, c.rc.top, c.rc.right + 1,
                                     c.rc.bottom + 1, 10, 10);
        // Only repaint those four corner squares -- filling the WHOLE card
        const int rad = 10;
        RECT corners[4] = {
            {c.rc.left, c.rc.top, c.rc.left + rad, c.rc.top + rad},
            {c.rc.right - rad, c.rc.top, c.rc.right, c.rc.top + rad},
            {c.rc.left, c.rc.bottom - rad, c.rc.left + rad, c.rc.bottom},
            {c.rc.right - rad, c.rc.bottom - rad, c.rc.right, c.rc.bottom},
        };
        for (const RECT& q : corners) FillRect(dc, &q, g_brBg);
        HBRUSH br = CreateSolidBrush(kCard);
        FillRgn(dc, rg, br);
        DeleteObject(br);
        HBRUSH hb = CreateSolidBrush(kBorder);
        FrameRgn(dc, rg, hb, 1, 1);
        DeleteObject(hb);
        DeleteObject(rg);
    }
    ReleaseDC(h, dc);
}

// one painter for owner-draw buttons / radio pills / checkboxes / combo items
static bool DrawDarkCtl(DRAWITEMSTRUCT* d) {
    if (!d) return false;
    HDC dc = d->hDC;
    RECT r = d->rcItem;
    if (d->CtlType == ODT_COMBOBOX) {
        if (d->itemID == (UINT)-1) return true;
        wchar_t txt[180];
        int n = (int)SendMessageW(d->hwndItem, CB_GETLBTEXT, d->itemID,
                                  (LPARAM)txt);
        bool sel = (d->itemState & ODS_SELECTED) != 0;
        HBRUSH br = CreateSolidBrush(sel ? kAccent : kInput);
        FillRect(dc, &r, br);
        DeleteObject(br);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT tr = r;
        tr.left += 10;
        DrawTextW(dc, txt, n, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE |
                                     DT_END_ELLIPSIS);
        return true;
    }
    if (d->CtlType != ODT_BUTTON) return false;
    // beta1.1.3: same corner-bracket fix for owner-draw buttons. Windows
    // erases the button rect (white) first; our rounded fill covered only
    {
        HWND par = GetParent(d->hwndItem);
        bool onPage = (par == g_app.page_conn || par == g_app.page_share);
        HBRUSH bg = CreateSolidBrush(onPage ? kCard : kBg);
        const int rad = 12;
        RECT corners[4] = {
            {r.left, r.top, r.left + rad, r.top + rad},
            {r.right - rad, r.top, r.right, r.top + rad},
            {r.left, r.bottom - rad, r.left + rad, r.bottom},
            {r.right - rad, r.bottom - rad, r.right, r.bottom},
        };
        for (const RECT& q : corners) FillRect(dc, &q, bg);
        DeleteObject(bg);
    }
    wchar_t txt[80];
    GetWindowTextW(d->hwndItem, txt, 80);
    LONG st = GetWindowLongW(d->hwndItem, GWL_STYLE);
    bool radio = (st & BS_AUTORADIOBUTTON) != 0;
    bool check = (st & BS_AUTOCHECKBOX) != 0;
    bool dis = (d->itemState & ODS_DISABLED) != 0;
    bool chk = (d->itemState & ODS_CHECKED) != 0;
    bool prs = (d->itemState & ODS_SELECTED) != 0;
    bool acc = IsAccentBtn(d->hwndItem);
    SetBkMode(dc, TRANSPARENT);

    if (radio || check) {
        // pill / checkbox on the page background
        if (radio) {
            int rad = 12;
            HBRUSH br = CreateSolidBrush(chk ? kAccent : kBtnFill);
            HRGN rg = CreateRoundRectRgn(r.left, r.top, r.right + 1,
                                         r.bottom + 1, rad, rad);
            FillRgn(dc, rg, br);
            DeleteObject(rg);
            DeleteObject(br);
            // dot
            int cy = (r.top + r.bottom) / 2, dd = 8;
            HBRUSH wb = CreateSolidBrush(
                chk ? RGB(255, 255, 255) : kMuted);
            HGDIOBJ ob = SelectObject(dc, wb);
            HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
            Ellipse(dc, 14, cy - dd / 2, 14 + dd, cy + dd / 2);
            SelectObject(dc, op);
            SelectObject(dc, ob);
            DeleteObject(wb);
        } else {
            // beta1.0.91: CTk-style TOGGLE SWITCH (pill + sliding knob)
            int cy = (r.top + r.bottom) / 2;
            RECT trk{r.left + 4, cy - 9, r.left + 40, cy + 9};
            HBRUSH trkBr = CreateSolidBrush(chk ? kAccent : RGB(70, 70, 78));
            HRGN pill = CreateRoundRectRgn(trk.left, trk.top, trk.right + 1,
                                           trk.bottom + 1, 18, 18);
            FillRgn(dc, pill, trkBr);
            DeleteObject(trkBr);
            DeleteObject(pill);
            // knob
            int kd = 14;
            int kx = chk ? trk.right - kd - 2 : trk.left + 2;
            HBRUSH kb = CreateSolidBrush(RGB(255, 255, 255));
            HGDIOBJ ok = SelectObject(dc, kb);
            HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
            Ellipse(dc, kx, cy - kd / 2, kx + kd, cy + kd / 2);
            SelectObject(dc, op);
            SelectObject(dc, ok);
            DeleteObject(kb);
        }
        SetTextColor(dc, dis ? kMuted : kText);
        RECT tr = r;
        tr.left = radio || check ? 30 : r.left;
        DrawTextW(dc, txt, -1, &tr,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        return true;
    }
    // eye toggle: draw accent-tinted so the state is visible
    if (GetPropW(d->hwndItem, L"lhEye")) {
        LONG pst = GetWindowLongW(g_app.phone_pass, GWL_STYLE);
        bool hidden = (pst & ES_PASSWORD) != 0;
        COLORREF ef = hidden ? kBtnFill : kAccent;
        HBRUSH eb = CreateSolidBrush(ef);
        HRGN erg = CreateRoundRectRgn(r.left, r.top, r.right + 1,
                                      r.bottom + 1, 8, 8);
        FillRgn(dc, erg, eb);
        DeleteObject(erg);
        DeleteObject(eb);
        SetTextColor(dc, RGB(255, 255, 255));
        DrawTextW(dc, txt, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return true;
    }
    // standard rounded button
    bool focus = (d->itemState & ODS_FOCUS) != 0;
    COLORREF fill = acc ? (prs ? kAccentHover : (focus ? kAccentHover : kAccent))
                        : (prs ? RGB(52, 67, 89)
                               : (focus ? RGB(52, 72, 99) : kBtnFill));
    HBRUSH br = CreateSolidBrush(fill);
    HRGN rg = CreateRoundRectRgn(r.left, r.top, r.right + 1, r.bottom + 1,
                                 8, 8);
    FillRgn(dc, rg, br);
    DeleteObject(rg);
    DeleteObject(br);
    // beta1.0.95: disabled = obviously darker fill + muted italic text so
    // users can SEE which actions are spent (original-app behaviour).
    if (dis) {
        HBRUSH db = CreateSolidBrush(RGB(28, 38, 54));  // clearly darker
        FillRgn(dc, rg, db);
        DeleteObject(db);
        SetTextColor(dc, RGB(110, 122, 138));
        // italic to differentiate from enabled
        HFONT df = CreateFontW(16, 0, 0, 0, FW_NORMAL, TRUE, 0, 0,
                               DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY,
                               DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
        HGDIOBJ of2 = SelectObject(dc, df);
        DrawTextW(dc, txt, -1, &r,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(dc, of2);
        DeleteObject(df);
        DeleteObject(rg);
        return true;
    }
    SetTextColor(dc, RGB(255, 255, 255));
    DrawTextW(dc, txt, -1, &r,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    return true;
}

// pages are the DIRECT parent of every field -> color/draw messages land HERE
static void PaintCards(HWND h);

static LRESULT CALLBACK PageProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(h, &ps);
            PaintCards(h);
            EndPaint(h, &ps);
            return 0;
        }
        case WM_ERASEBKGND: {
            RECT rc;
            GetClientRect(h, &rc);
            FillRect((HDC)w, &rc, g_brBg);
            return TRUE;
        }
        case WM_COMMAND:
            SendMessageW(GetParent(h), WM_COMMAND, w, l);
            return 0;
        case WM_CTLCOLORBTN: {
            // plain radios/checkboxes: transparent-ish dark fill
            HDC dc = (HDC)w;
            SetTextColor(dc, kText);
            SetBkColor(dc, kBg);
            return (LRESULT)g_brBg;
        }
        case WM_CTLCOLORSTATIC: {
            HDC dc = (HDC)w;
            SetTextColor(dc, kText);
            SetBkColor(dc, kBg);
            return (LRESULT)g_brBg;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC dc = (HDC)w;
            SetTextColor(dc, RGB(255, 255, 255));
            SetBkColor(dc, kInput);
            return (LRESULT)g_brInput;
        }
        case WM_DRAWITEM:
            if (DrawDarkCtl((DRAWITEMSTRUCT*)l)) return TRUE;
            break;
        case WM_MEASUREITEM: {
            MEASUREITEMSTRUCT* mi = (MEASUREITEMSTRUCT*)l;
            if (mi->CtlType == ODT_COMBOBOX) {
                mi->itemHeight = 20;
                return TRUE;
            }
            break;
        }
    }
    return DefWindowProcW(h, m, w, l);
}

std::wstring RunPowerShell(const std::wstring& script, DWORD timeoutMs = 15000);

// Hotspot tag extraction, shared by the prefill thread and the start worker.
// First match, trailing CR/space trimmed — byte-identical to the previous
// inline lambdas (8 inputs x 5 tags verified offline).
std::wstring TagValue(const std::wstring& rep, const wchar_t* tag) {
    const auto pos = rep.find(tag);
    if (pos == std::wstring::npos) return {};
    const auto start = pos + wcslen(tag);
    const auto end = rep.find(L'\n', start);
    auto v = rep.substr(start, end == std::wstring::npos ? end : end - start);
    while (!v.empty() && (v.back() == L'\r' || v.back() == L' '))
        v.pop_back();
    return v;
}

// WinRT hotspot manager prefix shared by every tethering probe (profile
// lookup + manager creation); each call appends its own body.
const wchar_t* kPsManager =
    L"$p=[Windows.Networking.Connectivity.NetworkInformation,"
    L"Windows.Networking.Connectivity,ContentType=WindowsRuntime]"
    L"::GetInternetConnectionProfile();\n"
    L"if($p){$m=[Windows.Networking.NetworkOperators."
    L"NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,"
    L"ContentType=WindowsRuntime]::CreateFromConnectionProfile($p);\n";
std::wstring PsStateProbe(bool sleep_first) {
    return (sleep_first ? L"Start-Sleep -Seconds 2;" : L"") +
        std::wstring(kPsManager) +
        L"Write-Output ('STATE:'+$m.TetheringOperationalState.ToString())}\n";
}

void BuildUi(HWND hwnd) {
    // ---- tab strip (pages mirror the py app: 连接 / 共享传输 / 加速) ----
    g_app.tab_conn = MakeBtn(hwnd, TR(L"Connect", L"连接"),
        WS_VISIBLE | WS_CHILD | BS_AUTORADIOBUTTON | BS_OWNERDRAW | WS_GROUP,
        12, 8, 92, 26, (int)Ctl::TabConn);
    g_app.tab_share = MakeBtn(hwnd, TR(L"Share/Transfer", L"共享传输"),
        WS_VISIBLE | WS_CHILD | BS_AUTORADIOBUTTON | BS_OWNERDRAW,
        112, 8, 150, 26, (int)Ctl::TabShare);
    // LinkHelm-exp: Store Boost tab deleted (pages: Connect / Share-Transfer)
    SendMessageW(g_app.tab_conn, BM_SETCHECK, BST_CHECKED, 0);
    g_app.settings_btn = MakeBtn(hwnd, TR(L"Settings", L"设置"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        kWidth - 104, 8, 88, 26, (int)Ctl::SettingsBtn);
    g_app.about_btn = MakeBtn(hwnd, TR(L"About", L"声明"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        kWidth - 204, 8, 92, 26, (int)Ctl::AboutBtn);

    // ---- page containers ----
    g_app.page_conn = CreateWindowW(L"LhPage", L"",
        WS_CHILD | WS_VISIBLE, 0, 40, kWidth, kHeight - 40, hwnd, nullptr,
        g_app.inst, nullptr);
    // beta1.0.9 ROOT FIX: the share page must NOT be visible at build —
    // stacked pages made every page look broken.
    g_app.page_share = CreateWindowW(L"LhPage", L"",
        WS_CHILD, 0, 40, kWidth, kHeight - 40, hwnd, nullptr,
        g_app.inst, nullptr);

    // page header (py style: big bold title + client badge)
    HWND pc = g_app.page_conn;
    MakeTitle(pc, TR(L"Connect & Share", L"连接与共享"),
              16, 6, 300, 30, 24, FW_BOLD);
    MakeTitle(pc, L"WINDOWS CLIENT", 470, 10, 120, 20, 13, FW_BOLD);
    int y = 76;  // beta1.0.89: below the 24pt header + badge (was 44 -> stacking)
    // card background painted by PageProc (no child window -> cannot
    // intercept clicks or cover the controls - the 1.0.87 dead-button fix)
    AddCard(pc, 12, y, kWidth - 40, 150);
    MakeTitle(pc, TR(L"01  INBOUND", L"01  入站连接"),
              26, y + 10, 200, 18, 15, FW_BOLD);
    y += 34;
    MakeLabel(pc, TR(L"Phone IP", L"手机IP"), 26, y + 4, 62, 20);
    g_app.phone_ip = MakeEdit(pc, L"192.168.49.1", 96, y, 140, 24);
    MakeLabel(pc, TR(L"Port", L"端口"), 246, y + 4, 40, 20);
    g_app.phone_port = MakeEdit(pc, L"8080", 292, y, 60, 24);
    g_app.udp_btn = MakeBtn(pc, TR(L"Check UDP", L"检测UDP"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        460, y - 1, 110, 26, (int)Ctl::UdpBtn);
    int row2 = y + 32;
    MakeLabel(pc, TR(L"User", L"账号"), 26, row2 + 4, 62, 20);
    g_app.phone_user = MakeEdit(pc, L"linkhelm01", 96, row2, 140, 24);
    MakeLabel(pc, TR(L"Password", L"密码"), 246, row2 + 4, 62, 20);
    g_app.phone_pass = MakeEdit(pc, L"k7h2m9x4qa", 312, row2, 140, 24, 0,
                                ES_AUTOHSCROLL | ES_PASSWORD);
    g_app.pass_eye = MakeBtn(pc, L"\U0001F441",
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        460, row2 - 3, 46, 28, (int)Ctl::PassEye);
    SetPropW(g_app.pass_eye, L"lhEye", (HANDLE)1);
    y = row2 + 36;
    g_app.conn_btn = MakeBtn(pc, TR(L"Connect", L"一键连接"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        26, y, 270, 32, (int)Ctl::ConnBtn, true);
    g_app.disc_btn = MakeBtn(pc, TR(L"Disconnect", L"断开"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        306, y, 270, 32, (int)Ctl::DiscBtn);
    UiEnable(g_app.disc_btn, FALSE);
    y += 44;

    // ===== 02 SHARING (ICS card) =====
    AddCard(pc, 12, y, kWidth - 40, 148);
    MakeTitle(pc, TR(L"02  OUTBOUND", L"02  出站分发"),
              26, y + 10, 200, 18, 15, FW_BOLD);
    y += 34;
    // (the radio state machine cannot round-trip through owner-draw — clicks
    // never stuck). Plain radios + dark WM_CTLCOLOR keep the theme; the pill
    g_app.ics_wifi = MakeBtn(pc, TR(L"Wi-Fi Hotspot", L"Wi-Fi 热点"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_AUTORADIOBUTTON | WS_GROUP,
        26, y, 140, 24, (int)Ctl::IcsModeWifi);
    g_app.ics_eth = MakeBtn(pc, TR(L"Ethernet", L"以太网"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_AUTORADIOBUTTON,
        174, y, 100, 24, (int)Ctl::IcsModeEth);
    g_app.ics_eth_combo = CreateWindowW(L"COMBOBOX", L"",
        WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED |
            CBS_HASSTRINGS | WS_VSCROLL, 282, y, 274, 200, pc,
        (HMENU)(INT_PTR)Ctl::IcsEthCombo, g_app.inst, nullptr);
    SendMessageW(g_app.ics_wifi, BM_SETCHECK, BST_CHECKED, 0);
    y += 30;
    // hotspot credentials line: prefilled with the CURRENT system hotspot
    // config on open; refreshed again after Start Sharing.
    MakeLabel(pc, TR(L"SSID", L"热点名称"), 26, y + 4, 56, 20);
    g_app.ics_ssid = MakeEdit(pc, L"", 76, y, 150, 24, 0,
                              ES_AUTOHSCROLL | ES_READONLY);
    MakeLabel(pc, TR(L"passWord", L"热点密码"), 236, y + 4, 70, 20);
    g_app.ics_pass = MakeEdit(pc, L"", 296, y, 150, 24, 0,
                              ES_AUTOHSCROLL | ES_READONLY);

    // beta1.0.91: ASYNC hotspot SSID/pass prefill — the sync version froze
    // WM_CREATE for up to 15s (UI looked dead, fields empty on quick looks).
    std::thread([] {
        std::wstring rep = RunPowerShell(
            L"$ErrorActionPreference='SilentlyContinue'\n" +
            std::wstring(kPsManager) +
            L"$c=$m.GetCurrentAccessPointConfiguration()\n"
            L"Write-Output ('SSID:'+$c.Ssid)\n"
            L"Write-Output ('PASS:'+$c.Passphrase)}\n");
        std::wstring ssid0 = TagValue(rep, L"SSID:");
        std::wstring pass0 = TagValue(rep, L"PASS:");
        if (g_app.ics_ssid && !ssid0.empty())
            UiText(g_app.ics_ssid, ssid0.c_str());
        if (g_app.ics_pass && !pass0.empty())
            UiText(g_app.ics_pass, pass0.c_str());
        if (!ssid0.empty()) Log(L"[ics] hotspot: " + ssid0);
    }).detach();
    y += 30;
    g_app.ics_info = MakeLabel(pc, TR(L"Sharing off", L"未开启共享"), 26, y,
                               400, 20);
    y += 26;
    g_app.ics_start = MakeBtn(pc, TR(L"Start Sharing", L"开始共享"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        26, y, 270, 30, (int)Ctl::IcsStartBtn, true);
    g_app.ics_stop = MakeBtn(pc, TR(L"Stop Sharing", L"停止共享"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW | WS_DISABLED,
        306, y, 270, 30, (int)Ctl::IcsStopBtn);
    y += 40;

    g_app.conn_status = MakeLabel(pc, TR(L"Status: not connected", L"状态：未连接"),
                                  16, y, 540, 20);
    y += 24;
    g_app.log_box = CreateWindowW(L"LISTBOX", L"",
        WS_VISIBLE | WS_CHILD | WS_VSCROLL | LBS_NOTIFY |
            LBS_NOINTEGRALHEIGHT,
        16, y, 568, 250, pc, (HMENU)(INT_PTR)Ctl::LogBox, g_app.inst,
        nullptr);

    // ===== Transfer page (py 1.0.84 layout) =====
    HWND ps = g_app.page_share;
    int ty = 10;
    MakeLabel(ps, TR(L"File Transfer", L"文件传输"), 16, ty, 200, 24);
    ty += 30;
    // local address (what the peer should pair TO) - live detection
    MakeLabel(ps, TR(L"This device (enter on the peer):",
                     L"本机地址（填到对方）："), 16, ty, 300, 20);
    g_app.ft_local = MakeLabel(ps, L"...", 320, ty, 260, 20);
    {
        char ip[64] = "";
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in t{};
        t.sin_family = AF_INET;
        t.sin_port = htons(53);
        inet_pton(AF_INET, "192.168.49.1", &t.sin_addr);
        if (connect(s, (sockaddr*)&t, sizeof(t)) == 0) {
            sockaddr_in me{};
            int ml = sizeof(me);
            getsockname(s, (sockaddr*)&me, &ml);
            inet_ntop(AF_INET, &me.sin_addr, ip, sizeof(ip));
        }
        closesocket(s);
        std::wstring txt = Utf16(ip) + L":8765";
        UiText(g_app.ft_local, txt.c_str());
    }
    ty += 28;
    MakeLabel(ps, TR(L"Peer IP", L"对方IP"), 16, ty + 4, 70, 20);
    g_app.ft_pair_ip = MakeEdit(ps, L"192.168.49.1", 96, ty, 160, 24,
                                (int)Ctl::FtPairIp);
    g_app.ft_pair_btn = MakeBtn(ps, TR(L"Pair", L"配对"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        270, ty - 1, 80, 26, (int)Ctl::FtPairBtn);
    MakeLabel(ps, TR(L"(both ends tap Pair)", L"（两端都要配对）"),
              360, ty + 4, 220, 20);
    ty += 32;
    // save-to row
    g_app.ft_dir_label = MakeLabel(ps, TR(L"Save to: not set", L"保存到：未设置"),
                                   16, ty, 420, 20);
    g_app.ft_dir_btn = MakeBtn(ps, TR(L"Folder...", L"目录…"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        450, ty - 3, 100, 26, (int)Ctl::FtDirBtn);
    ty += 32;
    g_app.ft_file = MakeEdit(ps, L"", 96, ty, 330, 24);
    MakeLabel(ps, TR(L"File", L"文件"), 16, ty + 4, 60, 20);
    g_app.ft_browse = MakeBtn(ps, TR(L"Browse", L"选择文件"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        434, ty - 1, 116, 26, (int)Ctl::FtBrowse);
    ty += 34;
    g_app.ft_send = MakeBtn(ps, TR(L"Send a file to the peer", L"发送文件到对方"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        16, ty, 200, 32, (int)Ctl::FtSend, true);
    g_app.ft_recv_btn = MakeBtn(ps, TR(L"Receive from the peer", L"从对方接收文件"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        224, ty, 200, 32, (int)Ctl::FtRecvBtn, true);
    g_app.ft_cancel_btn = MakeBtn(ps, TR(L"Cancel", L"取消"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        432, ty, 120, 32, (int)Ctl::FtCancelBtn);
    ty += 40;
    g_app.ft_progress = MakeLabel(ps, TR(L"Idle", L"空闲"), 16, ty, 540, 20);
    ty += 26;
    // helper card visuals
    AddCard(ps, 8, 6, kWidth - 40, y - 12);

    ShowWindow(g_app.page_conn, SW_SHOW);
}

void SwitchPage(int which) {  // 0=conn 1=share
    ShowWindow(g_app.page_conn, which == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_app.page_share, which == 1 ? SW_SHOW : SW_HIDE);
}

// ---- ICS share start/stop (02 panel; C++ orchestrates, WinRT tethering
// script + C++ ics module execute) ----

std::wstring RunPowerShell(const std::wstring& script, DWORD timeoutMs) {
    // Runs via a temp .ps1 so (1) quoting layers cannot nest under each
    // other (a real "script error" source), and (2) the temp file name is a
    // GUID that is never printed, so the UI cannot report it as a failure.
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring file = std::wstring(tmp) + L"lh_run_" +
        std::to_wstring(GetCurrentProcessId()) + L"_" +
        std::to_wstring(GetTickCount64()) + L".ps1";
    FILE* f = _wfopen(file.c_str(), L"wb");
    if (!f) return L"";
    fwrite("\xEF\xBB\xBF", 1, 3, f);  // UTF-8 BOM
    std::string body = linkhelm::ToUtf8(script);
    fwrite(body.c_str(), 1, body.size(), f);
    fclose(f);

    std::string out;
    bool ok = linkhelm::RunChild(
        L"powershell.exe -NoProfile -NonInteractive "
        L"-ExecutionPolicy Bypass -File \"" + file + L"\"",
        true, timeoutMs, &out);
    // The temp script must die even when the spawn itself failed.
    DeleteFileW(file.c_str());
    if (!ok) return L"";
    int wn = MultiByteToWideChar(CP_ACP, 0, out.c_str(), -1, nullptr, 0);
    std::wstring ws((size_t)(wn ? wn - 1 : 0), L'\0');
    if (wn) MultiByteToWideChar(CP_ACP, 0, out.c_str(), -1, &ws[0], wn);
    return ws;
}

std::string RunIcsModule(const std::wstring& args, std::wstring* error) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring d(self);
    auto slash = d.rfind(L'\\');
    if (slash != std::wstring::npos) d = d.substr(0, slash);
    std::wstring exe = d + L"\\engine\\linkhelm_ics.exe";
    std::string out;
    if (!linkhelm::RunChild(L"\"" + exe + L"\" " + args, false, 15000,
                            &out)) {
        if (error) *error = L"C++ ICS 模块未能启动";
        return "";
    }
    return out;
}

void WorkerIcsStart() {
    bool wifi = SendMessageW(g_app.ics_wifi, BM_GETCHECK, 0, 0) == BST_CHECKED;
    Log(wifi ? L"[ics] Wi-Fi hotspot mode: starting system hotspot..."
             : L"[ics] Ethernet mode: enumerating physical adapters...");
    std::wstring outGuid;
    std::wstring ssid, pass;

    if (wifi) {
        std::wstring rep = RunPowerShell(
            L"$ErrorActionPreference='Stop';\n"
            L"function Find-TetheringAdapter {\n"
            L"  $cands = @(Get-NetAdapter -IncludeHidden | Where-Object {\n"
            L"    $_.Status -eq 'Up' -and\n"
            L"    $_.InterfaceDescription -like '*Microsoft Wi-Fi Direct Virtual Adapter*' })\n"
            L"  if ($cands.Count -gt 1) {\n"
            L"    $preferred = @($cands | Where-Object { $_.InterfaceDescription -like '*#2' })\n"
            L"    if ($preferred.Count -ge 1) { return @($preferred[0]) } }\n"
            L"  if ($cands.Count -eq 1) { return $cands }\n"
            L"  $ipEntries = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |\n"
            L"    Where-Object { $_.IPAddress -like '192.168.137.*' } |\n"
            L"    Sort-Object { $_.IPAddress -eq '192.168.137.1' } -Descending)\n"
            L"  foreach ($entry in $ipEntries) {\n"
            L"    $byIp = @(Get-NetAdapter -IncludeHidden | Where-Object {\n"
            L"      $_.Status -eq 'Up' -and $_.InterfaceIndex -eq $entry.InterfaceIndex -and\n"
            L"      $_.InterfaceDescription -notlike '*WAN Miniport*' })\n"
            L"    if ($byIp.Count -eq 1) { return $byIp } }\n"
            L"  return @() }\n"
            L"$started=$false; $manager=$null; $profile=$null\n"
            L"try {\n"
            L"  $profile=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()\n"
            L"  if (-not $profile) { Write-Output 'ERR Windows has no internet connection profile. Connect first, then retry.'; exit }\n"
            L"  $manager=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($profile)\n"
            L"  if (-not $manager) { Write-Output 'ERR Windows Mobile Hotspot unavailable. Use Ethernet.'; exit }\n"
            L"  if ($manager.TetheringOperationalState.ToString() -ne 'On') {\n"
            L"    $manager.StartTetheringAsync() | Out-Null; $started=$true\n"
            L"    for ($i=0; $i -lt 30 -and $manager.TetheringOperationalState.ToString() -ne 'On'; $i++) { Start-Sleep -Milliseconds 500 } }\n"
            L"  if ($manager.TetheringOperationalState.ToString() -ne 'On') { Write-Output 'ERR hotspot did not start'; exit }\n"
            L"  $adapters=@()\n"
            L"  for ($i=0; $i -lt 5; $i++) {\n"
            L"    $adapters = @(Find-TetheringAdapter)\n"
            L"    if ($adapters.Count -eq 1) { break }; Start-Sleep -Seconds 2 }\n"
            L"  if ($adapters.Count -ne 1) { Write-Output 'ERR could not identify hotspot adapter (cloned NIC). Sharing skipped; system NAT carries it.'; exit }\n"
            L"  $config = $manager.GetCurrentAccessPointConfiguration()\n"
            L"  Write-Output ('GUID:'+$adapters[0].InterfaceGuid.ToString())\n"
            L"  Write-Output ('SSID:'+[string]$config.Ssid)\n"
        L"  Write-Output ('PASS:'+[string]$config.Passphrase)\n"
        L"} catch {\n"
        L"  if ($started -and $manager) { try { $manager.StopTetheringAsync() | Out-Null } catch {} }\n"
        L"  Write-Output ('ERR '+$_.Exception.Message) }\n",
            45000);
        size_t pe = rep.find(L"ERR");
        if (pe != std::wstring::npos) {
            // on a cloned NIC — do NOT trust the error text for the UI state.
            std::wstring probe = RunPowerShell(PsStateProbe(false));
            bool hotspotOn = probe.find(L"STATE:On") != std::wstring::npos;
            if (hotspotOn) {
                Log(L"[ics] hotspot ON — sharing layer skipped (cloned NIC), "
                    L"system NAT carries it");
                UiText(g_app.ics_info, TR(L"Sharing on (system NAT, cloned NIC)",
                       L"共享已开启（系统NAT，克隆网卡）"));
                UiEnable(g_app.ics_start, FALSE);
                UiEnable(g_app.ics_stop, TRUE);
            } else {
                Log(L"[ics] " + rep.substr(pe, 220));
                UiText(g_app.ics_info, TR(L"Hotspot start failed — see log",
                       L"热点启动失败——详见日志"));
            }
            g_app.ics_busy.store(false); return;
        }
        outGuid = TagValue(rep, L"GUID:");
        ssid = TagValue(rep, L"SSID:");
        pass = TagValue(rep, L"PASS:");
        if (outGuid.empty()) {
            Log(L"[ics] hotspot start failed: " + rep.substr(0, 200));
            g_app.ics_busy.store(false); return;
        }
        Log(L"[ics] hotspot started SSID=" + ssid);
        if (g_app.ics_ssid) UiText(g_app.ics_ssid, ssid.c_str());
        if (g_app.ics_pass) UiText(g_app.ics_pass, pass.c_str());
    } else {
        int sel = (int)SendMessageW(g_app.ics_eth_combo, CB_GETCURSEL, 0, 0);
        if (sel < 0) {
            Log(L"[ics] select an Ethernet adapter first");
            UiText(g_app.ics_info, TR(L"Pick an adapter in the list first",
                   L"请先在下拉列表选择适配器"));
            g_app.ics_busy.store(false); return;
        }
        wchar_t guid[128]{};
        SendMessageW(g_app.ics_eth_combo, CB_GETLBTEXT, sel, (LPARAM)guid);
        std::wstring g(guid);
        auto sp = g.find(L'|');
        if (sp != std::wstring::npos) outGuid = g.substr(0, sp);
        else outGuid = g;
    }
    // normalize: upper-case, strip braces/spaces
    for (auto& c : outGuid) c = towupper(c);
    while (!outGuid.empty() && outGuid.front() == L'{') outGuid.erase(0, 1);
    while (!outGuid.empty() && (outGuid.front() == L' ')) outGuid.erase(0, 1);
    auto cbr = outGuid.find(L'}');
    if (cbr != std::wstring::npos) outGuid.erase(cbr, 1);

    std::string out8 = RunIcsModule(L"ENABLE " + outGuid, nullptr);
    std::wstring out = Utf16(out8);
    if (out8.find("\"error\"") != std::string::npos) {
        Log(L"[ics] sharing enable failed: " + out.substr(0, 300));
        // beta1.0.95: the hotspot itself is on (script got this far) — probe
        // and reflect reality instead of leaving a stale "off" display.
        std::wstring probe2 = RunPowerShell(PsStateProbe(false));
        if (probe2.find(L"STATE:On") != std::wstring::npos) {
            UiText(g_app.ics_info, TR(L"Sharing on (system NAT, cloned NIC)",
                   L"共享已开启（系统NAT，克隆网卡）"));
            UiEnable(g_app.ics_start, FALSE);
            UiEnable(g_app.ics_stop, TRUE);
        }
        g_app.ics_busy.store(false); return;
    }
    bool skipped = out8.find("ics_skipped") != std::string::npos;
    g_app.ics_state = L"{\"owned\":true,\"source_guid\":\"\",\"output_guid\":\"" +
                      outGuid + L"\",\"previous\":[]}";
    if (skipped) {
        Log(L"[ics] adapter not in sharing list (cloned NIC); system NAT carries it");
        UiText(g_app.ics_info, (std::wstring(TR(L"Sharing on (system NAT) ",
                                        L"共享已开启（系统 NAT）")) + ssid)
                           .c_str());
    } else {
        Log(L"[ics] sharing enabled (LinkHelm-IwIP -> output adapter)");
        UiText(g_app.ics_info, (std::wstring(TR(L"Sharing on ", L"共享已开启 ")) +
                        (ssid.empty() ? TR(L"Ethernet", L"以太网") : ssid))
                           .c_str());
    }
    UiEnable(g_app.ics_start, FALSE);
    UiEnable(g_app.ics_stop, TRUE);
    g_app.ics_busy.store(false);
}

void WorkerIcsStop() {
    if (!g_app.ics_state.empty()) {
        RunIcsModule(L"DISABLE " + g_app.ics_state, nullptr);
        g_app.ics_state.clear();
    }
    RunPowerShell(std::wstring(kPsManager) +
        L"if($m.TetheringOperationalState.ToString() -eq 'On')"
        L"{$m.StopTetheringAsync()|Out-Null}}",
        45000);
    // beta1.0.95: StopTetheringAsync is async — give it a moment, then
    // verify; only show "off" when the system REALLY turned it off.
    {
        std::wstring probe3 = RunPowerShell(PsStateProbe(true), 20000);
        if (probe3.find(L"STATE:On") != std::wstring::npos) {
            Log(L"[ics] stop: hotspot still on (async) — will settle shortly");
            UiText(g_app.ics_info, TR(L"Stopping… (tap Stop again if it stays on)",
                   L"停止中…（若仍开启请再点一次）"));
            g_app.ics_busy.store(false); return;
        }
    }
    Log(L"[ics] sharing stopped and restored");
    UiText(g_app.ics_info, TR(L"Sharing off", L"未开启共享"));
    if (g_app.ics_ssid) UiText(g_app.ics_ssid, L"");
    if (g_app.ics_pass) UiText(g_app.ics_pass, L"");
    UiEnable(g_app.ics_start, TRUE);
    UiEnable(g_app.ics_stop, FALSE);
    g_app.ics_busy.store(false);
}

void RefreshEthList() {
    SendMessageW(g_app.ics_eth_combo, CB_RESETCONTENT, 0, 0);
    // beta1.0.95: also default-select the first entry so Start Sharing
    // works immediately after choosing Ethernet.

    std::string out = RunIcsModule(L"LIST_ETHERNET", nullptr);
    // parse [{"guid":"..","name":".."}] minimal
    size_t pos = 0;
    while ((pos = out.find("\"guid\":\"", pos)) != std::string::npos) {
        size_t s = pos + 8;
        size_t e = out.find('"', s);
        std::string guid = out.substr(s, e - s);
        size_t np = out.find("\"name\":\"", e);
        std::string name;
        if (np != std::string::npos) {
            size_t ns = np + 8;
            size_t ne = out.find('"', ns);
            name = out.substr(ns, ne - ns);
        }
        std::wstring line = Utf16(guid) + L" | " + Utf16(name);
        SendMessageW(g_app.ics_eth_combo, CB_ADDSTRING, 0, (LPARAM)line.c_str());
        pos = e;
    }
    if (SendMessageW(g_app.ics_eth_combo, CB_GETCOUNT, 0, 0) > 0)
        SendMessageW(g_app.ics_eth_combo, CB_SETCURSEL, 0, 0);
}

// Reconnect governor: manual reconnects are serialized below; nothing in
// here touches WLAN state.

// beta1.1.2: every access to g_app.exp goes through this lock. A retry loop
// and a user Disconnect used to race over the same unique_ptr -> crash.
static std::mutex g_exp_mtx;

static std::wstring AutoConnectFilePath() {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring p(self);
    auto sp = p.rfind(L'\\');
    if (sp != std::wstring::npos) p = p.substr(0, sp);
    return p + L"\\autoconnect.txt";
}

// The Settings toggle defaults to ON; only an explicit "off" file disables
// automatic reconnect. (Before 1.1.2 this file was written but never read.)
static bool AutoReconnectEnabled() {
    FILE* f = _wfopen(AutoConnectFilePath().c_str(), L"r");
    if (!f) return true;
    wchar_t buf[16]{};
    fgetws(buf, 16, f);
    fclose(f);
    return wcsstr(buf, L"off") == nullptr;
}

static linkhelm::ExpConfig ReadConnConfig() {
    linkhelm::ExpConfig cfg;
    cfg.phone_ip = GetText(g_app.phone_ip);
    cfg.phone_port = _wtoi(GetText(g_app.phone_port).c_str());
    cfg.socks_user = GetText(g_app.phone_user);
    cfg.socks_pass = GetText(g_app.phone_pass);
    return cfg;
}

static void StopEngineSafe() {
    std::lock_guard<std::mutex> lk(g_exp_mtx);
    if (g_app.exp) {
        g_app.exp->Stop();
        g_app.exp.reset();
    }
}

// One connection attempt. Never called on the UI thread.
static bool TryConnectOnce(const linkhelm::ExpConfig& cfg,
                           std::wstring* err) {
    std::lock_guard<std::mutex> lk(g_exp_mtx);
    if (g_app.exp) {                 // a previous attempt / dropped link
        g_app.exp->Stop();
        g_app.exp.reset();
    }
    g_app.exp = std::make_unique<linkhelm::ExpEngine>(
        [](const std::wstring& m) { Log(m); },
        [](const std::wstring& m) {
            if (m == L"PHONE_LOST_AUTO_DISCONNECT") {
                if (g_app.hwnd && IsWindow(g_app.hwnd))
                    PostMessageW(g_app.hwnd, WM_APP + 16, 0, 0);
                return;
            }
            if (g_app.conn_status)
                UiText(g_app.conn_status, LocalizeStatus(m).c_str());
            // link loss -> ask the UI thread to start a governed reconnect
            if (!g_app.abort_reconnect.load() && !g_app.quitting.load() &&
                AutoReconnectEnabled() && g_app.hwnd && IsWindow(g_app.hwnd) &&
                (m.find(L"engine exited unexpectedly") != std::wstring::npos ||
                 m.find(L"link flap") != std::wstring::npos))
                PostMessageW(g_app.hwnd, WM_APP + 14, 0, 0);
        });
    return g_app.exp->Start(cfg, err);
}

static void ConnectWithRetry(linkhelm::ExpConfig cfg) {
    if (g_app.reconnect_busy.exchange(true)) return;
    g_app.abort_reconnect.store(false);
    if (cfg.phone_ip.empty() || cfg.phone_port <= 0) {
        Log(L"[connect] enter the phone IP and port");
        UiEnable(g_app.conn_btn, TRUE);
        UiEnable(g_app.disc_btn, FALSE);
        UiText(g_app.conn_status,
               TR(L"Status: not connected", L"状态：未连接"));
        // The button handler already set conn_busy; every exit path of this
        // worker must settle it or Connect stays permanently "busy".
        g_app.conn_busy.store(false);
        g_app.reconnect_busy.store(false);
        return;
    }
    for (int streak = 1;; ++streak) {
        if (g_app.abort_reconnect.load() || g_app.quitting.load()) {
            Log(L"[reconnect] stopped (user disconnect / shutdown)");
            break;
        }
        std::wstring err;
        bool ok = TryConnectOnce(cfg, &err);
        if (ok && (g_app.abort_reconnect.load() || g_app.quitting.load())) {
            // user hit Disconnect while the attempt was in flight: do not
            // publish "connected", just tear it straight back down.
            StopEngineSafe();
            Log(L"[reconnect] stopped (user disconnect / shutdown)");
            break;
        }
        if (ok) {
            g_app.connect_fail_streak.store(0);
            Log(L"[exp] connected (WinDivert + SOCKS5, no virtual adapter)");
            UiText(g_app.conn_status,
                   TR(L"Status: connected", L"状态：已连接"));
            UiEnable(g_app.conn_btn, FALSE);
            UiEnable(g_app.disc_btn, TRUE);
            break;
        }
        g_app.connect_fail_streak.store(streak);
        Log(L"[exp] connect failed: " + err);
        StopEngineSafe();
        if (streak >= 10) {
            Log(L"[reconnect] 10 consecutive failures - auto disconnect, no more retries");
            UiEnable(g_app.conn_btn, TRUE);
            UiEnable(g_app.disc_btn, FALSE);
            UiText(g_app.conn_status,
                   TR(L"Status: not connected (auto-disconnect after 10 failures)",
                      L"状态：未连接（连续失败 10 次，已自动断开）"));
            g_app.conn_busy.store(false);   // same exit-path rule as above
            break;
        }
        Log(L"[reconnect] attempt " + std::to_wstring(streak) +
            L"/10 failed, retrying in 2s...");
        // beta1.1.3: 3s -> 2s; interruptible 25ms slices so Disconnect/Quit
        // is instant. 10 failures still take ~20s, gentle on the hotspot.
        for (int i = 0; i < 80 && !g_app.abort_reconnect.load() &&
                 !g_app.quitting.load(); ++i)
            Sleep(25);
    }
    if (g_app.abort_reconnect.load() || g_app.quitting.load())
        StopEngineSafe();
    g_app.reconnect_busy.store(false);
}

// Quitting must not run Stop() on the GUI thread: the background teardown
// posts WM_APP+15 (=> DestroyWindow => PostQuitMessage) when done, so the
// message pump stays alive until every worker has exited.
static void RequestQuit() {
    if (g_app.quitting.exchange(true)) return;
    g_app.abort_reconnect.store(true);
    if (g_app.tray) g_app.tray->Remove();
    if (g_app.hwnd && IsWindow(g_app.hwnd)) ShowWindow(g_app.hwnd, SW_HIDE);
    Log(L"[quit] cleaning up network...");
    std::thread([] {
        StopEngineSafe();
        if (g_app.hwnd && IsWindow(g_app.hwnd))
            PostMessageW(g_app.hwnd, WM_APP + 15, 0, 0);
    }).detach();
}

void WorkerDisconnect() {
    g_app.abort_reconnect.store(true);
    g_app.connect_fail_streak.store(0);
    // wait for an in-flight retry loop to release the manager (it checks the
    // abort flag every 25ms), then clean up under the same lock
    for (int i = 0; i < 1200 && g_app.reconnect_busy.load(); ++i) Sleep(25);
    StopEngineSafe();
    Log(L"[exp] disconnected, capture closed");
    UiEnable(g_app.conn_btn, TRUE);
    UiEnable(g_app.disc_btn, FALSE);
    g_app.conn_busy.store(false);
}

// ---- file transfer worker ----
void WorkerSendFile() {
    // (busy flag is pre-set by the button handler — double-click guard)
    std::wstring target = GetText(g_app.ft_pair_ip);
    std::wstring file = GetText(g_app.ft_file);
    if (target.empty() || file.empty()) {
        Log(L"[ft] enter the target IP and pick a file");
        g_app.ft_busy.store(false);
        return;
    }
    // beta1.0.87 (restored beta1.0.95 — do NOT remove): transfers ride the
    // DIRECT hotspot link, never the TUN. Add a host route to the peer via
    {
        std::string rout;
        if (linkhelm::RunChild(L"route print -4", true, 5000, &rout)) {
                // beta1.0.88: spacing-independent scan — line STARTS with
                // "0.0.0.0" and 2nd token is "0.0.0.0"; 3rd token = gateway.
                size_t ls = 0;
                std::string gw;
                while (ls < rout.size() && gw.empty()) {
                    size_t le = rout.find('\n', ls);
                    if (le == std::string::npos) le = rout.size();
                    size_t t = rout.find_first_not_of(" \t", ls);
                    if (t != std::string::npos && t < le &&
                        rout.compare(t, 7, "0.0.0.0") == 0 &&
                        rout.compare(t + 7, 1, " ") == 0) {
                        int tok = 0;
                        size_t q = t;
                        while (tok <= 2 && q < le) {
                            while (q < le && rout[q] == ' ') ++q;
                            size_t st = q;
                            while (q < le && rout[q] != ' ') ++q;
                            if (tok == 1 &&
                                rout.compare(st, 7, "0.0.0.0") != 0) break;
                            if (tok == 2) gw = rout.substr(st, q - st);
                            ++tok;
                        }
                    }
                    ls = le + 1;
                }
                bool ip = !gw.empty() && gw.find('.') != std::string::npos &&
                          gw.find_first_not_of("0123456789.") ==
                              std::string::npos;
                if (ip) {
                    std::wstring add = L"route add " + target +
                                       L" mask 255.255.255.255 " +
                                       Utf16(gw) + L" metric 1";
                    STARTUPINFOW s2{};
                    s2.cb = sizeof(s2);
                    s2.dwFlags = STARTF_USESHOWWINDOW;
                    s2.wShowWindow = SW_HIDE;
                    PROCESS_INFORMATION p2{};
                    CreateProcessW(nullptr, &add[0], nullptr, nullptr,
                                   FALSE, CREATE_NO_WINDOW, nullptr,
                                   nullptr, &s2, &p2);
                    if (p2.hProcess) {
                        WaitForSingleObject(p2.hProcess, 5000);
                        CloseHandle(p2.hThread);
                        CloseHandle(p2.hProcess);
                    }
                    Log(L"[ft] peer pinned to the direct link via " +
                        Utf16(gw));
                } else {
                    Log(L"[ft] default gateway not found; sending as-is");
                }
        }
    }
    linkhelm::FileTransfer ft([](const std::wstring& m) { Log(L"[ft] " + m); });
    auto progress = [](unsigned long long sent, unsigned long long total) {
        static unsigned long long lastPost = 0;
        if (sent - lastPost >= 1024 * 1024 || sent == total) {
            lastPost = sent;
            wchar_t buf[128];
            swprintf(buf, 127, L"Progress: %.1f / %.1f MB",
                     sent / 1048576.0, total / 1048576.0);
            if (g_app.ft_progress) UiText(g_app.ft_progress, buf);
        }
    };
    std::string ip8 = Utf8(target);
    std::wstring uw = GetText(g_app.phone_user);
    std::wstring pw = GetText(g_app.phone_pass);
    if (uw.empty()) uw = L"linkhelm01";
    if (pw.empty()) pw = L"k7h2m9x4qa";
    bool ok = ft.SendFile(ip8, 8765, Utf8(uw), Utf8(pw), file, progress);
    if (g_app.ft_progress)
        UiText(g_app.ft_progress, ok ? L"发送完成 ✓" : L"发送失败");
    g_app.ft_busy.store(false);   // re-arm the button
}

// settings window: dark bg, rounded cards, owner-draw children (radios
// write lang.txt; checkbox is informational; 9 = close)
LRESULT CALLBACK SettingsProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORSTATIC: {
            HDC dc = (HDC)w;
            SetTextColor(dc, kText);
            SetBkColor(dc, kBg);
            return (LRESULT)g_brBg;
        }
        case WM_APP + 30: {
            // init toggle states (registry -> autostart; autoconnect ON)
            struct ReflState { HWND autoChk; HWND reconChk; };
            ReflState* rs = (ReflState*)l;
            bool autoOn = false;
            HKEY k;
            if (RegOpenKeyExW(HKEY_CURRENT_USER,
                              L"Software\\Microsoft\\Windows"
                              L"\\CurrentVersion\\Run", 0,
                              KEY_READ, &k) == ERROR_SUCCESS) {
                if (RegQueryValueExW(k, L"LinkHelm", nullptr, nullptr,
                                     nullptr, nullptr) == ERROR_SUCCESS)
                    autoOn = true;
                RegCloseKey(k);
            }
            SetPropW(rs->autoChk, L"lhOn", (HANDLE)(autoOn ? 1 : 0));
            SetPropW(rs->reconChk, L"lhOn",
                     (HANDLE)(AutoReconnectEnabled() ? 1 : 0));
            InvalidateRect(rs->autoChk, nullptr, TRUE);
            InvalidateRect(rs->reconChk, nullptr, TRUE);
            return 0;
        }
        case WM_DRAWITEM: {
            DRAWITEMSTRUCT* d = (DRAWITEMSTRUCT*)l;
            if (d && d->CtlType == ODT_STATIC) {
                HANDLE st = GetPropW(d->hwndItem, L"lhOn");
                if (st != nullptr || d->itemID == 0) {
                    // toggle row: text + CTk switch, NO frame
                    bool on = st == (HANDLE)1;
                    RECT r = d->rcItem;
                    SetBkMode(d->hDC, TRANSPARENT);
                    SetTextColor(d->hDC, kText);
                    RECT tr2 = r;
                    tr2.right -= 60;
                    DrawTextW(d->hDC, L"", -1, &tr2, DT_LEFT | DT_VCENTER);
                    // window text for the label
                    wchar_t lab[96];
                    GetWindowTextW(d->hwndItem, lab, 96);
                    DrawTextW(d->hDC, lab, -1, &tr2,
                              DT_LEFT | DT_VCENTER | DT_SINGLELINE |
                                  DT_END_ELLIPSIS);
                    int cy = (r.top + r.bottom) / 2;
                    RECT trk{r.right - 52, cy - 10, r.right - 4, cy + 10};
                    HBRUSH trkBr = CreateSolidBrush(
                        on ? kAccent : RGB(70, 70, 78));
                    HRGN pill = CreateRoundRectRgn(
                        trk.left, trk.top, trk.right + 1, trk.bottom + 1,
                        20, 20);
                    FillRgn(d->hDC, pill, trkBr);
                    DeleteObject(trkBr);
                    DeleteObject(pill);
                    int kd = 16;
                    int kx = on ? trk.right - kd - 2 : trk.left + 2;
                    HBRUSH kb = CreateSolidBrush(RGB(255, 255, 255));
                    HGDIOBJ ok2 = SelectObject(d->hDC, kb);
                    HGDIOBJ op2 = SelectObject(d->hDC,
                                               GetStockObject(NULL_PEN));
                    Ellipse(d->hDC, kx, cy - kd / 2, kx + kd, cy + kd / 2);
                    SelectObject(d->hDC, op2);
                    SelectObject(d->hDC, ok2);
                    DeleteObject(kb);
                    return TRUE;
                }
                // card background (no border stroke - user wants no frames)
                HRGN rg = CreateRoundRectRgn(d->rcItem.left, d->rcItem.top,
                                             d->rcItem.right + 1,
                                             d->rcItem.bottom + 1, 10, 10);
                HBRUSH br = CreateSolidBrush(kCard);
                FillRgn(d->hDC, rg, br);
                DeleteObject(br);
                DeleteObject(rg);
                return TRUE;
            }
            if (DrawDarkCtl(d)) return TRUE;
            break;
        }
        case WM_ERASEBKGND: {
            RECT rc;
            GetClientRect(h, &rc);
            FillRect((HDC)w, &rc, g_brBg);
            return TRUE;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(h, &ps);
            // beta1.0.91: flat settings page — only the base background,
            // no card boxes/borders (user: keep just the base color)
            EndPaint(h, &ps);
            return 0;
        }
        case WM_COMMAND: {
            HWND srcH = (HWND)l;
            wchar_t srcCls[16]{};
            if (srcH) GetClassNameW(srcH, srcCls, 15);
            bool isStaticToggle = srcH && wcscmp(srcCls, L"Static") == 0;
            if (isStaticToggle) {
                int id = LOWORD(w);
                HWND th = srcH;
                HANDLE cur = GetPropW(th, L"lhOn");
                bool on = cur != nullptr && cur == (HANDLE)1;
                SetPropW(th, L"lhOn", (HANDLE)(on ? 0 : 1));
                InvalidateRect(th, nullptr, TRUE);
                if (id == (int)Ctl::TglAutostart) {
                    // WinAPI direct (no reg.exe dependency/blacklist issues)
                    bool nowOn = !on;
                    HKEY rk;
                    if (nowOn) {
                        wchar_t selfA[MAX_PATH]{};
                        GetModuleFileNameW(nullptr, selfA, MAX_PATH);
                        if (RegCreateKeyExW(HKEY_CURRENT_USER,
                                            L"Software\\Microsoft\\Windows"
                                            L"\\CurrentVersion\\Run", 0,
                                            nullptr, 0, KEY_SET_VALUE, nullptr,
                                            &rk, nullptr) == ERROR_SUCCESS) {
                            RegSetValueExW(rk, L"LinkHelm", 0, REG_SZ,
                                           (const BYTE*)selfA,
                                           (DWORD)((wcslen(selfA) + 1) *
                                                   sizeof(wchar_t)));
                            RegCloseKey(rk);
                        }
                    } else {
                        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                                          L"Software\\Microsoft\\Windows"
                                          L"\\CurrentVersion\\Run", 0,
                                          KEY_SET_VALUE, &rk) ==
                            ERROR_SUCCESS) {
                            RegDeleteValueW(rk, L"LinkHelm");
                            RegCloseKey(rk);
                        }
                    }
                } else if (id == (int)Ctl::TglAutoconnect) {
                    bool nowOn = !on;
                    // missing file as ON -> the switch could never turn off.
                    FILE* fc = _wfopen(AutoConnectFilePath().c_str(), L"w");
                    if (fc) {
                        fputws(nowOn ? L"on" : L"off", fc);
                        fclose(fc);
                    }
                }
                return 0;
            }
            if (HIWORD(w) == BN_CLICKED) {
                int id = LOWORD(w);
                if (id == 20 || id == 21) {
                    wchar_t self[MAX_PATH]{};
                    GetModuleFileNameW(nullptr, self, MAX_PATH);
                    std::wstring p(self);
                    auto sp = p.rfind(L'\\');
                    if (sp != std::wstring::npos) p = p.substr(0, sp);
                    p += L"\\lang.txt";
                    FILE* f = _wfopen(p.c_str(), L"w");
                    if (f) {
                        fputws(id == 21 ? L"zh" : L"en", f);
                        fclose(f);
                    }
                    MessageBoxW(h,
                        g_lang_zh ? L"语言已保存，程序将重启生效。"
                                  : L"Language saved. The app will restart.",
                        L"LinkHelm", MB_OK | MB_ICONINFORMATION);
                    wchar_t selfL[MAX_PATH]{};
                    GetModuleFileNameW(nullptr, selfL, MAX_PATH);
                    std::wstring relaunch = L"cmd.exe /c timeout /t 1 /nobreak >nul & \"";
                    relaunch += selfL;
                    relaunch += L"\" --lh-restart";  // beta1.1.2: trusted relaunch
                    STARTUPINFOW siL{};
                    siL.cb = sizeof(siL);
                    PROCESS_INFORMATION piL{};
                    CreateProcessW(nullptr, &relaunch[0], nullptr, nullptr,
                                   FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                                   &siL, &piL);
                    if (piL.hProcess) {
                        CloseHandle(piL.hThread);
                        CloseHandle(piL.hProcess);
                    }
                    PostQuitMessage(0);
                    return 0;
                }
                // (IDs 22/23 handled nothing since the toggles moved to
                // Ctl::TglAutostart/TglAutoconnect — branches removed in
                // v0.5.9 after a full CreateWindow/WM_COMMAND re-scan.)
                if (id == 9) { DestroyWindow(h); return 0; }
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(h);
            return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    // Tray icon messages arrive here: forward them, everything else is ours.
    if (g_app.tray && g_app.tray->HandleIconMessage(msg, wp, lp)) return 0;
    switch (msg) {
        case WM_CREATE:
            BuildUi(hwnd);
            return 0;
        case WM_COMMAND:
            switch (LOWORD(wp)) {
                case (int)Ctl::TabConn:
                case (int)Ctl::TabShare:
                    if (HIWORD(wp) == BN_CLICKED) {
                        SwitchPage(LOWORD(wp) == (int)Ctl::TabConn ? 0 : 1);
                    }
                    return 0;
                case (int)Ctl::ConnBtn:
                    if (g_app.conn_busy.exchange(true)) return 0;
                    UiText(g_app.conn_status, TR(L"Status: connecting…", L"状态：连接中…"));
                    // beta1.1.3: Disconnect must stay live for the WHOLE
                    UiEnable(g_app.disc_btn, TRUE);
                    {
                        // read the fields on the UI thread, then hand a copy
                        // to the governed retry worker (no cross-thread HWND)
                        auto cfg = ReadConnConfig();
                        std::thread([cfg] { ConnectWithRetry(cfg); }).detach();
                    }
                    return 0;
                case (int)Ctl::DiscBtn:
                    g_app.abort_reconnect.store(true);
                    UiEnable(g_app.disc_btn, FALSE);
                    UiText(g_app.conn_status, TR(L"Status: disconnecting…", L"状态：断开中…"));
                    std::thread([] {
                        WorkerDisconnect();
                        UiEnable(g_app.conn_btn, TRUE);
                        UiText(g_app.conn_status, TR(L"Status: not connected", L"状态：未连接"));
                    }).detach();
                    return 0;
                case (int)Ctl::FtBrowse: {
                    OPENFILENAMEW ofn{};
                    wchar_t file[MAX_PATH]{};
                    ofn.lStructSize = sizeof(ofn);
                    ofn.hwndOwner = hwnd;
                    ofn.lpstrFile = file;
                    ofn.nMaxFile = MAX_PATH;
                    ofn.lpstrTitle = L"选择要发送的文件";
                    ofn.Flags = OFN_FILEMUSTEXIST | OFN_HIDEREADONLY;
                    if (GetOpenFileNameW(&ofn)) {
                        UiText(g_app.ft_file, file);
                        UiEnable(g_app.ft_send, TRUE);
                        UiText(g_app.ft_progress, TR(L"Ready to send", L"已选文件，可发送"));
                    }
                    return 0;
                }
                case (int)Ctl::FtSend:
                    // beta1.0.95: double-click guard — a second worker while
                    // the first runs raced the route/netsh steps (crashes).
                    if (g_app.ft_busy.exchange(true)) return 0;
                    UiText(g_app.ft_progress, L"发送中…");
                    std::thread([]{ WorkerSendFile(); }).detach();
                    return 0;
                case (int)Ctl::IcsStartBtn:
                    if (g_app.ics_busy.exchange(true)) return 0;
                    std::thread(WorkerIcsStart).detach();
                    return 0;
                case (int)Ctl::IcsStopBtn:
                    if (g_app.ics_busy.exchange(true)) return 0;
                    std::thread(WorkerIcsStop).detach();
                    return 0;
                case (int)Ctl::IcsModeEth:
                    if (HIWORD(wp) == BN_CLICKED) {
                        RefreshEthList();
                        UiText(g_app.ics_info, TR(L"Ethernet mode — pick an adapter below",
                               L"以太网模式——请在下方选择网卡"));
                    }
                    return 0;
                case (int)Ctl::IcsModeWifi:
                    if (HIWORD(wp) == BN_CLICKED) {
                        UiText(g_app.ics_info, TR(L"Wi-Fi hotspot mode", L"Wi-Fi 热点模式"));
                    }
                    return 0;
                case (int)Ctl::PassEye: {
                    // toggle password visibility
                    LONG st = GetWindowLongW(g_app.phone_pass, GWL_STYLE);
                    bool hidden = (st & ES_PASSWORD) != 0;
                    SendMessageW(g_app.phone_pass, EM_SETPASSWORDCHAR,
                                 hidden ? 0 : (WPARAM)L'\u25CF', 0);
                    SetWindowLongW(g_app.phone_pass, GWL_STYLE,
                                   hidden ? (st & ~ES_PASSWORD)
                                          : (st | ES_PASSWORD));
                    InvalidateRect(g_app.phone_pass, nullptr, TRUE);
                    InvalidateRect(g_app.pass_eye, nullptr, TRUE);
                    return 0;
                }
                case (int)Ctl::UdpBtn: {
                    // One shared DNS control entry. The datagram is captured
                    // by the engine and answered through the SOCKS5 TCP relay
                    // when connected — this proves DNS forwarding, not raw UDP.
                    static std::atomic<bool> udp_probe_running{false};
                    if (udp_probe_running.exchange(true)) {
                        Log(L"[dns] a check is already running, please wait");
                        return 0;
                    }
                    std::thread([] {
                        WSADATA w;
                        if (WSAStartup(MAKEWORD(2, 2), &w) != 0) {
                            Log(L"[dns] WSAStartup failed, check aborted");
                            udp_probe_running.store(false);
                            return;
                        }
                        struct WsaGuard { ~WsaGuard() {
                            WSACleanup(); udp_probe_running.store(false);
                        } } guard;
                        std::vector<std::string> pool;
                        for (int i = 0; i < linkhelm::dns::kProbePoolSize; ++i)
                            pool.emplace_back(linkhelm::dns::kProbePool[i]);
                        const uint16_t id = static_cast<uint16_t>(
                            GetTickCount() ^ (GetCurrentProcessId() << 8));
                        const auto o = linkhelm::dns::ProbeUdp(pool, id ? id : 1, 15000);
                        if (o.ok) {
                            Log(L"[dns] DNS forwarding OK - " + Utf16(o.server) +
                                L" replied in " + std::to_wstring(o.latency_ms) +
                                L"ms (via SOCKS5 TCP relay when connected; not a raw UDP test)");
                        } else {
                            Log(L"[dns] check failed: " + Utf16(o.reason) +
                                (o.server.empty() ? L"" : L" via " + Utf16(o.server)) +
                                L" (not connected or no DNS forwarding path)");
                        }
                    }).detach();
                    return 0;
                }                // (Ctl::IcsBtn has no window: live ICS uses IcsStartBtn /
                // IcsStopBtn. The enum value is kept to avoid renumbering.)
                case (int)Ctl::SettingsBtn: {
                    // beta1.0.86: py-style dark settings window (cards:
                    // Language / Start at login / Auto-reconnect / Transfer cap)
                    HWND sw = CreateWindowExW(0, L"LhSettingsWindow",
                        TR(L"LinkHelm Settings", L"LinkHelm 设置"),
                        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                        300, 120, 480, 560, hwnd, nullptr, g_app.inst, nullptr);
                    if (!sw) return 0;
                    // beta1.0.91: flat page — no cards painted, only the
                    // base background (user: keep just the base color)
                    (void)0;
                    // Language card content
                    HWND l1 = CreateWindowW(L"STATIC",
                        TR(L"Language", L"语言"),
                        WS_CHILD | WS_VISIBLE, 26, 24, 300, 24, sw, nullptr,
                        g_app.inst, nullptr);
                    {
                        HFONT bf = CreateFontW(18, 0, 0, 0, FW_SEMIBOLD, 0, 0,
                                               0, DEFAULT_CHARSET, 0, 0,
                                               CLEARTYPE_QUALITY,
                                               DEFAULT_PITCH | FF_DONTCARE,
                                               L"Segoe UI");
                        SendMessageW(l1, WM_SETFONT, (WPARAM)bf, TRUE);
                    }
                    HWND hint1 = CreateWindowW(L"STATIC",
                        TR(L"Applies after a quick restart.",
                           L"界面语言，快速重启后生效。"),
                        WS_CHILD | WS_VISIBLE, 28, 52, 380, 20, sw, nullptr,
                        g_app.inst, nullptr);
                    HWND langEn = CreateWindowW(L"BUTTON", L"English",
                        WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON |
                            BS_OWNERDRAW | WS_GROUP,
                        28, 86, 110, 26, sw, (HMENU)(INT_PTR)20, g_app.inst,
                        nullptr);
                    HWND langZh = CreateWindowW(L"BUTTON", L"中文",
                        WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON |
                            BS_OWNERDRAW,
                        150, 86, 110, 26, sw, (HMENU)(INT_PTR)21, g_app.inst,
                        nullptr);
                    SendMessageW(g_lang_zh ? langZh : langEn, BM_SETCHECK,
                                 BST_CHECKED, 0);
                    // Start-at-login card
                    HWND hint2 = CreateWindowW(L"STATIC",
                        TR(L"Registry Run key (no admin needed).",
                           L"注册表 Run 键（无需管理员）。"),
                        WS_CHILD | WS_VISIBLE, 26, 208, 420, 20, sw, nullptr,
                        g_app.inst, nullptr);
                    HWND autoChk = CreateWindowW(L"STATIC",
                        TR(L"Launch LinkHelm when I log in",
                           L"登录时启动 LinkHelm"),
                        WS_CHILD | WS_VISIBLE | SS_NOTIFY | SS_OWNERDRAW,
                        26, 240, 420, 36, sw, (HMENU)(INT_PTR)Ctl::TglAutostart,
                        g_app.inst, nullptr);
                    HWND reconChk = CreateWindowW(L"STATIC",
                        TR(L"Auto-reconnect (10 fails = auto-off)",
                           L"断线自动重连（失败 10 次自动断开）"),
                        WS_CHILD | WS_VISIBLE | SS_NOTIFY | SS_OWNERDRAW,
                        26, 352, 420, 36, sw,
                        (HMENU)(INT_PTR)Ctl::TglAutoconnect,
                        g_app.inst, nullptr);


                    // Transfer card
                    HWND l4 = CreateWindowW(L"STATIC",
                        TR(L"File transfer", L"文件传输"),
                        WS_CHILD | WS_VISIBLE, 28, 400, 300, 22, sw, nullptr,
                        g_app.inst, nullptr);
                    HWND hint4 = CreateWindowW(L"STATIC",
                        TR(L"Adaptive chunks (4MB for big files), 100 MB/s cap.",
                           L"自适应分块（大文件 4MB），上限 100 MB/s。"),
                        WS_CHILD | WS_VISIBLE, 26, 452, 430, 20, sw, nullptr,
                        g_app.inst, nullptr);
                    HWND closeBtn = CreateWindowW(L"BUTTON",
                        TR(L"Close", L"关闭"),
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                        356, 508, 100, 32, sw, (HMENU)(INT_PTR)9, g_app.inst,
                        nullptr);
                    HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
                    for (HWND c : {l1, hint1, langEn, langZh, hint2,
                                   autoChk, reconChk, l4, hint4, closeBtn})
                        SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
                    ShowWindow(sw, SW_SHOW);
                    // set states AFTER visible: queue via posted message
                    struct ReflState { HWND autoChk; HWND reconChk; };
                    static ReflState rs{nullptr, nullptr};
                    rs.autoChk = autoChk;
                    rs.reconChk = reconChk;
                    PostMessageW(sw, WM_APP + 30, 0, (LPARAM)&rs);
                    return 0;
                }
                case (int)Ctl::AboutBtn:
                    MessageBoxW(hwnd,
                        g_lang_zh
                            ? L"【产品说明】\n"
                              L"LinkHelm-exp " LH_VERSION_W L"（实验版）。无虚拟网卡透明上网："
                              L"WinDivert 拦截本机流量，经 Wi-Fi Direct 直连手机上的 "
                              L"SOCKS5 出口（TCP CONNECT + UDP ASSOCIATE，RFC 1929 "
                              L"用户名/密码认证）。不含商店加速；连接、共享(ICS)、"
                              L"文件传输功能与主线一致。\n\n"
                              L"【" LH_VERSION_W L" 更新】\n"
                              L"· 三路复用修通：Mux 后端 TCP 成功分支不再"
                              L"被误判为拨号失败；端点地址/DNS/UDP 编解码"
                              L"双端统一（黄金向量锁定）。\n"
                              L"· 会话稳定：握手与 ACK 等待不再空等 15 秒；"
                              L"认证失败不再死锁读线程；流释放同时注销并"
                              L"通知手机取消远端拨号。\n"
                              L"· 误报修正：限额记 admission、本地等待超时"
                              L"记 ack-timeout，不再冒充目标故障；字节"
                              L"计数去掉桥接双计。\n"
                              L"· 安卓瘦身：R8 + 资源裁剪 + 移除未用依赖，"
                              L"APK 显著缩小。\n"
                              L"历史版本说明见 CHANGELOG。\n\n"
                              L"【开源组件】\n"
                              L"· WinDivert — 数据包捕获/注入，LGPL-2.1/GPL-2.0 双许可，"
                              L"reqrypt.org/windivert（WinDivert.dll/.sys 随包分发，"
                              L"非本软件 MIT 模块）\n"
                              L"· TCP 反射方案参考 okatodev/wfp-divert（MIT）\n\n"
                              L"【隐私声明】\n"
                              L"本软件不收集、不上传任何用户数据；凭据仅保存在本机；"
                              L"网络流量仅经由你自己的手机出口转发。\n\n"
                              L"【实验风险】\n"
                              L"需管理员权限加载 WinDivert 驱动；仅 Windows 10/11 x64；"
                              L"IPv6/多设备网关不在本期范围；可能与其它 WFP/VPN 软件冲突；"
                              L"不保证游戏反作弊兼容。\n\n"
                              L"【使用合规】\n"
                              L"仅供个人学习与合法用途。使用者应遵守所在地法律法规，"
                              L"不得用于任何违法用途。软件按『现状』提供，不附带任何担保。"
                            : L"[Product]\n"
                              L"LinkHelm-exp " LH_VERSION_W L" (experimental). Transparent "
                              L"networking WITHOUT a virtual adapter: WinDivert "
                              L"captures host traffic and forwards it to the "
                              L"SOCKS5 host on your phone over Wi-Fi Direct "
                              L"(TCP CONNECT + UDP ASSOCIATE, RFC 1929 auth). "
                              L"Store boost removed; connect, sharing (ICS) and "
                              L"file transfer unchanged.\n\n"
                              L"[" LH_VERSION_W L" updates]\n"
                              L"\u00b7 Shared startup handshake: precheck and G0 reuse one"
                              L"authenticated socket, which then seeds the DNS pool;"
                              L"one less dial and auth per successful start.\n"
                              L"\u00b7 Single-source counters: the duplicate up-other bucket is"
                              L"gone, legacy upstream_fail is derived from leaf buckets,"
                              L"and dial / I/O / internal errors are explicit.\n"
                              L"\u00b7 Accurate classification: RFC1929 version check, real hex"
                              L"REP, and distinct timeout / reset / EOF reasons shared by"
                              L"the serial and Fast paths.\n"
                              L"See CHANGELOG for history.\n\n"
                              L"[Open source]\n"
                              L"\u00b7 WinDivert - packet capture/injection, "
                              L"LGPL-2.1/GPL-2.0 dual license, reqrypt.org "
                              L"(DLL/SYS shipped; NOT a LinkHelm MIT module)\n"
                              L"\u00b7 TCP reflection scheme after okatodev/"
                              L"wfp-divert (MIT)\n\n"
                              L"[Privacy]\n"
                              L"No data collection, no uploads. Credentials stay "
                              L"on this machine; traffic exits via your own "
                              L"phone only.\n\n"
                              L"[Experimental risks]\n"
                              L"Admin rights required (driver load); Windows "
                              L"10/11 x64 only; IPv6 and multi-device gateway "
                              L"out of scope; may conflict with other WFP/VPN "
                              L"tools; no anti-cheat guarantee.\n\n"
                              L"[Compliance]\n"
                              L"Personal and lawful use only; follow your local "
                              L"laws. Provided as-is, without warranty.",
                        TR(L"About", L"声明"), MB_OK | MB_ICONINFORMATION);
                    return 0;
                case (int)Ctl::FtPairBtn: {
                    std::wstring ip = GetText(g_app.ft_pair_ip);
                    if (ip.empty()) {
                        UiText(g_app.ft_progress, TR(L"Enter the peer IP first", L"请先填写对方IP"));
                        return 0;
                    }
                    // real PAIR handshake (protocol: PAIR user pass -> PAIRED)
                    std::thread([ip] {
                        WSADATA w;
                        WSAStartup(MAKEWORD(2, 2), &w);
                        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
                        sockaddr_in a{};
                        a.sin_family = AF_INET;
                        a.sin_port = htons(8765);
                        inet_pton(AF_INET, Utf8(ip).c_str(), &a.sin_addr);
                        if (connect(s, (sockaddr*)&a, sizeof(a)) != 0) {
                            closesocket(s);
                            Log(L"[ft] cannot reach " + ip);
                            UiText(g_app.ft_progress, TR(L"Cannot reach the peer", L"无法连接对方"));
                            return;
                        }
                        std::wstring uw2 = GetText(g_app.phone_user);
                        std::wstring pw2 = GetText(g_app.phone_pass);
                        if (uw2.empty()) uw2 = L"linkhelm01";
                        if (pw2.empty()) pw2 = L"k7h2m9x4qa";
                        std::string req = "PAIR " + Utf8(uw2) + " " +
                                          Utf8(pw2) + "\n";
                        send(s, req.c_str(), (int)req.size(), 0);
                        char buf[64]{};
                        u_long ms = 6000;
                        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                                   (const char*)&ms, sizeof(ms));
                        int n = recv(s, buf, 63, 0);
                        closesocket(s);
                        if (n > 0 && strncmp(buf, "PAIRED", 6) == 0) {
                            Log(L"[ft] paired with " + ip);
                            UiText(g_app.ft_progress, TR(L"Paired. Pick a file, or Receive.",
                                   L"已配对。可发送或接收。"));
                        } else {
                            Log(L"[ft] pair refused");
                            UiText(g_app.ft_progress, TR(L"Peer did not confirm", L"对端未确认配对"));
                        }
                    }).detach();
                    return 0;
                }
                case (int)Ctl::FtDirBtn: {
                    // pick the save folder (kept for later receives)
                    wchar_t dir[MAX_PATH]{};
                    BROWSEINFOW bi{};
                    bi.hwndOwner = hwnd;
                    bi.lpszTitle = TR(L"Choose the folder for incoming files",
                                      L"选择接收文件保存目录");
                    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
                    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
                    if (pidl) {
                        if (SHGetPathFromIDListW(pidl, dir)) {
                            g_app.recv_dir = dir;
                            std::wstring t = TR(L"Save to: ", L"保存到：");
                            t += dir;
                            UiText(g_app.ft_dir_label, t.c_str());
                        }
                        CoTaskMemFree(pidl);
                    }
                    return 0;
                }
                case (int)Ctl::FtRecvBtn: {
                    if (g_app.recv_dir.empty()) {
                        UiText(g_app.ft_progress, TR(L"Choose a save folder first.",
                               L"请先选择保存目录。"));
                        return 0;
                    }
                    if (g_app.ft_rx) { g_app.ft_rx->Stop(); delete g_app.ft_rx; }
                    std::wstring uw3 = GetText(g_app.phone_user);
                    std::wstring pw3 = GetText(g_app.phone_pass);
                    if (uw3.empty()) uw3 = L"linkhelm01";
                    if (pw3.empty()) pw3 = L"k7h2m9x4qa";
                    g_app.ft_rx = new linkhelm::ReceiverServer(
                        "", Utf8(uw3), Utf8(pw3), g_app.recv_dir,
                        [](const std::wstring& m) { Log(L"[ft] " + m); },
                        [](const std::wstring& m) {
                            if (g_app.ft_progress)
                                UiText(g_app.ft_progress, m.c_str());
                        });
                    g_app.ft_rx->Start();
                    g_app.ft_rx->ArmOneFile();
                    UiText(g_app.ft_progress, TR(L"Waiting for the peer...",
                           L"等待对方发送…（完成后自动停止）"));
                    return 0;
                }
                case (int)Ctl::FtCancelBtn: {
                    if (g_app.ft_rx) { g_app.ft_rx->Stop(); delete g_app.ft_rx;
                                       g_app.ft_rx = nullptr; }
                    g_app.ft_busy.store(false);
                    UiText(g_app.ft_progress, TR(L"Cancelled.", L"已取消。"));
                    return 0;
                }
                default: return 0;
            }
        case WM_APP + 13: DrainLogQueue(); return 0;  // beta1.0.96 log drain
        case WM_APP + 14: {  // beta1.1.2: link loss -> governed reconnect
            if (g_app.quitting.load() || g_app.abort_reconnect.load() ||
                !AutoReconnectEnabled()) return 0;
            auto cfg = ReadConnConfig();
            std::thread([cfg] { ConnectWithRetry(cfg); }).detach();
            return 0;
        }
        case WM_APP + 15:  // beta1.1.2: background teardown finished -> exit
            DestroyWindow(hwnd);
            return 0;
        case WM_APP + 16: {  // v0.5.0: phone lost -> auto-disconnect, NO reconnect
            // Engine already faulted + stopped capture itself. Tear down
            // the remaining state on a worker, then reset the connect UI.
            // abort_reconnect=true blocks any in-flight auto-retry loop (the
            // policy here is manual reconnect); WM_APP+14 is NOT posted so
            // the user reconnects when ready.
            g_app.abort_reconnect.store(true);
            std::thread([] {
                StopEngineSafe();
                Log(L"[exp] auto-disconnected: phone unreachable "
                    L"(app closed / out of range / no signal)");
                g_app.connect_fail_streak.store(0);
                UiEnable(g_app.conn_btn, TRUE);
                UiEnable(g_app.disc_btn, FALSE);
                UiText(g_app.conn_status,
                       TR(L"Status: disconnected - phone unreachable "
                          L"(reconnect when phone is back)",
                          L"状态：已断开 - 手机不可达（手机恢复后请手动重连）"));
                g_app.conn_busy.store(false);
            }).detach();
            return 0;
        }
        case WM_CLOSE:
            // Tray residency: X minimizes, it never exits. Only the tray's
            // "quit & clean up network" ends the process.
            ShowWindow(hwnd, SW_HIDE);
            if (g_app.tray) {
                g_app.tray->ShowBalloon(L"LinkHelm",
                                        L"Still running in the tray - use the "
                                        L"tray menu to quit and clean up.");
            }
            return 0;
        case WM_DESTROY:
            if (g_app.exp) {
                g_app.exp->Stop();
                g_app.exp.reset();
            }
            ReleaseUiFonts();
            PostQuitMessage(0);
            return 0;
        case WM_DRAWITEM:
            if (DrawDarkCtl((DRAWITEMSTRUCT*)lp)) return TRUE;
            return DefWindowProcW(hwnd, msg, wp, lp);
        case WM_CTLCOLORSTATIC: {
            HDC hdc = (HDC)wp;
            SetTextColor(hdc, kText);
            SetBkColor(hdc, kBg);
            return (LRESULT)g_brBg;
        }

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

}  // namespace

static LRESULT CALLBACK NoticeProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_COMMAND:
            if (LOWORD(w) == 1) DestroyWindow(h);
            return 0;
        case WM_CLOSE:
            DestroyWindow(h);
            return 0;
        case WM_CTLCOLORSTATIC: {
            HDC dc = (HDC)w;
            SetTextColor(dc, kText);
            SetBkColor(dc, kBg);
            return (LRESULT)g_brBg;
        }
        case WM_DESTROY:
            PostQuitMessage(0);  // ends our small local message loop
            return 0;
        default:
            return DefWindowProcW(h, m, w, l);
    }
}

static void ShowAlreadyRunningNotice(HINSTANCE inst, bool zh) {
    const wchar_t* kCls = L"LhAlreadyRunningDlg";
    WNDCLASSW wc{};
    wc.lpfnWndProc = NoticeProc;
    wc.hInstance = inst;
    wc.lpszClassName = kCls;
    wc.hbrBackground = g_brBg;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);
    const int w = 440, h = 200;
    RECT desk{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &desk, 0);
    int x = desk.left + ((desk.right - desk.left) - w) / 2;
    int y = desk.top + ((desk.bottom - desk.top) - h) / 2;
    HWND dlg = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_DLGMODALFRAME, kCls,
        zh ? L"LinkHelm — 程序已打开" : L"LinkHelm - Already Running",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        x, y, w, h, nullptr, nullptr, inst, nullptr);
    if (!dlg) return;
    HWND txt = CreateWindowW(L"STATIC",
        zh ? L"LinkHelm 已经打开，只能运行一个实例。\r\n\r\n已为你切换到现有窗口。"
           : L"LinkHelm is already running.\r\n"
             L"Only one instance can be open at a time.\r\n\r\n"
             L"The existing window has been brought to the front.",
        WS_CHILD | WS_VISIBLE, 22, 24, 392, 100, dlg, nullptr, inst, nullptr);
    HWND btn = CreateWindowW(L"BUTTON", zh ? L"确定" : L"OK",
        WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON | WS_TABSTOP,
        320, 128, 96, 30, dlg, (HMENU)(INT_PTR)1, inst, nullptr);
    HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    SendMessageW(txt, WM_SETFONT, (WPARAM)f, TRUE);
    SendMessageW(btn, WM_SETFONT, (WPARAM)f, TRUE);
    SetForegroundWindow(dlg);
    MSG msg{};
    while (IsWindow(dlg) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            DestroyWindow(dlg);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int cmd_show) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    InitCommonControls();

    g_app.inst = inst;
    g_brBg = CreateSolidBrush(kBg);
    g_brCard = CreateSolidBrush(kCard);
    g_brInput = CreateSolidBrush(kInput);
    // language: default English; lang.txt=zh switches to Chinese
    {
        wchar_t self0[MAX_PATH]{};
        GetModuleFileNameW(nullptr, self0, MAX_PATH);
        std::wstring lp(self0);
        auto sp0 = lp.rfind(L'\\');
        if (sp0 != std::wstring::npos) lp = lp.substr(0, sp0);
        lp += L"\\lang.txt";
        FILE* f = _wfopen(lp.c_str(), L"r");
        if (f) {
            wchar_t buf[8]{};
            fgetws(buf, 8, f);
            fclose(f);
            if (wcsstr(buf, L"zh")) g_lang_zh = true;
        }
    }
    // beta0.2.3: DIFFERENT mutex name from the mainline desktop app — the
    const wchar_t* kSingleMutex = L"Local\\LinkHelmExpSingleton";
    bool isRestart = wcsstr(GetCommandLineW(), L"--lh-restart") != nullptr;
    HANDLE single = CreateMutexW(nullptr, TRUE, kSingleMutex);
    bool already = single && GetLastError() == ERROR_ALREADY_EXISTS;
    if (already && isRestart) {
        // Language switch launches a new copy after a 1s delay; wait (up to
        // 5s) for the old one to release the mutex instead of false-alarming.
        for (int i = 0; i < 50 && already; ++i) {
            if (single) CloseHandle(single);
            Sleep(100);
            single = CreateMutexW(nullptr, TRUE, kSingleMutex);
            already = single && GetLastError() == ERROR_ALREADY_EXISTS;
        }
        already = false;  // trusted relaunch: old copy is on its way out
    }
    if (already) {
        HWND prev = FindWindowW(L"LinkHelmExpWindow", nullptr);
        if (prev) {
            ShowWindow(prev, SW_RESTORE);
            SetForegroundWindow(prev);
        }
        ShowAlreadyRunningNotice(inst, g_lang_zh);
        if (single) CloseHandle(single);
        return 0;
    }

    wchar_t exe[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring exe_dir(exe);
    auto slash = exe_dir.rfind(L'\\');
    if (slash != std::wstring::npos) exe_dir = exe_dir.substr(0, slash);
    g_app.workdir = exe_dir;  // linkhelm.log lives next to the exe

    const wchar_t* kClass = L"LinkHelmExpWindow";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.lpszClassName = kClass;
    wc.hbrBackground = g_brBg;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    // taskbar + titlebar icons: drawn brand icons (big + small variants)
    wc.hIcon = linkhelm::MakeBrandIcon();        // 64px alt-tab / taskbar
    wc.hIconSm = linkhelm::MakeBrandIconSmall(); // 16px titlebar corner
    RegisterClassExW(&wc);

    // beta1.0.86: pages MUST NOT be STATIC (a STATIC parent swallows mouse/
    // keyboard messages -> child edits become dead). Real registered class.
    WNDCLASSW pgc{};
    pgc.lpfnWndProc = PageProc;
    pgc.hInstance = inst;
    pgc.lpszClassName = L"LhPage";
    pgc.hbrBackground = g_brBg;
    pgc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&pgc);

    // settings window class (own minimal proc; buttons post WM_CLOSE)
    WNDCLASSW swc{};
    swc.lpfnWndProc = SettingsProc;
    swc.hInstance = inst;
    swc.lpszClassName = L"LhSettingsWindow";
    swc.hbrBackground = g_brBg;
    swc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&swc);

    HWND hwnd = CreateWindowExW(0, kClass,
        TR(L"LinkHelm-exp " LH_VERSION_W L" (WinDivert, no virtual adapter)",
           L"LinkHelm-exp " LH_VERSION_W L"（WinDivert 无虚拟网卡实验版）"),
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU |
                                    WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, kWidth, kHeight,
                                nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;
    g_app.hwnd = hwnd;

    // Tray: created on a dedicated thread-safe queue; the icon has its own
    // hidden window so it can never block the UI thread.
    static linkhelm::Tray tray(hwnd, inst, L"LinkHelm");
    g_app.tray = &tray;
    tray.SetLanguage(g_lang_zh);  // beta1.0.95: tray menu follows app language
    if (!tray.Install()) {
        Log(L"[tray] icon unavailable - quitting from the window is the only exit");
    }

    // beta1.0.86 (user directive, kept): startup must NOT touch the PC's

    ShowWindow(hwnd, cmd_show);
    UpdateWindow(hwnd);
    // beta1.0.96: flush any log lines queued before the window existed.
    PostMessageW(hwnd, WM_APP + 13, 0, 0);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
        // Consume tray actions on the GUI thread only.
        if (g_app.tray) {
            switch (g_app.tray->Pump()) {
                case linkhelm::TrayAction::ShowWindow:
                    ShowWindow(hwnd, SW_SHOW);
                    SetForegroundWindow(hwnd);
                    break;
                case linkhelm::TrayAction::HideToTray:
                    ShowWindow(hwnd, SW_HIDE);
                    break;
                case linkhelm::TrayAction::Settings:
                    ShowWindow(hwnd, SW_SHOW);
                    SetForegroundWindow(hwnd);
                    break;
                case linkhelm::TrayAction::QuitAndCleanup:
                    // beta1.1.2: never clean up on the GUI thread. RequestQuit
                    RequestQuit();
                    break;
                default: break;
            }
        }
    }
    WSACleanup();
    return 0;
}
