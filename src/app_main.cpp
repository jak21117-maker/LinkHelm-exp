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
#include "share_reply.h"
#include "bounded_queue.h"
#include "cancel_io.h"
#include "log_writer.h"

// One version constant for the window title and the About dialog.
#define LH_VERSION_W L"v1.0.0"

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
    UdpBtn, SettingsBtn = UdpBtn + 2, AboutBtn, PassEye,
    FtDirBtn, FtRecvBtn, FtCancelBtn,
    TglAutostart = 30,
    IcsModeWifi = 32, IcsModeEth, IcsEthCombo, IcsInfoLabel, IcsStartBtn, IcsStopBtn,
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
    HWND udp_btn = nullptr;
    HWND settings_btn = nullptr, about_btn = nullptr;
    HWND ics_wifi = nullptr, ics_eth = nullptr, ics_eth_combo = nullptr;
    HWND ics_info = nullptr, ics_start = nullptr, ics_stop = nullptr;
    HWND ics_ssid = nullptr, ics_pass = nullptr;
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
    std::atomic<bool> quitting{false};
    std::atomic<bool> disconnect_busy{false};
    int active_page = 0; // UI thread only
    bool tray_ready = false; // UI thread only
    bool restart_after_quit = false; // UI thread only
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

// Producers do no disk writes and do not call a control on another thread.
// UI timer consumes bounded batches; the file writer lives in log_writer.cpp
// (v1.0.0 shell split: condition-variable wake + write-time rotation).
static BoundedQueue<std::wstring,512> g_ui_log;
static DWORD g_ui_tid=0;
static std::atomic<unsigned> g_app_tasks{0};
static std::atomic<bool> g_transfer_cancel{false};
static std::atomic<bool> g_dns_probe_cancel{false};
static std::atomic<bool> g_receiver_stopping{false};
static std::mutex g_ui_mtx;
struct UiPending {std::wstring text; bool has_text=false; BOOL enabled=TRUE; bool has_enable=false;};
static std::map<HWND,UiPending> g_ui_pending;

// All auxiliary work launched on GUI thread increments before creation, and
// Quit waits until every worker (other than its own) has returned.
template<class F> void LaunchAppTask(F work){
    g_app_tasks.fetch_add(1);
    std::thread([work=std::move(work)]() mutable {
        work(); g_app_tasks.fetch_sub(1);
    }).detach();
}
static void StartLogWriter(){
    linkhelm::ui_log::Start(g_app.workdir+L"\\linkhelm.log");
}
static void StopLogWriter(){ linkhelm::ui_log::Stop(); }
void Log(const std::wstring& line){linkhelm::ui_log::Write(line);g_ui_log.Push(line);}
void DrainLogQueue(){
    if(!g_app.log_box||!IsWindow(g_app.log_box))return;
    auto b=g_ui_log.Take(64);
    if(b.dropped)b.items.push_front(L"[log] UI queue dropped="+std::to_wstring(b.dropped)+L" (see file)");
    if(b.items.empty())return;
    SendMessageW(g_app.log_box,WM_SETREDRAW,FALSE,0);
    int count=(int)SendMessageW(g_app.log_box,LB_GETCOUNT,0,0);
    for(const auto& line:b.items){
        if(count>=400){SendMessageW(g_app.log_box,LB_DELETESTRING,0,0);--count;}
        if(SendMessageW(g_app.log_box,LB_ADDSTRING,0,(LPARAM)line.c_str())>=0)++count;
    }
    if(count>0)SendMessageW(g_app.log_box,LB_SETTOPINDEX,count-1,0);
    SendMessageW(g_app.log_box,WM_SETREDRAW,TRUE,0);
    InvalidateRect(g_app.log_box,nullptr,FALSE);
}
void UiText(HWND h,const wchar_t* text){
    if(!h)return;
    if(GetCurrentThreadId()==g_ui_tid){
        {std::lock_guard<std::mutex> l(g_ui_mtx);auto it=g_ui_pending.find(h);if(it!=g_ui_pending.end())it->second.has_text=false;}
        if(IsWindow(h))SetWindowTextW(h,text);return;
    }
    std::lock_guard<std::mutex> l(g_ui_mtx);auto& p=g_ui_pending[h];p.text=text;p.has_text=true;
}
void UiEnable(HWND h,BOOL on){
    if(!h)return;
    if(GetCurrentThreadId()==g_ui_tid){
        {std::lock_guard<std::mutex> l(g_ui_mtx);auto it=g_ui_pending.find(h);if(it!=g_ui_pending.end())it->second.has_enable=false;}
        if(IsWindow(h))EnableWindow(h,on);return;
    }
    std::lock_guard<std::mutex> l(g_ui_mtx);auto& p=g_ui_pending[h];p.enabled=on;p.has_enable=true;
}
static void DrainUi(){
    std::map<HWND,UiPending> b;
    {std::lock_guard<std::mutex> l(g_ui_mtx);b.swap(g_ui_pending);}
    for(auto& kv:b){if(!IsWindow(kv.first))continue;
        if(kv.second.has_text)SetWindowTextW(kv.first,kv.second.text.c_str());
        if(kv.second.has_enable && !g_app.quitting.load())EnableWindow(kv.first,kv.second.enabled);
    }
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
        {L"phone endpoint unreachable (link lost)", L"手机代理持续不可达（链路丢失）"},
        {L"phone reachable; upstream degraded", L"手机可达，外网异常"},
        {L"phone authentication required", L"手机代理认证异常"},
        {L"phone health check required", L"手机链路待检查"},
        {L"disconnecting (draining)", L"断开中（等待资源排空）"},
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
static void PaintCards(HWND h, HDC dc) {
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
}

// one painter for owner-draw buttons / radio pills / checkboxes / combo items
static bool DrawDarkCtl(DRAWITEMSTRUCT* d) {
    if (!d) return false;
    HDC dc = d->hDC;
    RECT r = d->rcItem;
    if (d->CtlType == ODT_COMBOBOX) {
        const int len = d->itemID == (UINT)-1 ? CB_ERR :
            (int)SendMessageW(d->hwndItem, CB_GETLBTEXTLEN, d->itemID, 0);
        bool sel = (d->itemState & ODS_SELECTED) != 0;
        HBRUSH br = CreateSolidBrush(sel ? kAccent : kInput);
        FillRect(dc, &r, br);
        DeleteObject(br);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT tr = r;
        tr.left += 10;
        if (len >= 0 && len <= 4096) {
            std::vector<wchar_t> txt(static_cast<size_t>(len)+1, L'\0');
            const int n=(int)SendMessageW(d->hwndItem, CB_GETLBTEXT, d->itemID,
                                         (LPARAM)txt.data());
            if(n>=0 && n<=len) DrawTextW(dc, txt.data(), n, &tr,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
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
    const LONG type = st & BS_TYPEMASK;
    const bool tab = d->hwndItem == g_app.tab_conn || d->hwndItem == g_app.tab_share;
    bool radio = tab || type == BS_AUTORADIOBUTTON || type == BS_RADIOBUTTON;
    bool check = type == BS_AUTOCHECKBOX || type == BS_CHECKBOX;
    bool dis = (d->itemState & ODS_DISABLED) != 0;
    bool chk = tab ? (g_app.active_page == (d->hwndItem == g_app.tab_conn ? 0 : 1)) :
        (d->itemState & ODS_CHECKED) != 0;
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
    DeleteObject(br);
    // Keep the region alive through the disabled-state fill.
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
    DeleteObject(rg);
    SetTextColor(dc, RGB(255, 255, 255));
    DrawTextW(dc, txt, -1, &r,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    return true;
}

// pages are the DIRECT parent of every field -> color/draw messages land HERE

static LRESULT CALLBACK PageProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(h, &ps);
            FillRect(dc, &ps.rcPaint, g_brBg);
            PaintCards(h, dc);
            EndPaint(h, &ps);
            return 0;
        }
        case WM_ERASEBKGND: return TRUE; // painted once in WM_PAINT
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

std::wstring RunPowerShell(const std::wstring& script, DWORD timeoutMs = 15000, bool* completed = nullptr);

// Extract line-start tags from an explicit hotspot operation; never log credentials.
std::wstring TagValue(const std::wstring& rep,const wchar_t* tag) { return sharing::Tag(rep,tag); }
// Explicit user operations only. Never create a tethering manager on Connect.
const wchar_t* kPsManager =
    LR"PS($ErrorActionPreference='Stop'
$p=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
if($p -and $p.NetworkAdapter){
$m=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($p)
)PS";
const wchar_t* kPsCredentials=LR"PS(
try {
$c=$m.GetCurrentAccessPointConfiguration()
Write-Output ('SSID_HEX:'+([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes([string]$c.Ssid))).Replace('-',''))
Write-Output ('PASS_HEX:'+([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes([string]$c.Passphrase))).Replace('-',''))
} catch { Write-Output 'CONFIG_UNAVAILABLE' }
)PS";
const wchar_t* kPsAwait=LR"PS(
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask=[System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.IsGenericMethodDefinition -and $_.GetGenericArguments().Count -eq 1 -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
} | Select-Object -First 1
if(-not $asTask){throw 'WinRT task adapter unavailable'}
$type=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$awaitResult=$asTask.MakeGenericMethod($type)
function Await-Tether($operation){
    $task=$awaitResult.Invoke($null,@($operation))
    if(-not $task.Wait(15000)){Write-Output 'RESULT:Pending';return}
    Write-Output ('RESULT:'+$task.Result.Status.ToString())
}
)PS";
void BuildUi(HWND hwnd) {
    // ---- tab strip (pages mirror the py app: 连接 / 共享传输 / 加速) ----
    g_app.tab_conn = MakeBtn(hwnd, TR(L"Connect", L"连接"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW | WS_GROUP,
        12, 8, 92, 26, (int)Ctl::TabConn);
    g_app.tab_share = MakeBtn(hwnd, TR(L"Share/Transfer", L"共享传输"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        112, 8, 150, 26, (int)Ctl::TabShare);
    // LinkHelm-exp: Store Boost tab deleted (pages: Connect / Share-Transfer)
    g_app.settings_btn = MakeBtn(hwnd, TR(L"Settings", L"设置"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        kWidth - 104, 8, 88, 26, (int)Ctl::SettingsBtn);
    g_app.about_btn = MakeBtn(hwnd, TR(L"About", L"声明"),
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
        kWidth - 204, 8, 92, 26, (int)Ctl::AboutBtn);

    // ---- page containers ----
    g_app.page_conn = CreateWindowW(L"LhPage", L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0, 40, kWidth, kHeight - 40, hwnd, nullptr,
        g_app.inst, nullptr);
    // beta1.0.9 ROOT FIX: the share page must NOT be visible at build —
    // stacked pages made every page look broken.
    g_app.page_share = CreateWindowW(L"LhPage", L"",
        WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0, 40, kWidth, kHeight - 40, hwnd, nullptr,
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
    g_app.ics_ssid = MakeEdit(pc, TR(L"Select Wi-Fi to read",L"选择 Wi-Fi 读取"), 76, y, 150, 24, 0,
                              ES_AUTOHSCROLL | ES_READONLY);
    MakeLabel(pc, TR(L"passWord", L"热点密码"), 236, y + 4, 70, 20);
    g_app.ics_pass = MakeEdit(pc, TR(L"Not queried",L"尚未查询"), 296, y, 150, 24, 0,
                              ES_AUTOHSCROLL | ES_READONLY);

    // Read hotspot credentials only after explicit Wi-Fi sharing start.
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

static std::atomic<bool> g_local_query_busy{false};
static void RefreshTransferLocal(std::wstring target) {
    if (g_local_query_busy.exchange(true)) return;
    // Process Winsock is already initialized in wWinMain. No packet is sent
    // by UDP connect; only the selected local endpoint is queried off the UI.
    LaunchAppTask([target=std::move(target)] {
        char ip[64]{};
        SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock != INVALID_SOCKET) {
            sockaddr_in peer{}; peer.sin_family=AF_INET; peer.sin_port=htons(8765);
            if (inet_pton(AF_INET, Utf8(target).c_str(), &peer.sin_addr)==1 &&
                connect(sock, (sockaddr*)&peer, sizeof(peer))==0) {
                sockaddr_in local{}; int len=sizeof(local);
                if (getsockname(sock,(sockaddr*)&local,&len)==0)
                    inet_ntop(AF_INET,&local.sin_addr,ip,sizeof(ip));
            }
            closesocket(sock);
        }
        UiText(g_app.ft_local, ip[0] ? (Utf16(ip)+L":8765").c_str() :
            TR(L"Address unavailable",L"本机地址待检查"));
        g_local_query_busy.store(false);
    });
}
void SwitchPage(int which) {  // 0=conn 1=share
    g_app.active_page=which;
    ShowWindow(g_app.page_conn, which == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_app.page_share, which == 1 ? SW_SHOW : SW_HIDE);
    InvalidateRect(g_app.tab_conn,nullptr,FALSE);
    InvalidateRect(g_app.tab_share,nullptr,FALSE);
    if(which==1) RefreshTransferLocal(GetText(g_app.ft_pair_ip));
}

// ---- ICS share start/stop (02 panel; C++ orchestrates, WinRT tethering
// script + C++ ics module execute) ----

std::wstring RunPowerShell(const std::wstring& script, DWORD timeoutMs, bool* completed) {
    if(completed) *completed=false;
    // Runs via a temp .ps1 so (1) quoting layers cannot nest under each
    // other (a real "script error" source), and (2) the temp file name is a
    // GUID that is never printed, so the UI cannot report it as a failure.
    // v0.8.1: CREATE_NEW — the name is exclusive, so no other process can
    // replace the file between writing it and the elevated run (TOCTOU).
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring file = std::wstring(tmp) + L"lh_run_" +
        std::to_wstring(GetCurrentProcessId()) + L"_" +
        std::to_wstring(GetTickCount64()) + L".ps1";
    HANDLE hf = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return L"";
    std::string body = linkhelm::ToUtf8(L"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)\n" + script);
    DWORD w1 = 0, w2 = 0;
    const bool head_ok = WriteFile(hf, "\xEF\xBB\xBF", 3, &w1, nullptr) && w1 == 3;
    const bool body_ok = WriteFile(hf, body.c_str(), (DWORD)body.size(), &w2, nullptr) &&
                         w2 == body.size();
    CloseHandle(hf);
    if (!head_ok || !body_ok) { DeleteFileW(file.c_str()); return L""; }

    std::string out;
    DWORD code=STILL_ACTIVE;
    bool ok = linkhelm::RunChild(
        L"powershell.exe -NoProfile -NonInteractive "
        L"-ExecutionPolicy Bypass -File \"" + file + L"\"",
        true, timeoutMs, &out, &code);
    // The temp script must die even when the spawn itself failed.
    DeleteFileW(file.c_str());
    const bool success=ok && code==0;
    if(completed) *completed=success;
    else if(!success) return L"";
    // Preserve partial evidence for callers which explicitly check completion.
    if(out.empty()) return {};
    int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, out.data(), (int)out.size(), nullptr, 0);
    if(wn<=0) return {};
    std::wstring ws((size_t)wn, L'\0');
    if(!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, out.data(), (int)out.size(), ws.data(), wn))return {};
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
    DWORD code=STILL_ACTIVE;
    const bool completed=linkhelm::RunChild(L"\"" + exe + L"\" " + args, false, 15000,
                            &out,&code);
    if (!completed || code!=0) {
        if (error) *error = !completed ? L"ICS helper did not finish" :
            L"ICS helper exit="+std::to_wstring(code);
        return "";
    }
    return out;
}

static std::wstring g_hotspot_profile; // confirmed Off->On, serialized by ics_busy
static bool g_share_unknown=false; // unresolved mutation: never repeat; reconcile in Settings
static bool IsGuidText(const std::wstring& s) {
    const size_t off=s.size()==38 && s.front()==L'{' && s.back()==L'}' ? 1 : 0;
    if(s.size()!=36+2*off) return false;
    for(size_t i=0;i<36;++i){
        const wchar_t c=s[off+i];
        if(i==8 || i==13 || i==18 || i==23) { if(c!=L'-')return false; }
        else if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')||(c>=L'A'&&c<=L'F'))) return false;
    }
    return true;
}
// Encode a single Windows argv argument, including embedded JSON quotes.
static std::wstring QuoteChildArg(const std::wstring& text) {
    std::wstring out=L"\""; size_t slashes=0;
    for(wchar_t c:text){
        if(c==L'\\'){++slashes;continue;}
        if(c==L'\"')out.append(slashes*2+1,L'\\');
        else out.append(slashes,L'\\');
        slashes=0; out+=c;
    }
    out.append(slashes*2,L'\\'); out+=L'\"'; return out;
}
static void IcsUiOwned(bool owned) {
    UiEnable(g_app.ics_start,!owned && !g_share_unknown); UiEnable(g_app.ics_stop,owned && !g_share_unknown);
    UiEnable(g_app.ics_wifi,!owned || g_share_unknown); UiEnable(g_app.ics_eth,!owned && !g_share_unknown);
    UiEnable(g_app.ics_eth_combo,!owned && !g_share_unknown);
}
static bool PublishHotspotCredentials(const std::wstring& rep) {
    std::string ssid,pass;
    if(!sharing::Hex(TagValue(rep,L"SSID_HEX:"),ssid) || !sharing::Hex(TagValue(rep,L"PASS_HEX:"),pass)) return false;
    const auto ssidw=Utf16(ssid),passw=Utf16(pass);
    if(ssidw.empty() || passw.empty())return false;
    UiText(g_app.ics_ssid,ssidw.c_str());UiText(g_app.ics_pass,passw.c_str());
    return true;
}
// Read-only query, also usable while hotspot is Off. Explicit radio/tab action,
// never on initial startup or on the periodic status timer.
static void WorkerHotspotRead() {
    bool completed=false;
    const auto rep=RunPowerShell(std::wstring(kPsManager)+
        L"Write-Output ('PROFILE:'+$p.NetworkAdapter.NetworkAdapterId.ToString())\n"
        L"Write-Output ('STATE:'+$m.TetheringOperationalState.ToString())\n"+
        kPsCredentials+L"}\n",15000,&completed);
    const auto state=TagValue(rep,L"STATE:");
    const bool credentials=completed && PublishHotspotCredentials(rep);
    // A single Off sample cannot prove that a timed-out WinRT mutation will
    // never finish later. Keep the mutation guard until explicit reconciliation.
    const bool owned=!g_app.ics_state.empty()||!g_hotspot_profile.empty();
    if(g_share_unknown) UiText(g_app.ics_info,TR(L"Sharing unresolved; verify Settings, then restart app",L"共享待确认：检查系统设置后重启本程序"));
    else if(!credentials) UiText(g_app.ics_info,TR(L"Hotspot config unavailable (last values retained)",L"热点配置不可用（保留上次值）"));
    else if(state==L"Off") UiText(g_app.ics_info,TR(L"Hotspot off; config ready",L"热点未开启，配置已读取"));
    else if(!owned) UiText(g_app.ics_info,TR(L"External hotspot: unchanged",L"外部热点：未更改"));
    IcsUiOwned(owned);g_app.ics_busy.store(false);
}
static void RefreshHotspotConfig() {
    if(g_app.quitting.load() || g_app.ics_busy.exchange(true))return;
    LaunchAppTask(WorkerHotspotRead);
}
void WorkerIcsStart(bool wifi,std::wstring selected) {
    if(g_share_unknown || !g_app.ics_state.empty() || !g_hotspot_profile.empty()) {
        Log(L"[ics] existing or unresolved sharing; no second mutation");
        IcsUiOwned(!g_app.ics_state.empty()||!g_hotspot_profile.empty());g_app.ics_busy.store(false);return;
    }
    std::wstring outGuid;
    if(wifi) {
        Log(L"[ics] starting system hotspot (no extra ICS ENABLE)");
        bool completed=false;
        const auto rep=RunPowerShell(std::wstring(kPsManager)+kPsCredentials+
            L"$state=$m.TetheringOperationalState.ToString()\n"
            L"if($state -ne 'Off'){Write-Output ('EXTERNAL:'+$state);exit}\n"+
            kPsAwait+
            L"Write-Output ('REQUESTED:'+$p.NetworkAdapter.NetworkAdapterId.ToString())\n"
            L"Await-Tether ($m.StartTetheringAsync())\n"
            L"Write-Output ('STATE:'+$m.TetheringOperationalState.ToString())\n"+
            kPsCredentials+L"} else { Write-Output 'NO_PROFILE' }\n",35000,&completed);
        PublishHotspotCredentials(rep);
        const auto profile=TagValue(rep,L"REQUESTED:");
        const auto result=TagValue(rep,L"RESULT:"),state=TagValue(rep,L"STATE:");
        if(IsGuidText(profile) && sharing::OwnsStart(completed,result,state)) {
            g_hotspot_profile=profile;
            Log(L"[ics] owned hotspot confirmed; system sharing only");
            UiText(g_app.ics_info,TR(L"Hotspot on (system NAT)",L"热点已开启（系统共享）"));
        } else if(completed && !TagValue(rep,L"EXTERNAL:").empty()) {
            Log(L"[ics] external hotspot: unchanged");
            UiText(g_app.ics_info,TR(L"External hotspot: unchanged",L"外部热点：未更改"));
        } else {
            // A timed-out child process is NOT proof that the WinRT operation stopped.
            g_share_unknown=!completed || (IsGuidText(profile) && (result.empty() || result==L"Pending" || state!=L"Off"));
            Log(L"[ics] hotspot start not confirmed; no repeated operation");
            UiText(g_app.ics_info,g_share_unknown?TR(L"Hotspot unresolved; verify Settings, then restart app",L"热点待确认：检查系统设置后重启本程序"):
                TR(L"Hotspot start failed",L"热点启动失败"));
        }
        IcsUiOwned(!g_hotspot_profile.empty());g_app.ics_busy.store(false);return;
    }
    if(selected.empty()) {
        UiText(g_app.ics_info,TR(L"Pick an Ethernet adapter",L"请先选择以太网适配器"));
        IcsUiOwned(false);g_app.ics_busy.store(false);return;
    }
    outGuid=selected.substr(0,selected.find(L'|'));
    // normalize: upper-case, strip braces/spaces
    for (auto& c : outGuid) c = towupper(c);
    while (!outGuid.empty() && (outGuid.front() == L' ')) outGuid.erase(0, 1);
    while (!outGuid.empty() && outGuid.back() == L' ') outGuid.pop_back();
    if(outGuid.size()==38 && outGuid.front()==L'{' && outGuid.back()==L'}')
        outGuid=outGuid.substr(1,36);

    if(!IsGuidText(outGuid)) {
        Log(L"[ics] invalid output adapter GUID");
        IcsUiOwned(!g_hotspot_profile.empty()); g_app.ics_busy.store(false); return;
    }
    std::wstring error;
    const std::string out8 = RunIcsModule(L"ENABLE " + outGuid, &error);
    const bool skipped = out8.find("\"ics_skipped\":true") != std::string::npos;
    const bool owned_ics = out8.find("\"owned\":true") != std::string::npos;
    const bool recognized = out8.find("\"source_guid\":")!=std::string::npos &&
        out8.find("\"output_guid\":")!=std::string::npos &&
        out8.find("\"previous\":")!=std::string::npos;
    if(error.empty() && recognized && owned_ics && !skipped &&
       out8.find("\"error\"")==std::string::npos) {
        // Keep the helper's real rollback state (source, destination, previous).
        // Its DISABLE command is given one properly quoted JSON argument.
        size_t first=out8.find('{'), last=out8.rfind('}');
        if(first!=std::string::npos && last!=std::string::npos && last>=first)
            g_app.ics_state=Utf16(out8.substr(first,last-first+1));
    }
    const bool owned_now=!g_app.ics_state.empty() || !g_hotspot_profile.empty();
    if(!g_app.ics_state.empty()) {
        Log(L"[ics] owned sharing enabled");
        UiText(g_app.ics_info,TR(L"Sharing on",L"共享已开启"));
    } else {
        if(!error.empty() || out8.empty() || (owned_ics && !recognized)) {g_share_unknown=true;}
        Log(L"[ics] Ethernet sharing not owned/confirmed" + (error.empty()?L"":L": "+error));
        UiText(g_app.ics_info,TR(L"Ethernet sharing unconfirmed",L"以太网共享未确认"));
    }
    IcsUiOwned(owned_now);
    g_app.ics_busy.store(false);
}

void WorkerIcsStop() {
    if(g_share_unknown){
        Log(L"[ics] unresolved operation; no repeated mutation; reconcile in Windows settings");
        IcsUiOwned(!g_app.ics_state.empty()||!g_hotspot_profile.empty());g_app.ics_busy.store(false);return;
    }
    if (!g_app.ics_state.empty()) {
        std::wstring error;
        const auto result=RunIcsModule(L"DISABLE " + QuoteChildArg(g_app.ics_state), &error);
        if(error.empty() && result.find("\"ok\":true")!=std::string::npos)
            g_app.ics_state.clear();
        else {g_share_unknown=true;Log(L"[ics] owned ICS stop not confirmed; retained rollback state");}
    }
    // Ethernet-only and normal Connect/Disconnect cannot invoke WinRT stop.
    if (!g_hotspot_profile.empty()) {
        bool completed=false;
        const auto rep=RunPowerShell(LR"PS($ErrorActionPreference='Stop'
)PS"+std::wstring(L"$id='")+g_hotspot_profile+L"'\n"+
            LR"PS($p=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
if(-not $p -or -not $p.NetworkAdapter -or $p.NetworkAdapter.NetworkAdapterId.ToString() -ne $id){
  $matches=@([Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetConnectionProfiles() | Where-Object {$_.NetworkAdapter -and $_.NetworkAdapter.NetworkAdapterId.ToString() -eq $id})
  if($matches.Count -ne 1){Write-Output 'PROFILE_MISMATCH';exit};$p=$matches[0]
}
$m=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($p)
)PS"+kPsAwait+
            L"if($m.TetheringOperationalState.ToString() -eq 'On'){Await-Tether ($m.StopTetheringAsync())}\n"
            L"Write-Output ('STATE:'+$m.TetheringOperationalState.ToString())\n",35000,&completed);
        if(completed && TagValue(rep,L"STATE:")==L"Off") g_hotspot_profile.clear();
        else {g_share_unknown=true;Log(L"[ics] owned hotspot stop not confirmed; no other profile modified");}
    }
    const bool pending=!g_app.ics_state.empty() || !g_hotspot_profile.empty();
    if(pending) UiText(g_app.ics_info,TR(L"Sharing stop unconfirmed; verify Settings",L"共享停止未确认，请检查系统设置"));
    else {
        Log(L"[ics] owned sharing stopped (or none owned)");
        UiText(g_app.ics_info,TR(L"Sharing off",L"未开启共享"));
        // Retain last confirmed SSID/passphrase while sharing is off.
    }
    IcsUiOwned(pending); g_app.ics_busy.store(false);
}

static std::mutex g_eth_mtx;
static bool g_eth_ready=false;
static std::vector<std::wstring> g_eth_items;
static std::atomic<bool> g_eth_busy{false};
void RefreshEthList(){
    if(g_eth_busy.exchange(true))return;
    LaunchAppTask([]{
        std::string out=RunIcsModule(L"LIST_ETHERNET",nullptr);
        std::vector<std::wstring> items;
        size_t pos=0;
        while((pos=out.find("\"guid\":\"",pos))!=std::string::npos){
            size_t a=pos+8,b=out.find('"',a);if(b==std::string::npos)break;
            std::string guid=out.substr(a,b-a),name;
            size_t np=out.find("\"name\":\"",b);if(np!=std::string::npos){size_t x=np+8,y=out.find('"',x);if(y!=std::string::npos)name=out.substr(x,y-x);}
            items.push_back(Utf16(guid)+L" | "+Utf16(name));pos=b+1;
        }
        {std::lock_guard<std::mutex> l(g_eth_mtx);g_eth_items=std::move(items);g_eth_ready=true;}
        g_eth_busy.store(false);
    });
}
static void DrainEthList(){
    std::vector<std::wstring> items;
    {std::lock_guard<std::mutex> l(g_eth_mtx);if(!g_eth_ready)return;g_eth_ready=false;items.swap(g_eth_items);}
    if(g_app.quitting.load())return;
    SendMessageW(g_app.ics_eth_combo,CB_RESETCONTENT,0,0);
    for(auto& item:items)SendMessageW(g_app.ics_eth_combo,CB_ADDSTRING,0,(LPARAM)item.c_str());
    if(!items.empty())SendMessageW(g_app.ics_eth_combo,CB_SETCURSEL,0,0);
}

// Reconnect governor: manual reconnects are serialized below; nothing in
// here touches WLAN state.

// beta1.1.2: every access to g_app.exp goes through this lock. A retry loop
// and a user Disconnect used to race over the same unique_ptr -> crash.
static std::mutex g_exp_mtx;

static linkhelm::ExpConfig ReadConnConfig() {
    linkhelm::ExpConfig cfg;
    cfg.phone_ip = GetText(g_app.phone_ip);
    cfg.phone_port = _wtoi(GetText(g_app.phone_port).c_str());
    cfg.socks_user = GetText(g_app.phone_user);
    cfg.socks_pass = GetText(g_app.phone_pass);
    return cfg;
}

static bool StopEngineSafe() {
    std::lock_guard<std::mutex> lk(g_exp_mtx);
    if (!g_app.exp) return true;
    g_app.exp->Stop();
    if (!g_app.exp->IsDrained()) {
        return false;
    }
    g_app.exp.reset();
    return true;
}

static void WaitEngineDrain() {
    // Worker only. Never publish a false STOPPED or free a live Impl.
    // v0.8.1: bounded (10 min). An engine bug that never reaches IsDrained()
    // must not wedge "Quitting" forever — the retained resources are logged.
    const auto limit = std::chrono::steady_clock::now() +
                       std::chrono::seconds(600);
    while (!StopEngineSafe()) {
        if (std::chrono::steady_clock::now() > limit) {
            Log(L"[quit] engine drain timed out after 600s; forcing "
                L"shutdown (engine resources retained)");
            return;
        }
        Sleep(250);
    }
}

// One connection attempt. Never called on the UI thread.
static bool TryConnectOnce(const linkhelm::ExpConfig& cfg,
                           std::wstring* err) {
    std::lock_guard<std::mutex> lk(g_exp_mtx);
    if (g_app.exp) {                 // a previous attempt / dropped link
        g_app.exp->Stop();
        // v0.7.4: refuse a NEW generation while the old one still holds
        // detached tasks. Retrying in ~2s lets those tasks finish.
        if (!g_app.exp->IsDrained()) {
            if (err) *err = L"previous engine still draining, retry shortly";
            return false;
        }
        g_app.exp.reset();
    }
    g_app.exp = std::make_unique<linkhelm::ExpEngine>(
        [](const std::wstring& m) { Log(m); },
        [](const std::wstring& m) {
            if (g_app.conn_status)
                UiText(g_app.conn_status, LocalizeStatus(m).c_str());
        });
    return g_app.exp->Start(cfg, err, &g_app.abort_reconnect);
}

static void ConnectWithRetry(linkhelm::ExpConfig cfg) {
    // The UI sets reconnect_busy and clears abort BEFORE launching us.
    // A Disconnect/Quit queued just after Connect cannot lose cancellation.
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
            WaitEngineDrain();
            Log(L"[reconnect] stopped (user disconnect / shutdown)");
            break;
        }
        if (ok) {
            Log(L"[exp] connected (WinDivert + SOCKS5, no virtual adapter)");
            UiText(g_app.conn_status,
                   TR(L"Status: connected", L"状态：已连接"));
            UiEnable(g_app.conn_btn, FALSE);
            UiEnable(g_app.disc_btn, TRUE);
            break;
        }
        if (g_app.abort_reconnect.load() || g_app.quitting.load()) { WaitEngineDrain(); break; }
        Log(L"[exp] connect failed: " + err);
        StopEngineSafe();
        if (streak >= 10) {
            WaitEngineDrain();
            Log(L"[connect] 10 initial connection attempts failed; no more retries");
            UiEnable(g_app.conn_btn, TRUE);
            UiEnable(g_app.disc_btn, FALSE);
            UiText(g_app.conn_status,
                   TR(L"Status: not connected (10 initial attempts failed)",
                      L"状态：未连接（首次连接连续失败 10 次）"));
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
        WaitEngineDrain();
    g_app.reconnect_busy.store(false);
}

// A single UI manager owns lifecycle requests. Connection workers may drain,
// but the probe never stops itself and no runtime reconnect is scheduled.
static void RequestQuit() {
    if (g_app.quitting.exchange(true)) return;
    g_app.abort_reconnect.store(true);
    UiEnable(g_app.conn_btn, FALSE);
    UiEnable(g_app.disc_btn, FALSE);
    g_transfer_cancel.store(true);
    g_dns_probe_cancel.store(true);
    auto* receiver=g_app.ft_rx;g_app.ft_rx=nullptr;
    if(receiver)receiver->RequestStop();
    UiText(g_app.conn_status,TR(L"Quitting (draining tasks)…",L"退出中（等待任务排空）…"));
    Log(L"[quit] cleaning up network and owned background tasks");
    std::thread([receiver] {
        // No new GUI tasks after quitting is published. Receiver has one close owner.
        while(g_app.reconnect_busy.load()||g_app.disconnect_busy.load())Sleep(25);
        WaitEngineDrain();
        if(receiver)delete receiver;
        // v0.8.1: bounded task wait — a stuck worker must not keep the log
        // open (and the process alive) indefinitely.
        const auto tasks_limit=std::chrono::steady_clock::now()+std::chrono::seconds(60);
        while(g_app_tasks.load()&&std::chrono::steady_clock::now()<tasks_limit)Sleep(25);
        if(g_app_tasks.load())
            Log(L"[quit] app tasks still busy after 60s; continuing shutdown");
        if(!g_app.ics_state.empty()||!g_hotspot_profile.empty())WorkerIcsStop();
        if(g_share_unknown || !g_app.ics_state.empty()||!g_hotspot_profile.empty())
            Log(L"[quit] sharing state unresolved; inspect Windows sharing settings");
        Log(L"[quit] owned tasks drained; closing log");
        StopLogWriter();
        if(g_app.hwnd&&IsWindow(g_app.hwnd))PostMessageW(g_app.hwnd,WM_APP+15,0,0);
    }).detach();
}

static void WorkerDisconnect() {
    while (g_app.reconnect_busy.load()) Sleep(25);
    WaitEngineDrain();
    Log(L"[exp] disconnected, capture closed, all protocol budgets drained");
    if (!g_app.quitting.load()) {
        UiText(g_app.conn_status, TR(L"Status: not connected", L"状态：未连接"));
        UiEnable(g_app.conn_btn, TRUE);
        UiEnable(g_app.disc_btn, FALSE);
    }
    g_app.conn_busy.store(false);
    g_app.disconnect_busy.store(false);
}

static void RequestDisconnect() {
    if (g_app.quitting.load() || g_app.disconnect_busy.exchange(true)) return;
    g_app.abort_reconnect.store(true);
    g_dns_probe_cancel.store(true);
    UiEnable(g_app.conn_btn, FALSE);
    UiEnable(g_app.disc_btn, FALSE);
    UiText(g_app.conn_status, TR(L"Status: disconnecting…", L"状态：断开中…"));
    LaunchAppTask(WorkerDisconnect);
}

// Timer on the GUI thread; never wait for a worker holding g_exp_mtx.
// Read only the current engine while holding the same lock as Start/Stop.
static void PollLinkStop() {
    if (g_app.quitting.load() || g_app.disconnect_busy.load() || g_app.reconnect_busy.load()) return;
    bool stop = false;
    {
        std::unique_lock<std::mutex> lk(g_exp_mtx, std::try_to_lock);
        if (lk.owns_lock() && g_app.exp) stop = g_app.exp->ConsumeLinkStopRequest();
    }
    if (stop) {
        Log(L"[coord] manager accepted endpoint-loss/fatal-capture cleanup request; no reconnect");
        RequestDisconnect();
    }
}

static void RelaunchAfterDrain() {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring cmd = L"\"" + std::wstring(self) + L"\" --lh-restart";
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

// ---- file transfer worker ----
void WorkerSendFile(std::wstring target,std::wstring file,std::wstring uw,std::wstring pw) {
    const cancel_io::Scope cancellation({nullptr,&g_transfer_cancel});
    if (target.empty() || file.empty()) {
        Log(L"[ft] enter the target IP and pick a file");
        g_app.ft_busy.store(false);
        return;
    }
    // beta1.0.87 (restored beta1.0.95 — do NOT remove): transfers ride the
    // DIRECT hotspot link, never the TUN. Add a host route to the peer via
    bool route_added = false;  // v0.8.1: removed again after the transfer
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
                // v0.8.1: only add a host route for a validated peer IPv4,
                // verify the add actually succeeded, and REMOVE it when the
                // transfer ends (the v0.8.0 /32 route stayed forever and
                // contradicted the "routing table untouched" disclosure).
                bool peer_ip_ok = false;
                {
                    in_addr probe{};
                    peer_ip_ok = inet_pton(AF_INET, Utf8(target).c_str(),
                                           &probe) == 1;
                }
                if (ip && peer_ip_ok && !g_transfer_cancel.load()) {
                    std::wstring add = L"route add " + target +
                                       L" mask 255.255.255.255 " +
                                       Utf16(gw) + L" metric 1";
                    DWORD rcode = 0;
                    if (linkhelm::RunChild(add, true, 5000, nullptr, &rcode) &&
                        rcode == 0) {
                        route_added = true;
                        Log(L"[ft] peer pinned to the direct link via " +
                            Utf16(gw));
                    } else {
                        Log(L"[ft] host route add failed (code " +
                            std::to_wstring(rcode) +
                            L"); sending as-is via " + Utf16(gw));
                    }
                } else if (!ip) {
                    Log(L"[ft] default gateway not found; sending as-is");
                } else if (!peer_ip_ok) {
                    Log(L"[ft] peer address not IPv4; skip host route, sending as-is");
                }
        }
    }
    linkhelm::FileTransfer ft([](const std::wstring& m) { Log(L"[ft] " + m); });
    auto progress = [](unsigned long long sent, unsigned long long total) {
        static unsigned long long lastPost = 0;
        if (sent < lastPost || sent - lastPost >= 1024 * 1024 || sent == total) {
            lastPost = sent;
            wchar_t buf[128];
            swprintf(buf, 127, L"Progress: %.1f / %.1f MB",
                     sent / 1048576.0, total / 1048576.0);
            if (g_app.ft_progress) UiText(g_app.ft_progress, buf);
        }
    };
    std::string ip8 = Utf8(target);
    if (uw.empty()) uw = L"linkhelm01";
    if (pw.empty()) pw = L"k7h2m9x4qa";
    bool ok = !g_transfer_cancel.load() && ft.SendFile(ip8, 8765, Utf8(uw), Utf8(pw), file, progress);
    // v0.8.1: best-effort removal of the transfer host route we added.
    if (route_added) {
        linkhelm::RunChild(L"route delete " + target, true, 5000, nullptr,
                           nullptr);
    }
    if (g_app.ft_progress)
        UiText(g_app.ft_progress, TR(ok ? L"Sent OK" : L"Send failed",
                                     ok ? L"发送完成 ✓" : L"发送失败"));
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
            // Initialize only the real autostart control of this window.
            HWND autoChk = GetDlgItem(h,(int)Ctl::TglAutostart);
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
            if (autoChk) {
                SetPropW(autoChk, L"lhOn", (HANDLE)(autoOn ? 1 : 0));
                InvalidateRect(autoChk, nullptr, TRUE);
            }
            return 0;
        }
        case WM_DRAWITEM: {
            DRAWITEMSTRUCT* d = (DRAWITEMSTRUCT*)l;
            if (d && d->CtlType == ODT_STATIC) {
                HANDLE st = GetPropW(d->hwndItem, L"lhOn");
                if (d->itemID == (UINT)Ctl::TglAutostart) {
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
                if (id != (int)Ctl::TglAutostart) return 0;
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
                        // v0.8.1: quote the path — an unquoted Run entry with
                        // spaces ("C:\Program Files\...") is parsed as
                        // "C:\Program.exe ..." at logon (classic hijack).
                        std::wstring runCmd = L"\"" + std::wstring(selfA) + L"\"";
                        if (RegCreateKeyExW(HKEY_CURRENT_USER,
                                            L"Software\\Microsoft\\Windows"
                                            L"\\CurrentVersion\\Run", 0,
                                            nullptr, 0, KEY_SET_VALUE, nullptr,
                                            &rk, nullptr) == ERROR_SUCCESS) {
                            RegSetValueExW(rk, L"LinkHelm", 0, REG_SZ,
                                           (const BYTE*)runCmd.c_str(),
                                           (DWORD)((runCmd.size() + 1) *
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
                    g_app.restart_after_quit = true;
                    DestroyWindow(h);
                    RequestQuit();
                    return 0;
                }
                // (IDs 22/23 handled nothing since the toggles moved to
                // Ctl::TglAutostart — branches removed in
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
    // v0.8.1: after an explorer restart the tray icon is silently gone and
    // the shell broadcasts TaskbarCreated — re-add it, otherwise a window
    // hidden to tray becomes unreachable for good ("托盘消失，后台没退").
    static const UINT kTaskbarCreated =
        RegisterWindowMessageW(L"TaskbarCreated");
    if (msg == kTaskbarCreated && g_app.tray) {
        g_app.tray->Remove();          // icon handle is stale after restart
        g_app.tray_ready = g_app.tray->Install();
        if (!g_app.tray_ready)
            Log(L"[tray] icon re-add after taskbar restart failed");
        return 0;
    }
    // Tray icon messages arrive here: forward them, everything else is ours.
    if (g_app.tray && g_app.tray->HandleIconMessage(msg, wp, lp)) return 0;
    switch (msg) {
        case WM_CREATE:
            BuildUi(hwnd);
            SetTimer(hwnd, 78, 1000, nullptr);
            SetTimer(hwnd, 79, 100, nullptr);
            return 0;
        case WM_TIMER:
            if (wp == 78) { PollLinkStop(); return 0; }
            if (wp == 79) {
                DrainUi(); DrainEthList();
                static ULONGLONG last_log_ui=0;
                const ULONGLONG now=GetTickCount64();
                if(IsWindowVisible(hwnd) && !IsIconic(hwnd) && g_app.active_page==0 &&
                   now-last_log_ui>=250) { last_log_ui=now; DrainLogQueue(); }
                return 0;
            }
            break;
        case WM_COMMAND:
            if (g_app.quitting.load()) return 0;
            switch (LOWORD(wp)) {
                case (int)Ctl::TabConn:
                case (int)Ctl::TabShare:
                    if (HIWORD(wp) == BN_CLICKED) {
                        SwitchPage(LOWORD(wp) == (int)Ctl::TabConn ? 0 : 1);
                        if(LOWORD(wp)==(int)Ctl::TabConn && SendMessageW(g_app.ics_wifi,BM_GETCHECK,0,0)==BST_CHECKED) RefreshHotspotConfig();
                    }
                    return 0;
                case (int)Ctl::ConnBtn:
                    if (g_app.quitting.load() || g_app.disconnect_busy.load() ||
                        g_app.reconnect_busy.load() || g_app.conn_busy.exchange(true)) return 0;
                    g_app.abort_reconnect.store(false);
                    g_app.reconnect_busy.store(true);
                    UiEnable(g_app.conn_btn, FALSE);
                    UiText(g_app.conn_status, TR(L"Status: connecting…", L"状态：连接中…"));
                    // beta1.1.3: Disconnect must stay live for the WHOLE
                    UiEnable(g_app.disc_btn, TRUE);
                    {
                        // read the fields on the UI thread, then hand a copy
                        // to the governed retry worker (no cross-thread HWND)
                        auto cfg = ReadConnConfig();
                        if(cfg.phone_port<1 || cfg.phone_port>65535) {
                            g_app.reconnect_busy.store(false); g_app.conn_busy.store(false);
                            UiEnable(g_app.conn_btn,TRUE); UiEnable(g_app.disc_btn,FALSE);
                            UiText(g_app.conn_status,TR(L"Invalid port (1–65535)",L"端口无效（1–65535）"));
                            return 0;
                        }
                        LaunchAppTask([cfg] { ConnectWithRetry(cfg); });
                    }
                    return 0;
                case (int)Ctl::DiscBtn:
                    RequestDisconnect();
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
                    g_transfer_cancel.store(false);
                    LaunchAppTask([target=GetText(g_app.ft_pair_ip),file=GetText(g_app.ft_file),
                        uw=GetText(g_app.phone_user),pw=GetText(g_app.phone_pass)]{WorkerSendFile(target,file,uw,pw);});
                    return 0;
                case (int)Ctl::IcsStartBtn: {
                    if (g_app.ics_busy.exchange(true)) return 0;
                    UiEnable(g_app.ics_start,FALSE);UiEnable(g_app.ics_stop,FALSE);
                    bool wifi=SendMessageW(g_app.ics_wifi,BM_GETCHECK,0,0)==BST_CHECKED;
                    std::wstring selected;
                    if(!wifi){
                        int i=(int)SendMessageW(g_app.ics_eth_combo,CB_GETCURSEL,0,0);
                        if(i>=0){int n=(int)SendMessageW(g_app.ics_eth_combo,CB_GETLBTEXTLEN,i,0);
                            if(n>=0 && n<=4096){selected.resize(n+1);
                                int got=(int)SendMessageW(g_app.ics_eth_combo,CB_GETLBTEXT,i,(LPARAM)selected.data());
                                if(got>=0 && got<=n)selected.resize(got);else selected.clear();}}
                    }
                    LaunchAppTask([wifi,selected]{WorkerIcsStart(wifi,selected);});
                    return 0;
                }
                case (int)Ctl::IcsStopBtn:
                    if (g_app.ics_busy.exchange(true)) return 0;
                    UiEnable(g_app.ics_start,FALSE);UiEnable(g_app.ics_stop,FALSE);
                    LaunchAppTask([]{WorkerIcsStop();});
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
                        UiText(g_app.ics_info, TR(L"Reading hotspot configuration...", L"读取热点配置…"));
                        RefreshHotspotConfig();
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
                    if(!g_app.conn_busy.load()||g_app.reconnect_busy.load()||g_app.disconnect_busy.load()){
                        udp_probe_running.store(false);Log(L"[dns] check skipped: engine not ready");return 0;
                    }
                    g_dns_probe_cancel.store(false);
                    LaunchAppTask([] {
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
                        const auto o = linkhelm::dns::ProbeUdp(pool, id ? id : 1, 15000, &g_dns_probe_cancel);
                        if (o.ok) {
                            Log(L"[dns] DNS forwarding OK - " + Utf16(o.server) +
                                L" replied in " + std::to_wstring(o.latency_ms) +
                                L"ms (via SOCKS5 TCP relay when connected; not a raw UDP test)");
                        } else {
                            Log(L"[dns] check failed: " + Utf16(o.reason) +
                                (o.server.empty() ? L"" : L" via " + Utf16(o.server)) +
                                L" (not connected or no DNS forwarding path)");
                        }
                    });
                    return 0;
                }
                case (int)Ctl::SettingsBtn: {
                    // beta1.0.86: py-style dark settings window (cards:
                    // Language / Start at login / Auto-reconnect / Transfer cap)
                    HWND sw = CreateWindowExW(0, L"LhSettingsWindow",
                        TR(L"LinkHelm Settings", L"LinkHelm 设置"),
                        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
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
                        // v0.8.1: cached font — every settings open used to
                        // leak one HFONT (GDI object limit is 10k/process).
                        HFONT bf = CachedFont(18, FW_SEMIBOLD);
                        SendMessageW(l1, WM_SETFONT, (WPARAM)bf, TRUE);
                    }
                    HWND hint1 = CreateWindowW(L"STATIC",
                        TR(L"Applies after a quick restart.",
                           L"界面语言，快速重启后生效。"),
                        WS_CHILD | WS_VISIBLE, 28, 52, 380, 20, sw, nullptr,
                        g_app.inst, nullptr);
                    HWND langEn = CreateWindowW(L"BUTTON", L"English",
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON | WS_GROUP,
                        28, 86, 110, 26, sw, (HMENU)(INT_PTR)20, g_app.inst,
                        nullptr);
                    HWND langZh = CreateWindowW(L"BUTTON", L"中文",
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON,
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
                        TR(L"Runtime auto-reconnect disabled",
                           L"运行期自动重连已停用"),
                        WS_CHILD | WS_VISIBLE,
                        26, 352, 420, 36, sw, nullptr,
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
                    SendMessageW(sw, WM_APP + 30, 0, 0);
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
                              L"· LinkCoord 统一接纳与排空；StopOnLinkLoss=1 默认确认掉线后停止，不自动重连。\n"
                              L"· TCP/DNS/UDP 统一生命周期接纳，UDP 先取得名额再初始化。\n"
                              L"· 默认六组 × 50 共享 TCP/UDP I/O；仅 Dial 和 IO。\n"
                              L"· 保留 SOCKS5、NAT、DNS 池、捕获过滤及原有打包流程。\n"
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
                              L"\u00b7 LinkCoord coordinates lifecycle; default StopOnLinkLoss=1, no runtime reconnect.\n"
                              L"\u00b7 Unified TCP/DNS/UDP lifecycle admission; reserve before UDP INIT.\n"
                              L"\u00b7 Default: six 50-session shared TCP/UDP I/O workers; Dial and IO only.\n"
                              L"\u00b7 SOCKS5, NAT, DNS pool, capture filter and packaging retained.\n"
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
                    LaunchAppTask([ip,uw2=GetText(g_app.phone_user),pw2=GetText(g_app.phone_pass)]() mutable {
                        const cancel_io::Token token{nullptr,&g_app.quitting};
                        // v0.8.1: validate first — inet_pton failure leaves
                        // sin_addr as 0.0.0.0, which Windows connects to
                        // 127.0.0.1 ("pairing" with ourselves).
                        sockaddr_in a{};
                        a.sin_family = AF_INET;
                        a.sin_port = htons(8765);
                        if (inet_pton(AF_INET, Utf8(ip).c_str(), &a.sin_addr) != 1) {
                            Log(L"[ft] invalid peer address: " + ip);
                            UiText(g_app.ft_progress, TR(L"Invalid peer IP", L"对方 IP 无效"));
                            return;
                        }
                        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
                        if (s==INVALID_SOCKET || !cancel_io::Connect(s,(sockaddr*)&a,sizeof(a),
                                cancel_io::Clock::now()+std::chrono::seconds(6),token)) {
                            closesocket(s);
                            Log(L"[ft] cannot reach " + ip);
                            UiText(g_app.ft_progress, TR(L"Cannot reach the peer", L"无法连接对方"));
                            return;
                        }
                        if (uw2.empty()) uw2 = L"linkhelm01";
                        if (pw2.empty()) pw2 = L"k7h2m9x4qa";
                        std::string req = "PAIR " + Utf8(uw2) + " " +
                                          Utf8(pw2) + "\n";
                        auto until=cancel_io::Clock::now()+std::chrono::seconds(6);
                        auto w=cancel_io::Transfer(s,req.data(),(int)req.size(),true,until,token);
                        char buf[64]{};
                        auto rr=w.ok()?cancel_io::Transfer(s,buf,6,false,until,token):cancel_io::Result{cancel_io::Kind::Error,0,0};
                        int n=rr.ok()?rr.bytes:0;
                        closesocket(s);
                        if (n > 0 && strncmp(buf, "PAIRED", 6) == 0) {
                            Log(L"[ft] paired with " + ip);
                            UiText(g_app.ft_progress, TR(L"Paired. Pick a file, or Receive.",
                                   L"已配对。可发送或接收。"));
                        } else {
                            Log(L"[ft] pair refused");
                            UiText(g_app.ft_progress, TR(L"Peer did not confirm", L"对端未确认配对"));
                        }
                    });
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
                    if(g_receiver_stopping.load())return 0;
                    if(g_app.ft_rx && g_app.ft_rx->Running()){g_app.ft_rx->ArmOneFile();return 0;}
                    if(g_app.ft_rx){delete g_app.ft_rx;g_app.ft_rx=nullptr;}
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
                    g_transfer_cancel.store(true);
                    if (g_app.ft_rx) {
                        auto* rx=g_app.ft_rx;g_app.ft_rx=nullptr;g_receiver_stopping.store(true);
                        LaunchAppTask([rx]{delete rx;g_receiver_stopping.store(false);});
                    }
                    UiText(g_app.ft_progress, TR(L"Cancelled.", L"已取消。"));
                    return 0;
                }
                default: return 0;
            }
        case WM_APP + 13: DrainLogQueue(); return 0;  // beta1.0.96 log drain
        case WM_APP + 15: // worker verified actual engine drain
            if (g_app.tray) g_app.tray->Remove();
            if (g_app.restart_after_quit) RelaunchAfterDrain();
            DestroyWindow(hwnd);
            return 0;
        case WM_CLOSE:
            // Close hides only. Tray Quit is the explicit cleanup operation.
            if(!g_app.quitting.load()){
                if(g_app.tray_ready)ShowWindow(hwnd,SW_HIDE);
                else RequestQuit(); // never hide an unreachable window
            }
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd, 78);KillTimer(hwnd,79);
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

    g_app.inst = inst;g_ui_tid=GetCurrentThreadId();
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
        // Never bypass the singleton, even on a requested relaunch.
    }
    if (already) {
        HWND prev = FindWindowW(L"LinkHelmExpWindow", nullptr);
        if (prev) {
            // v0.8.1: activation hardening. SW_RESTORE alone can leave the
            // old window hidden behind the cross-process foreground lock,
            // which read as "the old window vanished while the process
            // lives on". The TOPMOST toggle reliably surfaces any window
            // state (minimized, hidden-to-tray, background).
            if (IsIconic(prev)) ShowWindow(prev, SW_RESTORE);
            SetWindowPos(prev, HWND_TOPMOST, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            SetWindowPos(prev, HWND_NOTOPMOST, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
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
    StartLogWriter();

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
                                    WS_MINIMIZEBOX | WS_CLIPCHILDREN,
                                CW_USEDEFAULT, CW_USEDEFAULT, kWidth, kHeight,
                                nullptr, nullptr, inst, nullptr);
    if (!hwnd) {while(g_app_tasks.load())Sleep(25);StopLogWriter();WSACleanup();return 1;}
    g_app.hwnd = hwnd;

    // Tray: created on a dedicated thread-safe queue; the icon has its own
    // hidden window so it can never block the UI thread.
    static linkhelm::Tray tray(hwnd, inst, L"LinkHelm");
    g_app.tray = &tray;
    tray.SetLanguage(g_lang_zh);  // beta1.0.95: tray menu follows app language
    g_app.tray_ready=tray.Install();
    if (!g_app.tray_ready) {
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
        if (g_app.tray && !g_app.quitting.load()) {
            switch (g_app.tray->Pump()) {
                case linkhelm::TrayAction::ShowWindow:
                    ShowWindow(hwnd, IsIconic(hwnd)?SW_RESTORE:SW_SHOW);
                    SetForegroundWindow(hwnd);
                    break;
                case linkhelm::TrayAction::HideToTray:
                    ShowWindow(hwnd, SW_HIDE);
                    break;
                case linkhelm::TrayAction::Settings:
                    ShowWindow(hwnd, IsIconic(hwnd)?SW_RESTORE:SW_SHOW);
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
    StopLogWriter();
    if(single){ReleaseMutex(single);CloseHandle(single);}
    WSACleanup();
    return 0;
}
