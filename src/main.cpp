// WinPager entry point: window, Direct3D 11, message loop, start-up/shut-down,
// and a headless --selftest that drives the real subsystems.
#include "app.h"
#include "expansion.h"
#include "location.h"
#include "oui.h"
#include "ui.h"
#include "uitest.h"
#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include <d3d11.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>
#include <algorithm>
#include <cstdio>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

using namespace wp;

namespace {

const wchar_t* kWndClass = L"WinPagerPagerWindow";

ID3D11Device* gDev = nullptr;
ID3D11DeviceContext* gCtx = nullptr;
IDXGISwapChain* gSwap = nullptr;
ID3D11RenderTargetView* gRtv = nullptr;
bool gOccluded = false;
UINT gResizeW = 0, gResizeH = 0;

// ---- notification-area (tray) icon
constexpr UINT WM_TRAYICON = WM_APP + 1;
UINT gMsgShow = 0;            // "WinPager.Show": a second copy asks this one to come forward
UINT gMsgTaskbarCreated = 0;  // Explorer restarted: put the tray icon back
bool gInTray = false;
bool gUitest = false;
bool gTrayAsked = false;
constexpr int kHotkeyId = 1; // Ctrl+Shift+P
int gHotkey = 0;              // 1 registered, -1 taken, 0 off

bool TrayIcon(DWORD op) {
    static HICON icon = (HICON)LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON,
                                          GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = G().hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = icon;
    lstrcpynW(nid.szTip, L"WinPager - click to open", ARRAYSIZE(nid.szTip));
    BOOL ok = Shell_NotifyIconW(op, &nid);
    if (ok && op == NIM_ADD) {
        nid.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &nid);
    }
    return ok != FALSE;
}

void TrayMenu(HWND hwnd, int x, int y) {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, 1, L"Open WinPager");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, 2, L"Shut down WinPager");
    SetMenuDefaultItem(m, 1, FALSE);
    SetForegroundWindow(hwnd); // so the menu closes when you click elsewhere
    int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, x, y, 0, hwnd, nullptr);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(m);
    if (cmd == 1) RestoreWindow();
    else if (cmd == 2) PostMessageW(hwnd, WM_CLOSE, 0, 0);
}

void CreateRtv() {
    ID3D11Texture2D* back = nullptr;
    if (SUCCEEDED(gSwap->GetBuffer(0, IID_PPV_ARGS(&back))) && back) {
        gDev->CreateRenderTargetView(back, nullptr, &gRtv);
        back->Release();
    }
}

void ReleaseRtv() {
    if (gRtv) { gRtv->Release(); gRtv = nullptr; }
}

bool CreateDevice(HWND hwnd, std::string& err) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL got;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 3,
                                               D3D11_SDK_VERSION, &sd, &gSwap, &gDev, &got, &gCtx);
    if (hr == DXGI_ERROR_UNSUPPORTED || FAILED(hr)) // no usable GPU (remote desktop, VM): software
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 3, D3D11_SDK_VERSION,
                                           &sd, &gSwap, &gDev, &got, &gCtx);
    if (FAILED(hr)) {
        err = Fmt("Direct3D 11 could not start (0x%08lX).", (unsigned long)hr);
        return false;
    }
    // We handle Alt+Enter ourselves (not at all): no exclusive full-screen for a pager.
    IDXGIFactory* fac = nullptr;
    if (SUCCEEDED(gSwap->GetParent(IID_PPV_ARGS(&fac))) && fac) {
        fac->MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
        fac->Release();
    }
    CreateRtv();
    return true;
}

// --uitest: save the frame that was just drawn (before Present) as a PNG.
bool SaveBackBuffer(const fs::path& file) {
    ID3D11Texture2D* back = nullptr;
    if (FAILED(gSwap->GetBuffer(0, IID_PPV_ARGS(&back))) || !back) return false;
    D3D11_TEXTURE2D_DESC d;
    back->GetDesc(&d);
    d.Usage = D3D11_USAGE_STAGING;
    d.BindFlags = 0;
    d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    d.MiscFlags = 0;
    ID3D11Texture2D* st = nullptr;
    bool ok = false;
    if (SUCCEEDED(gDev->CreateTexture2D(&d, nullptr, &st)) && st) {
        gCtx->CopyResource(st, back);
        D3D11_MAPPED_SUBRESOURCE m;
        if (SUCCEEDED(gCtx->Map(st, 0, D3D11_MAP_READ, 0, &m))) {
            ok = WritePngRgba(file, (int)d.Width, (int)d.Height, static_cast<const uint8_t*>(m.pData), m.RowPitch);
            gCtx->Unmap(st, 0);
        }
        st->Release();
    }
    back->Release();
    return ok;
}

void DestroyDevice() {
    ReleaseRtv();
    if (gSwap) { gSwap->Release(); gSwap = nullptr; }
    if (gCtx) { gCtx->Release(); gCtx = nullptr; }
    if (gDev) { gDev->Release(); gDev = nullptr; }
}

void SaveConfigNow() {
    App& g = G();
    Config c;
    {
        std::lock_guard<std::mutex> lk(g.cfgMx);
        c = g.cfg;
        g.cfgDirty = false;
    }
    SaveConfig(c, AppPath("config.ini"));
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp_, LPARAM lp) {
    if (ImGui::GetCurrentContext() && ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp_, lp)) return 1;
    if (gMsgShow && msg == gMsgShow) {
        RestoreWindow();
        return 0;
    }
    if (gMsgTaskbarCreated && msg == gMsgTaskbarCreated) {
        if (gInTray) TrayIcon(NIM_ADD);
        return 0;
    }
    switch (msg) {
    case WM_HOTKEY:
        if (wp_ == kHotkeyId) ToggleWindow();
        return 0;
    case WM_TRAYICON:
        switch (LOWORD(lp)) {
        case NIN_SELECT:
        case NIN_KEYSELECT:
        case NIN_BALLOONUSERCLICK:
        case WM_LBUTTONDBLCLK: RestoreWindow(); break;
        case WM_CONTEXTMENU: TrayMenu(hwnd, GET_X_LPARAM(wp_), GET_Y_LPARAM(wp_)); break;
        }
        return 0;
    case WM_NCHITTEST: {
        POINT pt{(short)LOWORD(lp), (short)HIWORD(lp)};
        ScreenToClient(hwnd, &pt);
        RECT rc;
        GetClientRect(hwnd, &rc);
        if (!PtInRect(&rc, pt)) return HTNOWHERE;
        return UiIsInteractive(pt.x, pt.y) ? HTCLIENT : HTCAPTION;
    }
    case WM_NCRBUTTONUP:
        if (wp_ == HTCAPTION) { // right-click on the case: the window menu (Move, Minimize, Close)
            HMENU m = GetSystemMenu(hwnd, FALSE);
            int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, (short)LOWORD(lp), (short)HIWORD(lp), 0, hwnd, nullptr);
            if (cmd) PostMessageW(hwnd, WM_SYSCOMMAND, cmd, 0);
            return 0;
        }
        break;
    case WM_SIZE:
        if (wp_ != SIZE_MINIMIZED) {
            gResizeW = LOWORD(lp);
            gResizeH = HIWORD(lp);
        }
        return 0;
    case WM_EXITSIZEMOVE: {
        RECT r;
        GetWindowRect(hwnd, &r);
        UiOnWindowMoved(r.left, r.top);
        return 0;
    }
    case WM_DPICHANGED: {
        RECT* r = reinterpret_cast<RECT*>(lp);
        SetWindowPos(hwnd, nullptr, r->left, r->top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        int k = UiPickScale(hwnd, G().cfg.lcdScale);
        int w, h;
        UiChassisSize(k, w, h);
        UiSetScale(k);
        SetWindowPos(hwnd, nullptr, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((wp_ & 0xFFF0) == SC_KEYMENU) return 0; // Alt would open the window menu and steal keys
        if ((wp_ & 0xFFF0) == SC_MAXIMIZE) return 0;
        if ((wp_ & 0xFFF0) == SC_MINIMIZE && G().Cfg().minimizeToTray) { // taskbar / window menu minimize
            MinimizeWindow();
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gHotkey == 1) {
            UnregisterHotKey(hwnd, kHotkeyId);
            gHotkey = 0;
        }
        if (gInTray) {
            TrayIcon(NIM_DELETE);
            gInTray = false;
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp_, lp);
}

void EnsureFolders() {
    std::error_code ec;
    for (const char* d : {"loot", "loot\\captures", "loot\\recon", "loot\\payloads", "loot\\alerts", "loot\\wids",
                          "loot\\wids\\import", "loot\\wids\\reports", "payloads", "payloads\\user", "payloads\\recon",
                          "payloads\\alerts", "assets"})
        fs::create_directories(AppPath(d), ec);
}

void StartBackground() {
    App& g = G();
    WriteDefaultRingtones();
    WriteDefaultPayloads();
    LoadWatchlist();
    WidsStart();
    g.Spawn([] {
        G().ouiBusy = true;
        if (!OuiDb::I().Load(OuiFile())) G().Log("vendor list: assets\\oui.txt missing or empty - using built-in names");
        G().Log(Fmt("vendor list: %zu entries", OuiDb::I().Count()));
        G().ouiBusy = false;
    });
    g.Spawn([] { LoadNpcap(); });
    StartReconWorker();
    StartAlertWorker();
}

void Shutdown(bool saveConfig) {
    App& g = G();
    g.quitting = true;
    StopPayload();
    StopCapture();
    AudioStop();
    g.JoinAll();
    if (saveConfig) SaveConfigNow(); // the self-test never touches the user's settings
    g.Log("WinPager closed");
}

// ------------------------------------------------------------- self-test
struct SelfTest {
    std::string out;
    int fails = 0;
    void Line(const std::string& s) { out += s + "\r\n"; }
    void Check(bool ok, const std::string& what, const std::string& detail = "") {
        if (!ok) fails++;
        Line(std::string(ok ? "PASS " : "FAIL ") + what + (detail.empty() ? "" : "  -  " + detail));
    }
};

int RunSelfTest() {
    App& g = G();
    g.headless = true;
    SelfTest t;
    t.Line(Fmt("WinPager %s self-test  %s", kAppVersion, DateTimeText(UnixNow()).c_str()));
    t.Line("folder: " + PathToUtf8(AppDir()));
    t.Line(std::string("admin: ") + (g.elevated ? "yes" : "no"));
    t.Line("");

    // config round trip
    Config c1;
    c1.theme = 2;
    c1.volume = 35;
    c1.alertTone = "chirp";
    c1.captureAdapter = "\\Device\\NPF_{X}";
    Config c2;
    ConfigFromText(c2, ConfigToText(c1));
    t.Check(c2.theme == 2 && c2.volume == 35 && c2.alertTone == "chirp" && c2.captureAdapter == c1.captureAdapter,
            "config.ini write/read");

    // PIN hashing
    std::string salt, hash;
    bool made = MakePinHash("4321", salt, hash);
    t.Check(made && CheckPin("4321", salt, hash) && !CheckPin("1234", salt, hash), "PIN lock hash", made ? salt.substr(0, 8) + "..." : "");

    // ringtones
    int toneOk = 0;
    std::vector<std::string> tones = ListRingtones();
    for (const std::string& name : tones) {
        std::vector<Note> n;
        std::string err;
        if (LoadTune(name, n, &err) && !n.empty()) toneOk++;
        else t.Line("  ringtone " + name + ": " + err);
    }
    t.Check(!tones.empty() && toneOk == (int)tones.size(), "ringtones", Fmt("%d of %zu parse", toneOk, tones.size()));

    // vendor database
    for (int i = 0; i < 300 && g.ouiBusy; i++) Sleep(50);
    uint8_t cisco[6] = {0x00, 0x00, 0x0C, 0x12, 0x34, 0x56};
    uint8_t random[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    Vendor v = OuiDb::I().Find(cisco);
    t.Check(OuiDb::I().Count() > 30000 && v.shortName == "Cisco", "vendor database",
            Fmt("%zu entries, 00:00:0C = %s, 02:.. = %s", OuiDb::I().Count(), v.shortName.c_str(),
                OuiDb::I().Find(random).shortName.c_str()));

    // WIDS rules on the built-in sample (made-up frames and addresses)
    {
        std::vector<uint8_t> bytes = MakePcap(127, WidsSamplePackets());
        size_t pos = 0;
        PcapReader r([&](uint8_t* d, size_t n) {
            size_t k = std::min(n, bytes.size() - pos);
            if (k) memcpy(d, bytes.data() + pos, k);
            pos += k;
            return k;
        });
        WidsOptions o;
        o.trusted = WidsSampleTrusted();
        WidsFileResult res = WidsCheckFile(r, o, nullptr, "sample");
        std::set<std::string> kinds;
        for (const WidsEvent& e : res.events) kinds.insert(e.type);
        t.Check(res.error.empty() && res.events.size() == 16 && kinds.size() == 10, "WIDS rules (built-in sample)",
                Fmt("%zu findings of %zu kinds in %llu frames", res.events.size(), kinds.size(),
                    (unsigned long long)res.wifiFrames));
        size_t trusted, problems;
        {
            std::lock_guard<std::mutex> lk(g.widsMx);
            trusted = g.wids.trusted.size();
            problems = g.wids.trustProblems.size();
        }
        std::error_code ec;
        t.Check(problems == 0 && fs::is_directory(WidsDir(), ec), "WIDS trusted list and folder",
                Fmt("%zu trusted, %zu unreadable lines", trusted, problems));
    }

    // expansion catalog (modular RF / hardware add-ons)
    {
        bool ok = ExpCatalog().size() >= 20 && MatchUsbDevice(0x0bda, 0x2838) && MatchUsbDevice(0x2341, 0x9999) &&
                  !MatchUsbDevice(0x1234, 0x5678);
        for (const ExpDevice& d : ExpCatalog()) ok = ok && !ToolsFor(d).empty();
        size_t found = ExpScanHardware().size(); // real USB devices on this PC (0 is fine)
        t.Check(ok, "expansion catalog", Fmt("%zu devices known, %zu add-ons plugged in now", ExpCatalog().size(), found));
    }

    // recon
    uint64_t gen;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        gen = g.recon.gen;
    }
    RequestScan(true);
    bool scanned = WaitForScan(gen, 25000, nullptr);
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        const ReconState& r = g.recon;
        std::string detail = r.problem != ReconProblem::None ? r.problemText : Fmt("%zu access points on %s", r.aps.size(), r.adapter.c_str());
        t.Check(scanned && r.problem == ReconProblem::None && !r.aps.empty(), "Wi-Fi scan (recon)", detail);
        for (const ApInfo& a : r.aps)
            t.Line(Fmt("     %-24s %s  ch%-3d %4d dBm  %-11s %-10s %-8s %s%s", Fit(a.hidden ? "<hidden>" : a.ssid, 24).c_str(),
                       a.bssidStr.c_str(), a.channel, a.rssi, a.security.c_str(), a.akm.c_str(), a.phy.c_str(), a.vendor.c_str(),
                       a.connected ? "  [connected]" : ""));
    }

    // npcap
    for (int i = 0; i < 100; i++) {
        bool done;
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            done = g.cap.npcap || !g.cap.npcapError.empty();
        }
        if (done) break;
        Sleep(50);
    }
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        t.Line(std::string(g.cap.npcap ? "INFO Npcap: " + g.cap.npcapVersion : "INFO Npcap not installed: " + g.cap.npcapError));
        for (const CapDevice& d : g.cap.devices) t.Line("     " + d.desc + (d.wireless ? "  [Wi-Fi]" : ""));
    }

    // system info
    std::vector<LocalIp> ips = GetLocalIps();
    std::vector<ArpEntry> arp = GetArpTable();
    t.Check(!ips.empty(), "local IP addresses", ips.empty() ? "" : ips[0].ip + " via " + ips[0].adapter);
    t.Line(Fmt("INFO ARP cache: %zu entries", arp.size()));
    PowerInfo pw = GetPower();
    t.Line(pw.hasBattery ? Fmt("INFO battery %d%%%s", pw.percent, pw.charging ? " charging" : "") : "INFO no battery (desktop)");
    std::string ws = FindWireshark();
    t.Line("INFO Wireshark: " + (ws.empty() ? std::string("not installed") : ws));
    GpsFix gf = GetLocation(15000, nullptr); // coordinates stay out of this file
    t.Line(gf.valid ? Fmt("INFO location (pager.get_gps): fix from %s, +/-%.0f m%s", gf.source.c_str(), gf.accuracy,
                          gf.hasAlt ? ", with altitude" : "")
                    : "INFO location (pager.get_gps): " + gf.error);

    // payloads: run every bundled one; dialogs answer themselves
    std::vector<PayloadInfo> pls = ScanPayloads();
    t.Check(pls.size() >= 8, "payload list", Fmt("%zu payloads", pls.size()));
    auto runOne = [&](const PayloadInfo& p, const ApInfo* target, const std::string& mustSay) {
        if (!StartPayload(p, target)) { t.Check(false, "start " + p.file); return; }
        uint64_t until = TickMs() + 120000;
        while (TickMs() < until) {
            {
                std::lock_guard<std::mutex> lk(g.runMx);
                if (!g.run.running) break;
            }
            Sleep(50);
        }
        RunState r;
        {
            std::lock_guard<std::mutex> lk(g.runMx);
            r.running = g.run.running;
            r.failed = g.run.failed;
            r.lines = g.run.lines;
            r.loot = g.run.loot;
        }
        if (r.running) { StopPayload(); Sleep(500); }
        bool ok = !r.running && !r.failed;
        std::string last;
        for (auto it = r.lines.rbegin(); it != r.lines.rend(); ++it)
            if (!Trim(*it).empty()) { last = Trim(*it); break; }
        bool said = mustSay.empty(); // mustSay: one or more words (one per line); any of them will do
        for (const std::string& word : Split(mustSay, '\n'))
            for (const std::string& l : r.lines)
                if (!word.empty() && l.find(word) != std::string::npos) said = true;
        t.Check(ok && said, "payload " + p.tier + "\\" + p.category + "\\" + p.file, Fit(last, 90));
        if (!ok || !said)
            for (const std::string& l : r.lines) t.Line("       | " + l);
    };
    for (const PayloadInfo& p : pls) runOne(p, nullptr, "");

    // recon payloads, aimed at the strongest access point
    std::vector<PayloadInfo> rpl = ScanReconPayloads();
    ApInfo target;
    bool haveTarget = false;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        for (const ApInfo& a : g.recon.aps)
            if (!haveTarget || a.rssi > target.rssi) { target = a; haveTarget = true; }
    }
    t.Check(!rpl.empty(), "recon payload list", Fmt("%zu payloads%s", rpl.size(),
            haveTarget ? (", target " + target.bssidStr + " " + target.ssid).c_str() : ", no AP to aim at"));
    if (haveTarget)
        for (const PayloadInfo& p : rpl) // a recon payload shows it got the target: its BSSID or SSID
            runOne(p, &target, target.ssid.empty() ? target.bssidStr : target.bssidStr + "\n" + target.ssid);

    // alert payload
    AlertRec a;
    a.event = "new_ap";
    a.title = "NEW NETWORK";
    a.summary = "SelfTest (ch 6)";
    a.vars = {{"alert", "new_ap"}, {"ssid", "SelfTest"}, {"bssid", "02:00:00:00:00:01"}, {"channel", "6"}, {"rssi", "-50"}, {"security", "WPA2"}};
    a.t = UnixNow();
    fs::path csv = LootDir() / "alerts" / "new_networks.csv";
    std::error_code ec;
    uint64_t before = fs::exists(csv, ec) ? fs::file_size(csv, ec) : 0;
    int ran = RunAlertPayloads(a);
    uint64_t after = fs::exists(csv, ec) ? fs::file_size(csv, ec) : 0;
    t.Check(ran >= 1 && after > before, "alert payload new_ap", Fmt("%d ran, csv %llu -> %llu bytes", ran, (unsigned long long)before, (unsigned long long)after));

    // payloads\alerts\*.lua run for every event and see ALERT_EVENT / ALERT_DETAIL
    AlertRec oa = MakeTestAlert("open_ap");
    fs::path olog = LootDir() / "alerts" / "open_networks.log";
    uint64_t ob = fs::exists(olog, ec) ? fs::file_size(olog, ec) : 0;
    int oran = RunAlertPayloads(oa);
    uint64_t oaft = fs::exists(olog, ec) ? fs::file_size(olog, ec) : 0;
    t.Check(oran >= 1 && oaft > ob, "alert payload for every event (OPEN_AP)",
            Fmt("%d ran, open_networks.log %llu -> %llu bytes", oran, (unsigned long long)ob, (unsigned long long)oaft));
    t.Line(Fmt("INFO alert payloads: %zu", ScanAlertPayloads().size()));

    t.Line("");
    t.Line(t.fails ? Fmt("%d CHECK(S) FAILED", t.fails) : "ALL CHECKS PASSED");
    WriteFileText(AppPath("selftest.txt"), t.out);
    return t.fails ? 1 : 0;
}

std::wstring ArgValue(int argc, wchar_t** argv, const wchar_t* name) {
    for (int i = 1; i + 1 < argc; i++)
        if (_wcsicmp(argv[i], name) == 0) return argv[i + 1];
    return {};
}

bool HasArg(int argc, wchar_t** argv, const wchar_t* name) {
    for (int i = 1; i < argc; i++)
        if (_wcsicmp(argv[i], name) == 0) return true;
    return false;
}

} // namespace

namespace wp {

void MinimizeWindow() {
    App& g = G();
    if (!g.hwnd) return;
    if (gUitest) { // a test run stays hidden and never touches the real tray
        g.Log("uitest: minimize pressed");
        return;
    }
    if (!g.Cfg().minimizeToTray) {
        ShowWindow(g.hwnd, SW_MINIMIZE);
        return;
    }
    if (gInTray) return;
    if (!TrayIcon(NIM_ADD)) {
        g.Log("tray: Windows refused the tray icon - minimizing to the taskbar instead");
        ShowWindow(g.hwnd, SW_MINIMIZE);
        return;
    }
    gInTray = true;
    gTrayAsked = false;
    ShowWindow(g.hwnd, SW_HIDE);
    g.Log("tray: hidden to the notification area");
}

void RestoreWindow() {
    App& g = G();
    if (!g.hwnd) return;
    if (gInTray) {
        TrayIcon(NIM_DELETE);
        gInTray = false;
        g.Log("tray: restored");
    }
    if (gUitest) return;
    ShowWindow(g.hwnd, IsIconic(g.hwnd) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(g.hwnd);
}

bool InTray() { return gInTray; }

void ToggleWindow() {
    App& g = G();
    if (!g.hwnd) return;
    bool inFront = !gInTray && IsWindowVisible(g.hwnd) && !IsIconic(g.hwnd) && GetForegroundWindow() == g.hwnd;
    if (inFront) MinimizeWindow();
    else RestoreWindow();
}

void ApplyGlobalHotkey() {
    App& g = G();
    if (!g.hwnd || gUitest) return; // a hidden test copy never takes the key from the user's pager
    if (gHotkey == 1) UnregisterHotKey(g.hwnd, kHotkeyId);
    gHotkey = 0;
    if (!g.Cfg().globalHotkey) return;
    if (RegisterHotKey(g.hwnd, kHotkeyId, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, 'P')) {
        gHotkey = 1;
        g.Log("hotkey: Ctrl+Shift+P shows/hides the pager");
    } else {
        gHotkey = -1;
        g.Log("hotkey: Ctrl+Shift+P is already used by another program");
    }
}

int GlobalHotkeyState() { return gHotkey; }

void TrayNotify(const std::string& title, const std::string& text) {
    if (!gInTray) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = G().hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
    lstrcpynW(nid.szInfoTitle, Widen(title).c_str(), ARRAYSIZE(nid.szInfoTitle));
    lstrcpynW(nid.szInfo, Widen(text).c_str(), ARRAYSIZE(nid.szInfo));
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

} // namespace wp

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int) {
    App& g = G();
    g.startTick = TickMs();
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool selftest = HasArg(argc, argv, L"--selftest");
    std::wstring uitestArg = ArgValue(argc, argv, L"--uitest");
    bool uitest = !uitestArg.empty();
    gUitest = uitest;
    g.uitest = uitest;
    SetShellOpenBlocked(uitest);
    // --instance NAME: a separate copy beside the usual one (for testing a new build)
    std::wstring instance = ArgValue(argc, argv, L"--instance");
    // --demo: made-up networks, adapters, traffic and location (README pictures, a try-out
    // without Wi-Fi). It runs beside the usual copy and never saves settings.
    g.demo = HasArg(argc, argv, L"--demo");
    if (g.demo && instance.empty()) instance = L"Demo";

    // "Restart as administrator": wait for the old copy to close first.
    std::wstring waitPid = ArgValue(argc, argv, L"--wait-pid");
    if (!waitPid.empty()) {
        if (HANDLE p = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)_wtoi(waitPid.c_str()))) {
            WaitForSingleObject(p, 15000);
            CloseHandle(p);
        }
    }
    bool installSamples = HasArg(argc, argv, L"--install-samples");
    // --check-lua FILE...: compile the files (never run them) and print OK / ERROR lines;
    // the exit code is how many failed. Used by convert_payload.ps1.
    std::vector<fs::path> checkLua;
    for (int i = 1; i < argc; i++)
        if (_wcsicmp(argv[i], L"--check-lua") == 0)
            for (int j = i + 1; j < argc && wcsncmp(argv[j], L"--", 2) != 0; j++) checkLua.push_back(fs::path(argv[j]));
    bool checkMode = HasArg(argc, argv, L"--check-lua");
    if (argv) LocalFree(argv);

    if (checkMode) {
        std::string report;
        int bad = CheckLuaFiles(checkLua, report);
        if (checkLua.empty()) report = "usage: WinPager.exe --check-lua file.lua [more.lua ...]\n", bad = 1;
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD wrote = 0;
        if (out && out != INVALID_HANDLE_VALUE) WriteFile(out, report.data(), (DWORD)report.size(), &wrote, nullptr);
        return std::min(bad, 250);
    }

    if (installSamples) { // package.ps1: put the sample payloads and ringtones beside the exe, then quit
        WriteDefaultPayloads();
        WriteDefaultRingtones();
        return 0;
    }
    g.elevated = IsElevated();
    EnsureFolders();
    LoadConfig(g.cfg, AppPath("config.ini"));
    AudioConfigure(g.cfg.soundOn, g.cfg.volume);
    g.Log(Fmt("WinPager %s starting%s%s", kAppVersion, g.elevated ? " (admin)" : "", selftest ? " (self-test)" : ""));

    if (selftest) {
        g.cfg.soundOn = false;
        AudioConfigure(false, 0);
        StartBackground();
        int rc = RunSelfTest();
        Shutdown(false);
        return rc;
    }

    std::vector<UiTestStep> steps;
    size_t stepIdx = 0;
    uint64_t stepAt = 0;
    std::string pendingShot, uitestLog;
    fs::path uitestDir = AppPath("uitest");
    if (uitest) {
        std::string err;
        steps = LoadUiTestScript(fs::path(uitestArg), err);
        if (steps.empty()) {
            WriteFileText(AppPath("uitest_error.txt"), err.empty() ? "empty script" : err);
            return 2;
        }
        g.cfg.soundOn = false; // a test run is silent and never saves settings
        AudioConfigure(false, 0);
    }

    // A --uitest run is hidden and may run beside the user's own pager.
    gMsgShow = RegisterWindowMessageW(L"WinPager.Show");
    gMsgTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    std::wstring mutexName = L"Local\\WinPager.SingleInstance" + (instance.empty() ? std::wstring() : L"." + instance);
    HANDLE single = uitest ? nullptr : CreateMutexW(nullptr, TRUE, mutexName.c_str());
    if (single && GetLastError() == ERROR_ALREADY_EXISTS) {
        // Bring the running pager forward, even from the tray.
        if (HWND other = FindWindowW(kWndClass, nullptr)) {
            DWORD pid = 0;
            GetWindowThreadProcessId(other, &pid);
            AllowSetForegroundWindow(pid);
            PostMessageW(other, gMsgShow, 0, 0);
        }
        CloseHandle(single);
        return 0;
    }

    ImGui_ImplWin32_EnableDpiAwareness();

    WNDCLASSEXW wc{sizeof(wc)};
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));
    wc.hIconSm = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                   GetSystemMetrics(SM_CYSMICON), 0);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kWndClass;
    RegisterClassExW(&wc);

    // Place the window: last position if it is still on a screen, else centred.
    POINT want{g.cfg.winX, g.cfg.winY};
    bool havePos = g.cfg.winX != INT_MIN && g.cfg.winY != INT_MIN && MonitorFromPoint(want, MONITOR_DEFAULTTONULL);
    HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, kWndClass, L"WinPager", WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
                                havePos ? want.x : 0, havePos ? want.y : 0, 400, 300, nullptr, nullptr, hInst, nullptr);
    if (!hwnd) {
        MessageBoxW(nullptr, Widen("Could not create the window: " + WinErrorText(GetLastError())).c_str(), L"WinPager", MB_ICONERROR);
        return 1;
    }
    g.hwnd = hwnd;
    int k = UiPickScale(hwnd, g.cfg.lcdScale);
    UiSetScale(k);
    int w, h;
    UiChassisSize(k, w, h);
    int x = want.x, y = want.y;
    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{sizeof(mi)};
    GetMonitorInfoW(mon, &mi);
    if (!havePos) {
        x = mi.rcWork.left + (mi.rcWork.right - mi.rcWork.left - w) / 2;
        y = mi.rcWork.top + (mi.rcWork.bottom - mi.rcWork.top - h) / 2;
    } else { // keep the whole pager on the screen it was on
        x = std::clamp(x, (int)mi.rcWork.left, std::max((int)mi.rcWork.left, (int)mi.rcWork.right - w));
        y = std::clamp(y, (int)mi.rcWork.top, std::max((int)mi.rcWork.top, (int)mi.rcWork.bottom - h));
    }
    SetWindowPos(hwnd, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);

    std::string err;
    if (!CreateDevice(hwnd, err)) {
        MessageBoxW(hwnd, Widen(err).c_str(), L"WinPager", MB_ICONERROR);
        DestroyWindow(hwnd);
        return 1;
    }

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NoMouseCursorChange;
    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(gDev, gCtx);
    UiInit();
    UiApplyWindowLook();

    StartBackground();
    ApplyGlobalHotkey();
    if (!uitest) {
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        PlaySfx(Sfx::Boot);
    }

    uint64_t lastSave = TickMs();
    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;
        g.RunPosted();
        if (UiQuitRequested()) {
            DestroyWindow(hwnd);
            continue;
        }
        if (g.cfgDirty && !uitest && !g.demo && TickMs() - lastSave > 1500) {
            SaveConfigNow();
            lastSave = TickMs();
        }
        // --uitest: one scripted step per frame (a key press needs a frame to land)
        if (uitest) {
            uint64_t now = TickMs();
            if (stepIdx >= steps.size() && pendingShot.empty()) {
                WriteFileText(uitestDir / "uitest_log.txt", uitestLog);
                DestroyWindow(hwnd);
                continue;
            }
            if (stepIdx < steps.size() && now >= stepAt) {
                const UiTestStep& st = steps[stepIdx++];
                uitestLog += Fmt("%6llu  %-5s %-14s  before: %s\r\n", (unsigned long long)(now - g.startTick), st.op.c_str(),
                                 st.arg.c_str(), UiDebugState().c_str());
                stepAt = now + 140;
                if (st.op == "key") UiInjectKey(st.arg);
                else if (st.op == "text") UiInjectText(st.arg);
                else if (st.op == "wait") stepAt = now + (uint64_t)std::max(0, atoi(st.arg.c_str()));
                else if (st.op == "shot") pendingShot = st.arg;
            }
        }
        bool foreground = GetForegroundWindow() == hwnd;
        if (gInTray) {
            // Hidden in the tray: no drawing, no on-screen scanning, but say when a payload asks something.
            g.reconOnScreen = false;
            g.reconFast = false;
            bool asking = false;
            {
                std::lock_guard<std::mutex> lk(g.dlgMx);
                for (auto& d : g.dialogs)
                    if (d->wait && !d->wait->abandoned) asking = true;
            }
            if (asking && !gTrayAsked) TrayNotify("WinPager needs you", "A payload is waiting for an answer. Click to open the pager.");
            gTrayAsked = asking;
            MsgWaitForMultipleObjects(0, nullptr, FALSE, 100, QS_ALLINPUT);
            continue;
        }
        if (!uitest && (IsIconic(hwnd) || (gOccluded && gSwap->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED))) {
            g.reconFast = false; // nobody is watching the live graph
            MsgWaitForMultipleObjects(0, nullptr, FALSE, 100, QS_ALLINPUT);
            continue;
        }
        gOccluded = false;
        if (gResizeW && gResizeH) {
            ReleaseRtv();
            gSwap->ResizeBuffers(0, gResizeW, gResizeH, DXGI_FORMAT_UNKNOWN, 0);
            gResizeW = gResizeH = 0;
            CreateRtv();
        }
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
        UiFrame();
        ImGui::Render();
        const float clear[4] = {0, 0, 0, 1};
        gCtx->OMSetRenderTargets(1, &gRtv, nullptr);
        gCtx->ClearRenderTargetView(gRtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        if (!pendingShot.empty()) {
            bool ok = SaveBackBuffer(uitestDir / Utf8ToPath(pendingShot + ".png"));
            uitestLog += Fmt("        shot  %-14s  %s  now: %s\r\n", pendingShot.c_str(), ok ? "saved" : "FAILED", UiDebugState().c_str());
            pendingShot.clear();
        }
        HRESULT hr = gSwap->Present(uitest ? 0 : 1, 0);
        gOccluded = hr == DXGI_STATUS_OCCLUDED;
        if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
            g.Log("graphics device lost - restarting the renderer");
            ImGui_ImplDX11_Shutdown();
            DestroyDevice();
            if (!CreateDevice(hwnd, err)) {
                MessageBoxW(hwnd, Widen(err).c_str(), L"WinPager", MB_ICONERROR);
                break;
            }
            ImGui_ImplDX11_Init(gDev, gCtx);
        }
        // In the background the pager only needs to tick its clock and LEDs.
        if (!foreground && !UiIsShaking()) MsgWaitForMultipleObjects(0, nullptr, FALSE, uitest ? 10 : 30, QS_ALLINPUT);
    }

    if (gInTray) {
        TrayIcon(NIM_DELETE);
        gInTray = false;
    }
    if (IsWindow(hwnd)) ShowWindow(hwnd, SW_HIDE);
    Shutdown(!uitest && !g.demo);
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    DestroyDevice();
    if (IsWindow(hwnd)) DestroyWindow(hwnd);
    UnregisterClassW(kWndClass, hInst);
    if (single) {
        ReleaseMutex(single);
        CloseHandle(single);
    }
    return 0;
}
