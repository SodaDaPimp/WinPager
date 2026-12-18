// The pager: a 480x222 LCD drawn pixel-exact at 1x/2x/3x, the case with
// D-pad, A/B, power button and LEDs, and every screen of the device.
#include "ui.h"
#include "expansion.h"
#include "location.h"
#include "oui.h"
#include "recon_export.h"
#include "vm_guide.h"
#include "imgui.h"
#include <dwmapi.h>
#include <xinput.h>
#include <algorithm>
#include <cfloat>
#include <cmath>
#include <map>
#include <set>

namespace wp {

namespace {

// ------------------------------------------------------------------ theme
struct Theme {
    const char* name;
    ImU32 bg, fg, dim, hiBg, hiFg, accent, warn, bad, good;
    ImU32 body, edge, bezel, label, dpad;
    COLORREF border;
};

const Theme kThemes[3] = {
    {"Matrix Green", IM_COL32(3, 14, 6, 255), IM_COL32(70, 255, 120, 255), IM_COL32(34, 130, 62, 255),
     IM_COL32(60, 230, 110, 255), IM_COL32(2, 20, 6, 255), IM_COL32(180, 255, 200, 255), IM_COL32(255, 210, 70, 255),
     IM_COL32(255, 85, 70, 255), IM_COL32(90, 255, 140, 255), IM_COL32(24, 28, 25, 255), IM_COL32(60, 96, 68, 255),
     IM_COL32(7, 9, 8, 255), IM_COL32(110, 175, 125, 255), IM_COL32(38, 44, 40, 255), RGB(50, 215, 90)},
    {"Amber Phosphor", IM_COL32(16, 9, 2, 255), IM_COL32(255, 176, 48, 255), IM_COL32(140, 90, 24, 255),
     IM_COL32(255, 170, 40, 255), IM_COL32(24, 12, 0, 255), IM_COL32(255, 225, 160, 255), IM_COL32(255, 240, 120, 255),
     IM_COL32(255, 90, 60, 255), IM_COL32(255, 205, 100, 255), IM_COL32(30, 26, 21, 255), IM_COL32(115, 84, 42, 255),
     IM_COL32(10, 8, 6, 255), IM_COL32(205, 155, 85, 255), IM_COL32(48, 41, 34, 255), RGB(245, 160, 30)},
    {"Cyberpunk Cyan", IM_COL32(5, 8, 20, 255), IM_COL32(60, 235, 255, 255), IM_COL32(40, 110, 150, 255),
     IM_COL32(255, 50, 180, 255), IM_COL32(12, 0, 26, 255), IM_COL32(255, 120, 225, 255), IM_COL32(255, 230, 90, 255),
     IM_COL32(255, 70, 110, 255), IM_COL32(80, 255, 200, 255), IM_COL32(19, 21, 34, 255), IM_COL32(64, 64, 128, 255),
     IM_COL32(6, 6, 14, 255), IM_COL32(125, 165, 225, 255), IM_COL32(34, 36, 58, 255), RGB(15, 220, 245)},
};

const Theme& Th() { return kThemes[std::clamp(G().cfg.theme, 0, 2)]; }

// ------------------------------------------------------------ pixel icons
const char* kIcoAlert[12] = {"....XXXX....", "...XXXXXX...", "..XXXXXXXX..", "..XXX..XXX..", "..XXX..XXX..",
                             "..XXX..XXX..", ".XXXX..XXXX.", ".XXXXXXXXXX.", "XXXXX..XXXXX", "XXXXXXXXXXXX",
                             "............", ".....XX....."};
const char* kIcoPayload[12] = {"XXXXXXXXXXXX", "X..........X", "X.X........X", "X..X.......X", "X...X......X",
                               "X..X.......X", "X.X..XXXX..X", "X..........X", "XXXXXXXXXXXX", "....XXXX....",
                               "..XXXXXXXX..", "............"};
const char* kIcoRecon[12] = {"............", "..XXXXXXXX..", ".X........X.", "X..XXXXXX..X", "..X......X..",
                             ".X..XXXX..X.", "...X....X...", "....XXXX....", ".....XX.....", ".....XX.....",
                             "....XXXX....", "...XXXXXX..."};
const char* kIcoCapture[12] = {"............", ".....X......", ".....X......", "..X..X...X..", "..X..XX..X..",
                               "X.X.XXX.XX.X", "XXXXXXXXXXXX", "X.X.XXX.XX.X", "..X..XX..X..", "..X..X...X..",
                               ".....X......", "............"};
const char* kIcoLoot[12] = {"............", "..XXXXXXXX..", ".X........X.", "X..........X", "XXXXXXXXXXXX",
                            "X....XX....X", "X...X..X...X", "X....XX....X", "X..........X", "X..........X",
                            "XXXXXXXXXXXX", "............"};
const char* kIcoSettings[12] = {".....XX.....", "..X.XXXX.X..", ".XXXXXXXXXX.", "..XXX..XXX..", ".XXX....XXX.",
                                "XXX......XXX", "XXX......XXX", ".XXX....XXX.", "..XXX..XXX..", ".XXXXXXXXXX.",
                                "..X.XXXX.X..", ".....XX....."};
const char* kSpeaker[7] = {"...X...", "..XX...", "XXXX.X.", "XXXX..X", "XXXX.X.", "..XX...", "...X..."};
const char* kMuted[7] = {"...X...", "..XX...", "XXXX...", "XXXXX.X", "XXXX.X.", "..XXX.X", "...X..."};
const char* kLockIco[7] = {"..XXX..", ".X...X.", ".X...X.", "XXXXXXX", "XXX.XXX", "XXX.XXX", "XXXXXXX"};
const char* kPlug[7] = {".X.X...", ".X.X...", "XXXXX..", "XXXXX..", ".XXX...", "..X....", "..XXXX."};

// ---------------------------------------------------------------- screens
enum class Scr { Dashboard, Alerts, Payloads, PayloadRun, Recon, ApDetail, Capture, Loot, TextView, Settings, DebugLog };

struct ScrState {
    Scr id = Scr::Dashboard;
    int sel = 0, scroll = 0, tab = 0;
    bool right = false; // settings: focus on the option list
    std::string arg;
};

struct Input {
    bool up = false, down = false, left = false, right = false, a = false, b = false, power = false;
    std::string chars;
    bool backspace = false;
    char hot = 0; // letter shortcut (c, j, r, e) when no text box is open
    bool mouseIn = false, click = false, dbl = false;
    float mx = 0, my = 0, wheel = 0;
    bool Any() const { return up || down || left || right || a || b || power || !chars.empty() || backspace || hot || click || wheel != 0; }
};

void Eat(Input& in) {
    Input k;
    k.mouseIn = in.mouseIn;
    k.mx = in.mx;
    k.my = in.my;
    in = k;
}

struct LootEntry {
    fs::path path;
    std::string name;
    bool dir = false;
    uint64_t size = 0;
    int64_t mtime = 0;
    int children = 0;
};

struct Layout {
    float W = 0, H = 0, u = 1;
    ImVec2 lcd;
    ImVec2 dpad;
    float arm = 0, armW = 0;
    ImVec2 aBtn, bBtn;
    float btnR = 0;
    ImVec2 led0;
    float ledGap = 0;
    ImVec4 power, pin, mini, close; // x, y, w, h
};

struct UiState {
    int k = 2;
    ImFont* font = nullptr;
    std::vector<ScrState> stack;
    // text viewer
    std::vector<std::string> text;
    std::string textTitle;
    fs::path textPath;
    bool textBinary = false;
    // loot
    std::vector<LootEntry> loot;
    uint64_t lootAt = 0;
    std::string lootFor = "\x01";
    // payloads
    std::vector<PayloadInfo> payloads, reconPayloads, alertPayloads;
    std::string reconTarget; // BSSID recon payloads run against
    // power / lock
    bool screenOff = false, buttonsLocked = false, locked = false;
    uint64_t lastInput = 0;
    bool powerMenu = false;
    int powerSel = 0;
    bool powerTapPending = false;
    uint64_t powerTapAt = 0;
    // PIN pad
    enum class PinMode { None, Unlock, SetNew, ConfirmNew, Remove } pinMode = PinMode::None;
    int pin[4] = {0, 0, 0, 0};
    int pinPos = 0, pinFails = 0;
    uint64_t pinCoolUntil = 0;
    std::string pinFirst, pinMsg;
    // about: press A six times for developer mode
    int aboutTaps = 0;
    uint64_t aboutTapAt = 0;
    // stats
    ProcStats stats;
    uint64_t statsAt = 0;
    PowerInfo power;
    uint64_t powerAt = 0;
    bool elevated = false;
    std::string wireshark;
    // run view
    int runScroll = 0;
    bool runFollow = true;
    uint64_t gameBAt = 0; // last B sent to a payload that reads buttons
    // window
    std::vector<ImVec4> hits;
    bool quit = false;
    bool shaking = false;
    POINT shakeBase{0, 0};
    // gamepad
    HMODULE xinput = nullptr;
    DWORD(WINAPI* xget)(DWORD, XINPUT_STATE*) = nullptr;
    int padIndex = -1;
    uint64_t padProbeAt = 0;
    WORD padPrev = 0;
    uint64_t padHoldAt = 0, padRepeatAt = 0;
    // on-screen button repeat
    std::map<std::string, uint64_t> holdStart, holdRepeat;
    // EXPANSION tab: plugged-in add-ons, rescanned every few seconds
    std::vector<ExpFound> exp;
    uint64_t expAt = 0;
    // WIDS > PCAP: capture files found on disk, cached
    std::vector<fs::path> widsFiles;
    uint64_t widsFilesAt = 0;
    // --uitest presses
    Input injected;
};
UiState U;

void Click(Sfx s) {
    if (G().cfg.keyClicks) PlaySfx(s);
}

// ----------------------------------------------------------- LCD drawing
constexpr int LW = 480, LH = 222, CW = 7, RH = 14;

ImU32 Scale(ImU32 c, float f) {
    int r = (int)((c >> IM_COL32_R_SHIFT) & 0xFF), g = (int)((c >> IM_COL32_G_SHIFT) & 0xFF),
        b = (int)((c >> IM_COL32_B_SHIFT) & 0xFF), a = (int)((c >> IM_COL32_A_SHIFT) & 0xFF);
    return IM_COL32((int)(r * f), (int)(g * f), (int)(b * f), a);
}

struct Lcd {
    ImDrawList* dl = nullptr;
    ImVec2 o;
    float k = 2;
    float bright = 1;
    ImU32 C(ImU32 c) const { return bright >= 0.999f ? c : Scale(c, bright); }
    ImVec2 P(float x, float y) const { return ImVec2(std::floor(o.x + x * k), std::floor(o.y + y * k)); }
    void Fill(float x, float y, float w, float h, ImU32 c) const {
        if (w > 0 && h > 0) dl->AddRectFilled(P(x, y), P(x + w, y + h), C(c));
    }
    void Frame(float x, float y, float w, float h, ImU32 c) const {
        Fill(x, y, w, 1, c);
        Fill(x, y + h - 1, w, 1, c);
        Fill(x, y, 1, h, c);
        Fill(x + w - 1, y, 1, h, c);
    }
    void Text(float x, float y, ImU32 c, const std::string& s, float sc = 1) const {
        if (!s.empty()) dl->AddText(U.font, 13.0f * k * sc, P(x, y), C(c), s.c_str());
    }
    float TextW(const std::string& s, float sc = 1) const {
        return U.font->CalcTextSizeA(13.0f * k * sc, FLT_MAX, 0, s.c_str()).x / k;
    }
    void TextR(float xr, float y, ImU32 c, const std::string& s, float sc = 1) const { Text(xr - TextW(s, sc), y, c, s, sc); }
    void TextC(float cx, float y, ImU32 c, const std::string& s, float sc = 1) const {
        Text(std::floor(cx - TextW(s, sc) / 2), y, c, s, sc);
    }
    void Pix(float x, float y, const char* const* rows, int n, ImU32 c, float px = 1) const {
        for (int r = 0; r < n; r++)
            for (int i = 0; rows[r][i]; i++)
                if (rows[r][i] == 'X') Fill(x + i * px, y + r * px, px, px, c);
    }
    void Line(float x1, float y1, float x2, float y2, ImU32 c) const {
        float h = k * 0.5f;
        dl->AddLine(ImVec2(o.x + x1 * k + h, o.y + y1 * k + h), ImVec2(o.x + x2 * k + h, o.y + y2 * k + h), C(c), k);
    }
    void Bars(float x, float y, int rssi, ImU32 on, ImU32 off) const {
        int lit = rssi >= -55 ? 4 : rssi >= -67 ? 3 : rssi >= -75 ? 2 : rssi >= -85 ? 1 : 0;
        for (int i = 0; i < 4; i++) {
            float h = 3.0f + i * 2;
            Fill(x + i * 3, y + 10 - h, 2, h, i < lit ? on : off);
        }
    }
};

bool Hover(const Input& in, float x, float y, float w, float h) {
    return in.mouseIn && in.mx >= x && in.mx < x + w && in.my >= y && in.my < y + h;
}

std::string OnOff(bool b) { return b ? "ON" : "OFF"; }

std::string Blink(const char* s) { return std::fmod(ImGui::GetTime(), 1.0) < 0.6 ? s : ""; }

// Generic list. Returns the activated index (A, double-click, or click on the selected row), else -1.
int ListView(const Lcd& l, Input& in, int& sel, int& scroll, int count, float x, float y0, float w, float y1,
             const std::function<bool(int)>& selectable, const std::function<void(int, float, bool)>& draw,
             bool pageLR = true, float rowH = RH, bool showSel = true) {
    int rows = std::max(1, (int)((y1 - y0) / rowH));
    if (count <= 0) return -1;
    auto ok = [&](int i) { return i >= 0 && i < count && (!selectable || selectable(i)); };
    sel = std::clamp(sel, 0, count - 1);
    if (!ok(sel)) {
        int s = sel;
        while (s < count && !ok(s)) s++;
        if (s >= count) {
            s = sel;
            while (s >= 0 && !ok(s)) s--;
        }
        if (s < 0) s = 0;
        sel = s;
    }
    auto step = [&](int dir, bool wrap) {
        int s = sel;
        for (int n = 0; n < count; n++) {
            s += dir;
            if (s < 0 || s >= count) {
                if (!wrap) return;
                s = (s + count) % count;
            }
            if (ok(s)) {
                sel = s;
                return;
            }
        }
    };
    int activated = -1;
    int before = sel;
    if (in.up) step(-1, true);
    if (in.down) step(1, true);
    if (pageLR && in.left)
        for (int i = 0; i < rows - 1; i++) step(-1, false);
    if (pageLR && in.right)
        for (int i = 0; i < rows - 1; i++) step(1, false);
    if (in.wheel > 0) step(-1, false);
    if (in.wheel < 0) step(1, false);
    if (in.click || in.dbl) {
        if (Hover(in, x, y0, w, rows * rowH)) {
            int idx = scroll + (int)((in.my - y0) / rowH);
            if (ok(idx)) {
                if (idx == sel || in.dbl) activated = idx;
                sel = idx;
            }
        }
    }
    if (in.a && ok(sel)) activated = sel;
    if (sel != before && activated < 0) Click(Sfx::Nav);
    if (sel < scroll) scroll = sel;
    if (sel >= scroll + rows) scroll = sel - rows + 1;
    scroll = std::clamp(scroll, 0, std::max(0, count - rows));
    const Theme& t = Th();
    for (int r = 0; r < rows && scroll + r < count; r++) {
        int i = scroll + r;
        float y = y0 + r * rowH;
        bool s = i == sel && ok(i);
        if (s && showSel) l.Fill(x, y, w, rowH, t.hiBg);
        draw(i, y + (rowH - 13) / 2, s && showSel);
    }
    if (count > rows) {
        float trackH = rows * rowH;
        float thumbH = std::max(6.0f, trackH * rows / count);
        float thumbY = y0 + (trackH - thumbH) * scroll / std::max(1, count - rows);
        l.Fill(x + w + 1, y0, 2, trackH, Scale(t.dim, 0.4f));
        l.Fill(x + w + 1, thumbY, 2, thumbH, t.dim);
    }
    return activated;
}

// --------------------------------------------------------------- helpers
void SetCfg(const std::function<void(Config&)>& fn) {
    App& g = G();
    {
        std::lock_guard<std::mutex> lk(g.cfgMx);
        fn(g.cfg);
        g.cfgDirty = true;
    }
    AudioConfigure(g.cfg.soundOn, g.cfg.volume);
}

ScrState& Top() { return U.stack.back(); }

void ListLoot(const std::string& sub) {
    U.loot.clear();
    fs::path dir = LootDir() / Utf8ToPath(sub);
    std::error_code ec;
    fs::create_directories(dir, ec);
    for (auto& e : fs::directory_iterator(dir, ec)) {
        LootEntry le;
        le.path = e.path();
        le.name = PathToUtf8(e.path().filename());
        le.dir = e.is_directory();
        std::error_code ec2;
        if (le.dir) {
            for (auto& c : fs::directory_iterator(e.path(), ec2)) {
                (void)c;
                le.children++;
            }
        } else {
            le.size = e.file_size(ec2);
        }
        auto ft = e.last_write_time(ec2);
        if (!ec2) {
            auto sys = std::chrono::time_point_cast<std::chrono::seconds>(
                ft - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
            le.mtime = sys.time_since_epoch().count();
        }
        U.loot.push_back(le);
    }
    std::sort(U.loot.begin(), U.loot.end(), [](const LootEntry& a, const LootEntry& b) {
        if (a.dir != b.dir) return a.dir;
        if (a.dir) return ToLower(a.name) < ToLower(b.name);
        return a.mtime > b.mtime;
    });
    U.lootAt = TickMs();
    U.lootFor = sub;
}

void OpenText(const fs::path& p, const std::string& title) {
    bool trunc = false;
    std::string data = ReadFileText(p, 1024 * 1024, &trunc);
    U.textBinary = data.find('\0') != std::string::npos && data.find('\0') < 4096;
    U.text = U.textBinary ? std::vector<std::string>{"This is a binary file.", "", "A: open it with Windows."}
                          : WrapText(data, 66);
    if (trunc) U.text.push_back("... (file is larger than 1 MB; A opens the whole file)");
    U.textTitle = title;
    U.textPath = p;
}

void Push(Scr id, const std::string& arg = "");

void ShowMessage(const std::string& title, const std::string& text) {
    auto d = std::make_shared<Dialog>();
    d->kind = DlgKind::Message;
    d->title = title;
    d->text = text;
    PushDialog(d);
}

void AskConfirm(const std::string& title, const std::string& text, const std::string& yes, const std::string& no,
                std::function<void()> onYes) {
    auto d = std::make_shared<Dialog>();
    d->kind = DlgKind::Confirm;
    d->title = title;
    d->text = text;
    d->yes = yes;
    d->no = no;
    d->onDone = [onYes](bool ok, int, const std::string&) {
        if (ok && onYes) onYes();
    };
    PushDialog(d);
}

void StartPin(UiState::PinMode m) {
    U.pinMode = m;
    U.pinPos = 0;
    for (int& d : U.pin) d = 0;
    U.pinMsg.clear();
}

void OpenPayloads() {
    U.payloads = ScanPayloads();
    U.reconPayloads = ScanReconPayloads();
    U.alertPayloads = ScanAlertPayloads();
}

void Enter(ScrState& s) {
    App& g = G();
    switch (s.id) {
    case Scr::Recon: {
        int64_t last;
        bool scanning;
        {
            std::lock_guard<std::mutex> lk(g.reconMx);
            last = g.recon.lastScan;
            scanning = g.recon.scanning;
        }
        if (!scanning && UnixNow() - last > 8) RequestScan(false);
        s.sel = 3;
        s.arg = "jump"; // put the cursor on the first access point once the scan is in
        break;
    }
    case Scr::Payloads: OpenPayloads(); break;
    case Scr::Loot: ListLoot(s.arg); break;
    case Scr::Alerts: {
        std::lock_guard<std::mutex> lk(g.alertMx);
        g.alertsUnread = 0;
        break;
    }
    case Scr::Capture: {
        bool loaded;
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            loaded = g.cap.npcap;
        }
        if (!loaded) LoadNpcap();
        else RefreshCaptureDevices();
        break;
    }
    case Scr::PayloadRun:
        U.runFollow = true;
        break;
    case Scr::Settings:
        U.wireshark = FindWireshark();
        break;
    default: break;
    }
}

void Push(Scr id, const std::string& arg) {
    if (U.stack.size() >= 60) return;
    ScrState s;
    s.id = id;
    s.arg = arg;
    U.stack.push_back(s);
    Enter(U.stack.back());
    Click(Sfx::Confirm);
}

void Pop() {
    if (U.stack.size() > 1) {
        U.stack.pop_back();
        Click(Sfx::Back);
        if (Top().id == Scr::Loot) ListLoot(Top().arg);
        if (Top().id == Scr::Alerts) {
            std::lock_guard<std::mutex> lk(G().alertMx);
            G().alertsUnread = 0;
        }
    }
}

// ------------------------------------------------------------ status bar
const char* ScreenTitle(Scr s) {
    switch (s) {
    case Scr::Dashboard: return "DASHBOARD";
    case Scr::Alerts: return "ALERTS";
    case Scr::Payloads: return "PAYLOADS";
    case Scr::PayloadRun: return "PAYLOAD";
    case Scr::Recon: return "RECON";
    case Scr::ApDetail: return "ACCESS POINT";
    case Scr::Capture: return "CAPTURE";
    case Scr::Loot: return "LOOT";
    case Scr::TextView: return "VIEW";
    case Scr::Settings: return "SETTINGS";
    case Scr::DebugLog: return "DEBUG LOG";
    }
    return "";
}

void DrawStatusBar(const Lcd& l) {
    App& g = G();
    const Theme& t = Th();
    std::string title = U.locked ? "LOCKED" : ScreenTitle(Top().id);
    l.Text(3, 1, t.accent, title);
    // what the left half of the right-hand icons will need (RAM is dropped when it would hit the title)
    ReconProblem prob;
    bool any;
    int best = -100;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        prob = g.recon.problem;
        any = !g.recon.aps.empty();
        for (auto& a : g.recon.aps)
            if (a.connected) best = a.rssi;
        if (best == -100 && any) best = g.recon.aps.front().rssi;
    }
    bool running;
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        running = g.run.running;
    }
    bool capturing;
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        capturing = g.cap.running;
    }
    int unread;
    {
        std::lock_guard<std::mutex> lk(g.alertMx);
        unread = g.alertsUnread;
    }
    float rest = 12 + 16;
    if (!g.cfg.pinHash.empty() || U.buttonsLocked) rest += 11;
    if (U.elevated) rest += l.TextW("ADM") + 6;
    if (running) rest += l.TextW("LUA") + 6;
    if (capturing) rest += l.TextW("REC") + 14;
    if (unread > 0) rest += l.TextW(Fmt("!%d", unread)) + 6;

    float x = LW - 3;
    std::string clock = ClockText(g.cfg.clock24h);
    x -= l.TextW(clock);
    l.Text(x, 1, t.fg, clock);
    x -= 8;
    // battery: percent ("+" while plugged in), or a plug and AC on a PC without one
    if (U.power.hasBattery) {
        std::string pct = Fmt("%d%%%s", U.power.percent, U.power.onAc ? "+" : "");
        x -= l.TextW(pct);
        l.Text(x, 1, U.power.percent <= 15 && !U.power.onAc ? t.bad : t.fg, pct);
        x -= 18;
        l.Frame(x, 4, 14, 8, t.fg);
        l.Fill(x + 14, 6, 2, 4, t.fg);
        int fill = std::clamp(U.power.percent, 0, 100) * 12 / 100;
        l.Fill(x + 1, 5, (float)fill, 6, U.power.charging ? t.good : t.fg);
    } else {
        x -= l.TextW("AC");
        l.Text(x, 1, t.fg, "AC");
        x -= 9;
        l.Pix(x, 4, kPlug, 7, t.fg);
    }
    // memory in use on the whole PC
    if (g.cfg.statusRam && U.stats.ramPct > 0) {
        std::string ram = Fmt("RAM %d%%", U.stats.ramPct);
        float w = l.TextW(ram);
        if (x - 8 - w - rest >= 3 + l.TextW(title) + 10) {
            x -= 8 + w;
            l.Text(x, 1, U.stats.ramPct >= 90 ? t.warn : t.fg, ram);
        }
    }
    x -= 12;
    l.Pix(x, 4, g.cfg.soundOn && g.cfg.volume > 0 ? kSpeaker : kMuted, 7, g.cfg.soundOn ? t.fg : t.dim);
    // wifi state
    x -= 16;
    if (prob == ReconProblem::RadioOff || prob == ReconProblem::NoAdapter || prob == ReconProblem::LocationOff ||
        prob == ReconProblem::NoService)
        l.Text(x + 1, 1, t.bad, "x");
    else
        l.Bars(x, 3, any ? best : -90, t.fg, Scale(t.dim, 0.6f));
    if (!g.cfg.pinHash.empty() || U.buttonsLocked) {
        x -= 11;
        l.Pix(x, 4, kLockIco, 7, U.buttonsLocked ? t.warn : t.fg);
    }
    if (U.elevated) {
        x -= l.TextW("ADM") + 6;
        l.Text(x, 1, t.warn, "ADM");
    }
    if (running) {
        x -= l.TextW("LUA") + 6;
        l.Text(x, 1, t.warn, Blink("LUA"));
    }
    if (capturing) {
        x -= l.TextW("REC") + 14;
        if (std::fmod(ImGui::GetTime(), 1.0) < 0.6) l.Fill(x, 5, 6, 6, t.bad);
        l.Text(x + 8, 1, t.bad, "REC");
    }
    if (unread > 0) {
        std::string s = Fmt("!%d", unread);
        x -= l.TextW(s) + 6;
        l.Text(x, 1, t.bad, s);
    }
    l.Fill(0, 15, LW, 1, t.dim);
}

void DrawFooter(const Lcd& l, const std::string& hints) {
    const Theme& t = Th();
    l.Fill(0, 207, LW, 1, t.dim);
    std::string st = G().Status();
    if (!st.empty()) {
        l.Text(3, 208, t.accent, Fit(st, 67));
    } else {
        l.Text(3, 208, t.dim, Fit(hints, 67));
    }
}

void Tabs(const Lcd& l, Input& in, const std::vector<std::string>& names, int& tab, float y, std::string right = "") {
    const Theme& t = Th();
    float x = 3;
    for (int i = 0; i < (int)names.size(); i++) {
        float w = l.TextW(names[i]) + 10;
        bool s = i == tab;
        if (in.click && Hover(in, x, y, w, 13)) {
            tab = i;
            in.click = false;
            Click(Sfx::Nav);
        }
        if (s) l.Fill(x, y, w, 13, t.hiBg);
        else l.Frame(x, y, w, 13, Scale(t.dim, 0.7f));
        l.Text(x + 5, y, s ? t.hiFg : t.dim, names[i]);
        x += w + 4;
    }
    if (in.left) { tab = (tab + (int)names.size() - 1) % (int)names.size(); Click(Sfx::Nav); }
    if (in.right) { tab = (tab + 1) % (int)names.size(); Click(Sfx::Nav); }
    in.left = in.right = false;
    if (!right.empty()) l.TextR(LW - 4, y, t.dim, right);
    l.Fill(0, y + 15, LW, 1, Scale(t.dim, 0.6f));
}

// ------------------------------------------------------------- dashboard
std::string DashboardScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    struct Tile { const char* name; const char* const* icon; Scr target; std::string sub; };
    int aps, unread;
    ReconProblem prob;
    bool capRun, npcap, payRun;
    uint64_t pk;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        aps = (int)g.recon.aps.size();
        prob = g.recon.problem;
    }
    {
        std::lock_guard<std::mutex> lk(g.alertMx);
        unread = g.alertsUnread;
    }
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        capRun = g.cap.running;
        npcap = g.cap.npcap;
        pk = g.cap.packets;
    }
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        payRun = g.run.running;
    }
    std::string reconSub = prob == ReconProblem::LocationOff ? "LOCATION OFF"
                           : prob == ReconProblem::RadioOff  ? "RADIO OFF"
                           : prob == ReconProblem::NoAdapter ? "NO ADAPTER"
                                                             : Fmt("%d APs", aps);
    Tile tiles[6] = {
        {"ALERTS", kIcoAlert, Scr::Alerts, unread ? Fmt("%d NEW", unread) : "NONE NEW"},
        {"PAYLOADS", kIcoPayload, Scr::Payloads, payRun ? "RUNNING" : "READY"},
        {"RECON", kIcoRecon, Scr::Recon, reconSub},
        {"CAPTURE", kIcoCapture, Scr::Capture, capRun ? Fmt("REC %llu", (unsigned long long)pk) : npcap ? "IDLE" : "NO NPCAP"},
        {"LOOT", kIcoLoot, Scr::Loot, ""},
        {"SETTINGS", kIcoSettings, Scr::Settings, Th().name},
    };
    const float tw = 150, th = 78, gx = 9, gy = 6, x0 = (LW - (3 * tw + 2 * gx)) / 2, y0 = 21;
    int before = s.sel;
    if (in.left) s.sel = (s.sel + 5) % 6;
    if (in.right) s.sel = (s.sel + 1) % 6;
    if (in.up || in.down) s.sel = (s.sel + 3) % 6;
    if (in.wheel > 0) s.sel = (s.sel + 5) % 6;
    if (in.wheel < 0) s.sel = (s.sel + 1) % 6;
    if (s.sel != before) Click(Sfx::Nav);
    int open = -1;
    for (int i = 0; i < 6; i++) {
        float x = x0 + (i % 3) * (tw + gx), y = y0 + (i / 3) * (th + gy);
        if ((in.click || in.dbl) && Hover(in, x, y, tw, th)) {
            s.sel = i;
            open = i;
        }
        bool sel = i == s.sel;
        if (sel) l.Fill(x, y, tw, th, t.hiBg);
        else l.Frame(x, y, tw, th, t.dim);
        ImU32 fg = sel ? t.hiFg : t.fg;
        l.Pix(x + tw / 2 - 18, y + 6, tiles[i].icon, 12, fg, 3);
        l.TextC(x + tw / 2, y + 46, fg, tiles[i].name);
        l.TextC(x + tw / 2, y + 61, sel ? t.hiFg : t.dim, tiles[i].sub);
    }
    if (in.a) open = s.sel;
    if (open >= 0) Push(tiles[open].target);
    size_t lootCount = 0;
    static uint64_t lootCountAt = 0;
    static size_t lootCountCache = 0;
    if (TickMs() - lootCountAt > 3000) {
        std::error_code ec;
        lootCountCache = 0;
        for (auto it = fs::recursive_directory_iterator(LootDir(), ec); !ec && it != fs::recursive_directory_iterator();
             it.increment(ec))
            if (it->is_regular_file()) lootCountCache++;
        lootCountAt = TickMs();
    }
    lootCount = lootCountCache;
    l.TextC(LW / 2, 189, t.dim,
            Fmt("APS %d  |  ALERTS %d  |  LOOT %zu FILES  |  VENDORS %zuK", aps, unread, lootCount,
                OuiDb::I().Count() / 1000));
    return "ARROWS: MOVE   A: OPEN   P: POWER MENU";
}

// ----------------------------------------------------------------- recon
// ---- recon exports and the signal history (shared by RECON and ACCESS POINT)
std::string Generator() { return Fmt("WinPager %s by SodaDaPimp", kAppVersion); }

void SaveReconScan(const std::vector<ApInfo>& aps, const std::string& adapter, bool json) {
    App& g = G();
    if (aps.empty()) {
        g.SetStatus("NOTHING TO SAVE YET");
        PlaySfx(Sfx::Error);
        return;
    }
    fs::path p = LootDir() / "recon" / Utf8ToPath("scan_" + NowStamp() + (json ? ".json" : ".csv"));
    std::string text = json ? ReconJson(aps, UnixNow(), adapter, Generator()) : ReconCsv(aps);
    if (WriteFileText(p, text)) { g.SetStatus("SAVED " + RelToApp(p)); PlaySfx(Sfx::PayloadDone); }
    else { g.SetStatus("COULD NOT SAVE"); PlaySfx(Sfx::Error); }
}

std::vector<RssiSample> RssiHistory(const std::string& bssid) {
    App& g = G();
    std::lock_guard<std::mutex> lk(g.reconMx);
    auto it = g.recon.history.find(bssid);
    if (it == g.recon.history.end()) return {};
    return std::vector<RssiSample>(it->second.begin(), it->second.end());
}

void SaveApSnapshot(const ApInfo& a, bool json) {
    App& g = G();
    std::vector<RssiSample> h = RssiHistory(a.bssidStr);
    std::string name = a.bssidStr;
    std::replace(name.begin(), name.end(), ':', '-');
    fs::path p = LootDir() / "recon" / Utf8ToPath("ap_" + name + "_" + NowStamp() + (json ? ".json" : ".csv"));
    std::string text = json ? ApSnapshotJson(a, h, UnixNow(), Generator()) : ApSnapshotCsv(a, h);
    if (WriteFileText(p, text)) { g.SetStatus("SAVED " + RelToApp(p)); PlaySfx(Sfx::PayloadDone); }
    else { g.SetStatus("COULD NOT SAVE"); PlaySfx(Sfx::Error); }
}

// Signal line graph, -100..-30 dBm, newest reading at the right edge.
void DrawRssiGraph(const Lcd& l, float x, float y, float w, float h, const std::vector<RssiSample>& hist, int slots,
                   bool axis) {
    const Theme& t = Th();
    auto ypos = [&](int dbm) { return y + (h - 1) * (1.0f - (float)(std::clamp(dbm, -100, -30) + 100) / 70.0f); };
    for (int d = -90; d <= -30; d += 20) {
        float yy = std::floor(ypos(d));
        for (float xx = x; xx < x + w; xx += 4) l.Fill(xx, yy, 2, 1, Scale(t.dim, 0.45f));
        if (axis) l.TextR(x - 4, yy - 6, t.dim, std::to_string(d));
    }
    l.Frame(x - 1, y - 1, w + 2, h + 2, Scale(t.dim, 0.6f));
    int n = (int)hist.size(), first = std::max(0, n - slots);
    float dx = (w - 1) / (float)std::max(1, slots - 1);
    float px = 0, py = 0;
    for (int i = first; i < n; i++) {
        float xx = x + w - 1 - (float)(n - 1 - i) * dx, yy = ypos(hist[i].rssi);
        if (i > first) l.Line(px, py, xx, yy, t.fg);
        px = xx;
        py = yy;
    }
    if (n) l.Fill(px - 1, py - 1, 3, 3, t.accent);
    if (n < 2) l.TextC(x + w / 2, y + h / 2 - 6, t.dim, n ? "waiting for the next scan..." : "no readings yet");
}

std::string ReconScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    std::vector<ApInfo> aps;
    ReconProblem prob;
    std::string probText, adapter;
    bool scanning;
    int64_t last;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        aps = g.recon.aps;
        prob = g.recon.problem;
        probText = g.recon.problemText;
        scanning = g.recon.scanning;
        last = g.recon.lastScan;
        adapter = g.recon.adapter;
    }
    std::string right = scanning ? Blink("SCANNING...")
                        : last  ? Fmt("%zu APs  %s ago", aps.size(), AgoText(UnixNow() - last).c_str())
                                : "";
    if (in.b) { Pop(); return ""; }
    int oldTab = s.tab;
    Tabs(l, in, {"APS", "CHANNELS", "CLIENTS"}, s.tab, 17, right);
    if (s.tab != oldTab) { s.sel = s.tab == 0 ? 3 : 0; s.scroll = 0; }

    if (s.tab == 0) {
        struct Item { std::string label; int kind; }; // kind: 0 fix, 1 rescan, 2 save, 3 ap
        std::vector<Item> items;
        if (prob == ReconProblem::LocationOff) items.push_back({"> FIX: TURN ON WINDOWS LOCATION", 0});
        else if (prob == ReconProblem::RadioOff) items.push_back({"> FIX: TURN THE WI-FI RADIO ON", 0});
        items.push_back({"> RESCAN NOW   (R)", 1});
        items.push_back({"> SAVE THIS SCAN TO LOOT: CSV   (C)", 2});
        items.push_back({"> SAVE THIS SCAN TO LOOT: JSON  (J)", 4});
        size_t firstAp = items.size();
        for (size_t i = 0; i < aps.size(); i++) items.push_back({"", 3});
        if (prob != ReconProblem::None) {
            l.Text(4, 33, t.warn, Fit(ToUpper(probText), 66));
        } else {
            l.Text(4, 33, t.dim, " SSID                 CH  dBm SECURITY  VENDOR     BAND");
        }
        if (s.arg == "jump") {
            if (!aps.empty()) s.sel = (int)firstAp;
            if (!aps.empty() || in.up || in.down || in.a || in.click) s.arg.clear();
        }
        if (in.hot == 'r') { RequestScan(true); g.SetStatus("SCANNING..."); Click(Sfx::Confirm); }
        if (in.hot == 'c' || in.hot == 'j') SaveReconScan(aps, adapter, in.hot == 'j');
        int act = ListView(l, in, s.sel, s.scroll, (int)items.size(), 2, 47, LW - 8, 206, nullptr,
            [&](int i, float y, bool sel) {
                ImU32 fg = sel ? t.hiFg : t.fg, dim = sel ? t.hiFg : t.dim;
                if (items[i].kind != 3) {
                    l.Text(6, y, items[i].kind == 0 ? (sel ? t.hiFg : t.warn) : fg, items[i].label);
                    return;
                }
                const ApInfo& a = aps[i - firstAp];
                l.Bars(4, y + 1, a.rssi, fg, sel ? Scale(t.hiFg, 0.5f) : Scale(t.dim, 0.6f));
                if (a.connected) l.Text(17, y, sel ? t.hiFg : t.good, "*");
                ImU32 sc = a.security == "OPEN" ? (sel ? t.hiFg : t.bad) : a.security == "WEP" ? (sel ? t.hiFg : t.warn) : fg;
                l.Text(24, y, a.hidden ? dim : fg, PadRight(a.ssid, 19));
                l.TextR(178, y, fg, std::to_string(a.channel));
                l.TextR(210, y, fg, std::to_string(a.rssi));
                l.Text(216, y, sc, PadRight(a.security, 9));
                l.Text(286, y, dim, PadRight(a.vendor, 10));
                std::string band = a.band == 2 ? "2.4" : a.band == 5 ? "5" : a.band == 6 ? "6" : "?";
                l.Text(363, y, dim, band + "G " + a.phy);
            });
        if (act >= 0) {
            switch (items[act].kind) {
            case 0:
                if (prob == ReconProblem::LocationOff) {
                    ShellOpen("ms-settings:privacy-location");
                    g.SetStatus("TURN ON LOCATION SERVICES, THEN RESCAN", 6000);
                } else {
                    std::string m;
                    TurnRadioOn(m);
                    g.SetStatus(ToUpper(m), 5000);
                }
                break;
            case 1: RequestScan(true); g.SetStatus("SCANNING..."); Click(Sfx::Confirm); break;
            case 2: SaveReconScan(aps, adapter, false); break;
            case 4: SaveReconScan(aps, adapter, true); break;
            case 3: Push(Scr::ApDetail, aps[act - firstAp].bssidStr); break;
            }
        }
        return "A: OPEN   < >: TABS   R C J: RESCAN CSV JSON   B: BACK";
    }

    if (s.tab == 1) {
        int c24[15] = {0};
        std::map<int, int> c5;
        int six = 0, maxc = 1;
        for (const ApInfo& a : aps) {
            if (a.band == 2 && a.channel >= 1 && a.channel <= 14) maxc = std::max(maxc, ++c24[a.channel]);
            else if (a.band == 5) maxc = std::max(maxc, ++c5[a.channel]);
            else if (a.band == 6) six++;
        }
        maxc = std::max(maxc, 3);
        const float base = 166, top = 64, hmax = base - top;
        l.Text(6, 34, t.dim, "2.4 GHz");
        for (int ch = 1; ch <= 13; ch++) {
            float x = 8.0f + (ch - 1) * 17;
            float h = hmax * c24[ch] / maxc;
            ImU32 col = (ch == 1 || ch == 6 || ch == 11) ? t.fg : t.dim;
            if (c24[ch]) l.Fill(x, base - h, 12, h, col);
            l.Fill(x, base, 12, 1, Scale(t.dim, 0.6f));
            l.TextC(x + 6, base + 3, col, std::to_string(ch));
            if (c24[ch]) l.TextC(x + 6, base - h - 13, t.accent, std::to_string(c24[ch]));
        }
        l.Fill(236, 36, 1, 150, Scale(t.dim, 0.5f));
        l.Text(244, 34, t.dim, "5 GHz");
        int i = 0;
        for (auto& [ch, n] : c5) {
            if (i >= 10) break;
            float x = 246.0f + i * 23;
            float h = hmax * n / maxc;
            if (n) l.Fill(x, base - h, 16, h, t.fg);
            l.TextC(x + 8, base + 3, t.fg, std::to_string(ch));
            l.TextC(x + 8, base - h - 13, t.accent, std::to_string(n));
            i++;
        }
        if (c5.empty()) l.Text(250, 90, t.dim, "no 5 GHz networks");
        // Suggest the least loaded of 1/6/11 (neighbours overlap +/-4 channels).
        int best = 1;
        double bestLoad = 1e9;
        for (int cand : {1, 6, 11}) {
            double load = 0;
            for (const ApInfo& a : aps)
                if (a.band == 2 && std::abs(a.channel - cand) <= 4)
                    load += (5 - std::abs(a.channel - cand)) * std::max(1, a.rssi + 100);
            if (load < bestLoad) { bestLoad = load; best = cand; }
        }
        l.Text(6, 188, t.accent, Fmt("BEST 2.4 GHz CHANNEL: %d", best));
        l.TextR(LW - 6, 188, t.dim, Fmt("6 GHz APs: %d", six));
        if (in.a) { RequestScan(true); g.SetStatus("SCANNING..."); }
        return "A: RESCAN   ARROWS < >: TABS   B: BACK";
    }

    // clients seen probing during capture
    std::vector<ClientRec> cl;
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        for (auto& [k, v] : g.cap.clients) cl.push_back(v);
    }
    std::sort(cl.begin(), cl.end(), [](const ClientRec& a, const ClientRec& b) { return a.last > b.last; });
    if (cl.empty()) {
        l.TextC(LW / 2, 70, t.fg, "NO CLIENTS YET");
        l.TextC(LW / 2, 92, t.dim, "Phones and laptops show up here when");
        l.TextC(LW / 2, 106, t.dim, "CAPTURE runs in monitor mode on a Wi-Fi");
        l.TextC(LW / 2, 120, t.dim, "adapter whose driver supports it.");
        return "ARROWS < >: TABS   B: BACK";
    }
    l.Text(4, 33, t.dim, " CLIENT MAC         VENDOR     PROBES  LAST SEEN  SSIDS");
    int act = ListView(l, in, s.sel, s.scroll, (int)cl.size(), 2, 47, LW - 8, 206, nullptr, [&](int i, float y, bool sel) {
        ImU32 fg = sel ? t.hiFg : t.fg, dim = sel ? t.hiFg : t.dim;
        const ClientRec& c = cl[i];
        l.Text(6, y, fg, c.mac);
        l.Text(132, y, dim, PadRight(c.vendor, 10));
        l.TextR(250, y, fg, std::to_string(c.probes));
        l.Text(258, y, dim, AgoText(UnixNow() - c.last) + " ago");
        std::string ss;
        for (auto& x : c.ssids) ss += (ss.empty() ? "" : ",") + x;
        l.Text(330, y, fg, Fit(ss.empty() ? "<any>" : ss, 20));
    });
    if (act >= 0) {
        const ClientRec& c = cl[act];
        std::string ss;
        for (auto& x : c.ssids) ss += "  " + x + "\n";
        uint8_t m[6];
        std::string vlong = ParseMac(c.mac, m) ? OuiDb::I().Find(m).longName : c.vendor;
        ShowMessage("CLIENT", Fmt("MAC: %s\nVendor: %s\nProbes: %llu\nFirst seen: %s\nLast seen: %s\nSignal: %d dBm\n\nLooking for:\n%s",
                                  c.mac.c_str(), vlong.c_str(),
                                  (unsigned long long)c.probes, DateTimeText(c.first).c_str(), DateTimeText(c.last).c_str(),
                                  c.dbm, ss.empty() ? "  (any network)\n" : ss.c_str()));
    }
    return "A: DETAILS   ARROWS < >: TABS   B: BACK";
}

std::string ApDetailScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    ApInfo a;
    bool found = false, visible = false, scanning = false;
    int64_t last = 0;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        auto it = g.recon.seen.find(s.arg);
        if (it != g.recon.seen.end()) { a = it->second; found = true; }
        for (auto& x : g.recon.aps)
            if (x.bssidStr == s.arg) { a = x; visible = found = true; }
        scanning = g.recon.scanning;
        last = g.recon.lastScan;
    }
    if (in.b) { Pop(); return ""; }
    if (!found) {
        l.TextC(LW / 2, 90, t.dim, "This access point is gone.");
        return "B: BACK";
    }
    std::vector<RssiSample> hist = RssiHistory(a.bssidStr);
    std::string live = scanning ? "LIVE  " + Blink("SCANNING") : last ? "LIVE  " + AgoText(UnixNow() - last) + " AGO" : "LIVE";
    int oldTab = s.tab;
    Tabs(l, in, {"INFO", "SIGNAL", "ACTIONS"}, s.tab, 17, live);
    if (s.tab != oldTab) s.sel = s.scroll = 0;
    if (in.hot == 'c' || in.hot == 'j') SaveApSnapshot(a, in.hot == 'j');
    if (in.hot == 'r') { RequestScan(true); g.SetStatus("SCANNING..."); Click(Sfx::Confirm); }

    if (s.tab == 0) { // ---- INFO
        auto row = [&](float y, const char* k, const std::string& v, ImU32 c) {
            l.Text(6, y, t.dim, k);
            l.Text(96, y, c, Fit(v, 54));
        };
        float y = 34;
        row(y, "SSID", (a.hidden ? std::string("<hidden>") : a.ssid) + (a.connected ? "   (connected)" : ""), a.hidden ? t.dim : t.accent); y += 13;
        row(y, "BSSID", a.bssidStr + "   OUI " + OuiPrefix(a.bssidStr), t.fg); y += 13;
        row(y, "VENDOR", a.vendorLong, t.fg); y += 13;
        row(y, "CHANNEL", Fmt("%d   %s GHz   %d MHz", a.channel, BandText(a.band).c_str(), a.freqMHz), t.fg); y += 13;
        row(y, "SIGNAL", Fmt("%d dBm   link quality %d%%%s", a.rssi, a.quality, visible ? "" : "   (not in last scan)"), visible ? t.fg : t.warn);
        l.Bars(452, y + 1, a.rssi, t.fg, Scale(t.dim, 0.6f));
        y += 13;
        row(y, "SECURITY", a.security + (a.akm.empty() ? "" : "   (" + a.akm + ")") + (a.pmf >= 0 ? std::string("   PMF ") + PmfLabel(a.pmf) : ""), a.security == "OPEN" ? t.bad : t.fg); y += 13;
        row(y, "STANDARD", a.phy + Fmt("   beacon %d ms", a.beaconMs) + (a.country.empty() ? "" : "   country " + a.country), t.fg); y += 13;
        if (a.stations >= 0) { row(y, "LOAD", Fmt("%d clients   %d%% airtime busy", a.stations, a.utilPct), t.fg); y += 13; }
        row(y, "SEEN", Fmt("%d scan%s   first %s   last %s ago", a.timesSeen, a.timesSeen == 1 ? "" : "s", TimeOfDay(a.firstSeen).c_str(), AgoText(UnixNow() - a.lastSeen).c_str()), t.fg);
        l.Text(6, 174, t.dim, "SIGNAL");
        DrawRssiGraph(l, 96, 161, LW - 104, 42, hist, std::clamp((int)hist.size(), 30, 100), false);
        if (in.a) { s.tab = 2; s.sel = s.scroll = 0; Click(Sfx::Nav); }
        return "A: ACTIONS   < >: TABS   C J: SAVE CSV JSON   B: BACK";
    }

    if (s.tab == 1) { // ---- SIGNAL
        int lo = 0, hi = 0;
        double sum = 0;
        for (size_t i = 0; i < hist.size(); i++) {
            int v = hist[i].rssi;
            if (i == 0 || v < lo) lo = v;
            if (i == 0 || v > hi) hi = v;
            sum += v;
        }
        l.Text(6, 34, visible ? t.accent : t.warn, Fmt("NOW %d dBm  %d%%", a.rssi, a.quality));
        if (!hist.empty())
            l.TextR(LW - 6, 34, t.fg, Fmt("MIN %d   MAX %d   AVG %.1f   %zu READINGS", lo, hi, sum / (double)hist.size(), hist.size()));
        const int slots = std::clamp((int)hist.size(), 30, 100); // the scale grows until 100 readings
        DrawRssiGraph(l, 34, 52, LW - 40, 138, hist, slots, true);
        if (!hist.empty()) {
            size_t first = hist.size() > (size_t)slots ? hist.size() - slots : 0;
            l.Text(34, 193, t.dim, TimeOfDay(hist[first].t));
            l.TextC(LW / 2, 193, t.dim, a.hidden ? a.bssidStr : Fit(a.ssid, 24));
            l.TextR(LW - 6, 193, t.dim, TimeOfDay(hist.back().t));
        }
        if (in.a) { s.tab = 2; s.sel = s.scroll = 0; Click(Sfx::Nav); }
        return "A: ACTIONS   < >: TABS   C J: SAVE CSV JSON   B: BACK";
    }

    // ---- ACTIONS
    bool watched = IsWatched(a.hidden ? "" : a.ssid, a.bssidStr);
    std::vector<std::string> acts = {watched ? "> STOP WATCHING THIS NETWORK" : "> WATCH THIS NETWORK (ALERT WHEN SEEN)",
                                     "> RUN A RECON PAYLOAD ON THIS AP",
                                     "> SAVE SNAPSHOT + SIGNAL HISTORY: CSV   (C)",
                                     "> SAVE SNAPSHOT + SIGNAL HISTORY: JSON  (J)",
                                     "> COPY BSSID",
                                     "> COPY ALL DETAILS",
                                     "> RESCAN NOW   (R)",
                                     "> TRUST THIS AP FOR WIDS (NOT A ROGUE)"};
    int act = ListView(l, in, s.sel, s.scroll, (int)acts.size(), 2, 35, LW - 8, 206, nullptr,
                       [&](int i, float yy, bool sel) { l.Text(6, yy, sel ? t.hiFg : t.fg, acts[i]); }, false);
    switch (act) {
    case 0: {
        std::string key = a.hidden ? a.bssidStr : a.ssid;
        if (watched) {
            if (IsWatched("", a.bssidStr)) ToggleWatch(a.bssidStr);
            if (!a.hidden && IsWatched(a.ssid, "")) ToggleWatch(a.ssid);
            g.SetStatus("REMOVED FROM WATCHLIST");
        } else {
            ToggleWatch(key);
            g.SetStatus("WATCHING " + ToUpper(key));
        }
        break;
    }
    case 1: Push(Scr::Payloads, "recon:" + a.bssidStr); break;
    case 2: SaveApSnapshot(a, false); break;
    case 3: SaveApSnapshot(a, true); break;
    case 4:
        CopyToClipboard(g.hwnd, a.bssidStr);
        g.SetStatus("BSSID COPIED");
        break;
    case 5:
        CopyToClipboard(g.hwnd, Fmt("SSID: %s\r\nBSSID: %s\r\nOUI: %s\r\nVendor: %s\r\nChannel: %d (%s GHz, %d MHz)\r\n"
                                    "Signal: %d dBm (link quality %d%%)\r\nSecurity: %s %s\r\nStandard: %s\r\n",
                                    a.ssid.c_str(), a.bssidStr.c_str(), OuiPrefix(a.bssidStr).c_str(), a.vendorLong.c_str(),
                                    a.channel, BandText(a.band).c_str(), a.freqMHz, a.rssi, a.quality, a.security.c_str(),
                                    a.akm.c_str(), a.phy.c_str()));
        g.SetStatus("DETAILS COPIED");
        break;
    case 6: RequestScan(true); g.SetStatus("SCANNING..."); Click(Sfx::Confirm); break;
    case 7: {
        if (a.hidden || a.ssid.empty()) { g.SetStatus("A HIDDEN NETWORK CAN'T BE TRUSTED BY NAME"); break; }
        std::string ssid = a.ssid, bssid = a.bssidStr;
        AskConfirm("TRUST THIS AP?", "Add to the WIDS trusted list:\n" + ssid + "\n" + bssid +
                   "\nThis name from any other address is then a ROGUE AP.", "TRUST", "CANCEL", [ssid, bssid] {
            std::string msg;
            WidsAddTrusted({{bssid, false, ssid, {}}}, msg);
            G().SetStatus(ToUpper(ssid) + ": " + ToUpper(msg));
        });
        break;
    }
    default: break;
    }
    return "A: SELECT   < >: TABS   B: BACK";
}

// --------------------------------------------------------------- capture
// ------------------------------------------------------------- expansion
// A on an add-on: pick one of its outside tools to launch (receive / analyse), or read
// what the pair can do. WinPager never transmits; sending is left to those tools.
void OpenExpDevice(const ExpDevice& d) {
    auto tools = ToolsFor(d);
    auto dlg = std::make_shared<Dialog>();
    dlg->kind = DlgKind::Picker;
    dlg->title = d.product;
    std::vector<std::string> names;
    for (const ExpTool* tp : tools) {
        bool gui = tp->exe[0] == 0;
        dlg->items.push_back((gui ? std::string("GET ") : std::string("LAUNCH ")) + tp->name + "  -  " + tp->desc);
        names.push_back(tp->name);
    }
    dlg->items.push_back("WHAT CAN WINPAGER DO WITH IT?");
    std::string can = d.can, catWhat = ExpCatWhat(d.cat), tx = ExpCatTx(d.cat), prod = d.product;
    dlg->onDone = [names, can, catWhat, tx, prod](bool ok, int sel, const std::string&) {
        if (!ok) return;
        if (sel >= (int)names.size()) {
            std::string body = catWhat + std::string("\n\nWinPager: ") + can;
            if (!tx.empty()) body += std::string("\n\n") + tx;
            ShowMessage(prod, body);
            return;
        }
        std::string why;
        if (ExpLaunchTool(names[sel], "", why)) {
            G().SetStatus("LAUNCHED " + ToUpper(names[sel]));
        } else if (why.find("http") != std::string::npos) {
            std::string url = why.substr(why.find("http"));
            AskConfirm(prod, ToUpper(names[sel]) + " is not installed.\nOpen its download page?", "OPEN", "CANCEL",
                       [url] { ShellOpen(url); });
        } else {
            G().SetStatus(ToUpper(why));
        }
    };
    PushDialog(dlg);
}

std::string ExpansionTab(const Lcd& l, Input& in, ScrState& s) {
    App& g = G();
    const Theme& t = Th();
    if (TickMs() - U.expAt > 4000 || s.arg == "rescan") {
        U.exp = ExpScanHardware();
        U.expAt = TickMs();
        if (s.arg == "rescan") { g.SetStatus(Fmt("HARDWARE SCAN: %zu ADD-ON%s", U.exp.size(), U.exp.size() == 1 ? "" : "S")); s.arg.clear(); }
    }
    struct Row { int kind; std::string a, b; const ExpDevice* dev; ImU32 col; }; // kind 0 action, 1 header, 2 device
    std::vector<Row> rows;
    rows.push_back({0, Fmt("> RESCAN FOR HARDWARE   (%zu plugged in now)", U.exp.size()), "", nullptr, t.fg});
    if (!U.exp.empty()) {
        rows.push_back({1, "PLUGGED IN NOW", "", nullptr, t.accent});
        for (const ExpFound& f : U.exp)
            rows.push_back({2, "  " + Fit(f.name, 44), f.idText + (f.comPort.empty() ? "" : "  " + f.comPort), f.known, t.good});
    }
    rows.push_back({1, "MODULES WINPAGER KNOWS  (plug one in by USB)", "", nullptr, t.accent});
    ExpCat lastCat = (ExpCat)-1;
    for (const ExpDevice& d : ExpCatalog()) {
        if (d.cat != lastCat) { rows.push_back({1, std::string("- ") + ExpCatName(d.cat), "", nullptr, t.dim}); lastCat = d.cat; }
        rows.push_back({2, std::string("  ") + d.vendor + " " + d.product, "", &d, t.fg});
    }
    int act = ListView(l, in, s.sel, s.scroll, (int)rows.size(), 2, 35, LW - 8, 206,
        [&](int i) { return rows[i].kind != 1; },
        [&](int i, float y, bool sel) {
            const Row& r = rows[i];
            l.Text(6, y, r.kind == 1 ? r.col : sel ? t.hiFg : r.col, r.a);
            if (!r.b.empty()) l.TextR(LW - 12, y, sel ? t.hiFg : t.dim, r.b);
        }, true, RH, true);
    if (act >= 0) {
        Row& r = rows[act];
        if (r.kind == 0) s.arg = "rescan";
        else if (r.kind == 2 && r.dev) OpenExpDevice(*r.dev);
    }
    int sel = std::clamp(s.sel, 0, (int)rows.size() - 1);
    if (rows[sel].kind == 2 && rows[sel].dev) return std::string("CAN: ") + rows[sel].dev->can;
    return "A: TOOLS FOR THIS ADD-ON   < >: TABS   B: BACK";
}

std::string CaptureScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    CaptureState c;
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        const CaptureState& x = g.cap;
        c.npcap = x.npcap; c.npcapVersion = x.npcapVersion; c.npcapError = x.npcapError; c.devices = x.devices;
        c.running = x.running; c.error = x.error; c.note = x.note; c.file = x.file; c.fileBytes = x.fileBytes;
        c.dlt = x.dlt; c.rfmon = x.rfmon; c.devDesc = x.devDesc; c.started = x.started; c.stopped = x.stopped;
        c.packets = x.packets; c.bytes = x.bytes; c.mgmt = x.mgmt; c.ctrl = x.ctrl; c.data = x.data;
        c.beacons = x.beacons; c.probes = x.probes; c.deauths = x.deauths; c.eapol = x.eapol; c.handshakes = x.handshakes;
        c.arp = x.arp; c.ipv4 = x.ipv4; c.ipv6 = x.ipv6; c.tcp = x.tcp; c.udp = x.udp; c.icmp = x.icmp; c.dns = x.dns;
        c.rate = x.rate; c.recent = x.recent;
        c.clients = x.clients;
        c.beaconAps = x.beaconAps;
    }
    if (in.b) { Pop(); return ""; }
    std::string right = c.running ? Fmt("%.0f pkt/s", c.rate) : "";
    int oldTab = s.tab;
    Tabs(l, in, {"SETUP", "LIVE", "FRAMES", "LINUX VM", "EXPANSION"}, s.tab, 17, right);
    if (s.tab != oldTab) { s.sel = 0; s.scroll = 0; }
    if (s.tab == 4) return ExpansionTab(l, in, s); // modular RF / hardware add-ons

    // selected adapter (remembered in settings)
    int devIdx = -1;
    for (int i = 0; i < (int)c.devices.size(); i++)
        if (c.devices[i].name == g.cfg.captureAdapter) devIdx = i;
    if (devIdx < 0 && !c.devices.empty()) devIdx = 0;
    auto toggleCapture = [&] {
        if (c.running) {
            g.SetStatus("STOPPING...");
            StopCapture();
        } else if (devIdx >= 0) {
            std::string err;
            bool rf = g.cfg.captureRfmon && c.devices[devIdx].wireless && c.devices[devIdx].monitor != 0;
            if (!StartCapture(c.devices[devIdx].name, rf, err)) { g.SetStatus("CAPTURE: " + ToUpper(err)); PlaySfx(Sfx::Error); }
            else s.tab = 1;
        }
    };

    if (s.tab == 0) {
        if (!c.npcap) {
            l.TextC(LW / 2, 44, t.warn, "NPCAP IS NOT INSTALLED");
            l.TextC(LW / 2, 64, t.fg, "Capture uses the free Npcap packet driver.");
            l.TextC(LW / 2, 78, t.fg, "Install it from npcap.com and tick");
            l.TextC(LW / 2, 92, t.accent, "\"Support raw 802.11 traffic (and monitor mode)\"");
            l.TextC(LW / 2, 106, t.dim, "then come back here and pick CHECK AGAIN.");
            std::vector<std::string> acts = {"> OPEN NPCAP.COM IN YOUR BROWSER", "> CHECK AGAIN"};
            int act = ListView(l, in, s.sel, s.scroll, 2, 100, 140, 280, 172, nullptr,
                               [&](int i, float y, bool sel) { l.Text(106, y, sel ? t.hiFg : t.fg, acts[i]); }, false);
            if (act == 0) ShellOpen("https://npcap.com/#download");
            if (act == 1) {
                if (LoadNpcap()) { g.SetStatus("NPCAP FOUND"); PlaySfx(Sfx::Confirm); }
                else { g.SetStatus("STILL NO NPCAP"); PlaySfx(Sfx::Error); }
            }
            return "A: SELECT   ARROWS < >: TABS   B: BACK";
        }
        std::string dev = devIdx >= 0 ? c.devices[devIdx].desc : "(none)";
        bool wireless = devIdx >= 0 && c.devices[devIdx].wireless;
        bool noMonitor = wireless && c.devices[devIdx].monitor == 0; // the driver said it can't
        bool offline = devIdx >= 0 && c.devices[devIdx].conn == 2;
        std::vector<std::pair<std::string, std::string>> rows = {
            {c.running ? "> STOP CAPTURE" : "> START CAPTURE", ""},
            {"ADAPTER", Fit(dev, 34) + (wireless ? " [WI-FI]" : "")},
            {"MONITOR MODE", !wireless ? "N/A (NOT WI-FI)" : noMonitor ? "NOT SUPPORTED" : OnOff(g.cfg.captureRfmon)},
            {"> PUT ADAPTER BACK TO MANAGED MODE", ""},
            {"> REFRESH ADAPTER LIST", ""},
            {"> MONITOR MODE WITH A USB ADAPTER + LINUX VM", ""},
        };
        int act = ListView(l, in, s.sel, s.scroll, (int)rows.size(), 2, 35, LW - 8, 35 + 6 * RH, nullptr,
            [&](int i, float y, bool sel) {
                l.Text(6, y, sel ? t.hiFg : t.fg, rows[i].first);
                if (!rows[i].second.empty()) l.TextR(LW - 12, y, sel ? t.hiFg : t.accent, rows[i].second);
            }, false);
        if (act == 0) toggleCapture();
        else if (act == 1 && !c.devices.empty() && !c.running) {
            int n = (devIdx + 1) % (int)c.devices.size();
            if (offline) // not connected: jump to the adapter this PC is online with (the one the hint names)
                for (int i = 0; i < (int)c.devices.size(); i++)
                    if (c.devices[i].online && i != devIdx) { n = i; break; }
            std::string name = c.devices[n].name;
            SetCfg([&](Config& x) { x.captureAdapter = name; });
        } else if (act == 2 && noMonitor) {
            g.SetStatus("THIS WI-FI CARD'S DRIVER HAS NO MONITOR MODE", 5000);
            PlaySfx(Sfx::Error);
        } else if (act == 2 && wireless && !c.running) {
            SetCfg([](Config& x) { x.captureRfmon = !x.captureRfmon; });
        } else if (act == 3 && noMonitor) {
            g.SetStatus("IT IS IN MANAGED MODE - THE ONLY MODE THIS CARD HAS", 5000);
        } else if (act == 3 && devIdx >= 0) {
            std::string name = c.devices[devIdx].name;
            g.Spawn([name] {
                std::string m;
                bool ok = ResetAdapterToManaged(name, m);
                G().SetStatus(ToUpper(m), 6000);
                PlaySfx(ok ? Sfx::Confirm : Sfx::Error);
            });
        } else if (act == 4) {
            RefreshCaptureDevices();
            g.SetStatus("ADAPTERS REFRESHED");
        } else if (act == 5) {
            s.tab = 3; s.sel = 0; s.scroll = 0;
            Click(Sfx::Nav);
        }
        float y = 35 + 6 * RH + 6;
        l.Fill(0, y - 3, LW, 1, Scale(t.dim, 0.5f));
        l.Text(6, y, t.dim, "DRIVER");
        l.Text(96, y, t.fg, Fit(c.npcapVersion, 54));
        y += 13;
        l.Text(6, y, t.dim, "RIGHTS");
        bool needAdmin = wireless && !noMonitor && g.cfg.captureRfmon;
        l.Text(96, y, U.elevated ? t.good : needAdmin ? t.warn : t.fg,
               U.elevated ? "administrator" : needAdmin ? "standard user - monitor mode usually needs admin"
                                                        : "standard user - enough for this adapter");
        y += 13;
        std::vector<std::pair<ImU32, std::string>> info;
        if (!c.error.empty())
            for (auto& line : WrapText("LAST ERROR: " + c.error, 66)) info.push_back({t.bad, line});
        if (noMonitor) {
            info.push_back({t.warn, "This card's driver has no monitor mode, so CAPTURE records only"});
            info.push_back({t.warn, "this PC's own traffic. Wi-Fi frames: LINUX VM (last row above)."});
        } else if (wireless) {
            info.push_back({t.dim, "Monitor mode needs a Wi-Fi adapter + driver that supports it."});
            info.push_back({t.dim, "Without it you still capture this PC's own traffic."});
        } else if (devIdx >= 0) {
            info.push_back({t.dim, "Captures this PC's own traffic: ARP, DNS, connections."});
        }
        if (offline) {
            std::string other;
            for (auto& d : c.devices)
                if (d.online && d.name != c.devices[devIdx].name) { other = d.desc; break; }
            if (other.empty()) info.push_back({t.bad, "Not connected to a network, so it has no traffic to record."});
            else info.push_back({t.bad, "Not connected (no traffic). A on ADAPTER: " + Fit(other, 24)});
        }
        for (auto& [col, line] : info) {
            if (y > 192) break;
            l.Text(6, y, col, line);
            y += 13;
        }
        return c.running ? "A: SELECT   (CAPTURE RUNNING)   B: BACK" : "A: SELECT   ARROWS < >: TABS   B: BACK";
    }

    if (s.tab == 1) {
        float y = 35;
        auto kv = [&](float x, float yy, const char* k, const std::string& v, ImU32 col) {
            l.Text(x, yy, t.dim, k);
            l.Text(x + 84, yy, col, v);
        };
        std::string state = c.running ? Fmt("RUNNING %s", AgoText(UnixNow() - c.started).c_str())
                            : c.started ? "STOPPED" : "NOT STARTED";
        kv(6, y, "STATE", state, c.running ? t.good : t.dim);
        kv(250, y, "RATE", Fmt("%.0f pkt/s", c.rate), t.fg);
        y += 13;
        kv(6, y, "ADAPTER", Fit(c.devDesc.empty() ? "-" : c.devDesc, 52), t.fg);
        y += 13;
        bool wifi = c.dlt == 127 || c.dlt == 105;
        std::string link = c.dlt < 0 ? "-" : c.dlt == 127 ? "802.11 + radiotap (monitor mode)"
                           : c.dlt == 105 ? "802.11 (monitor mode)" : c.dlt == 1 ? "Ethernet frames (managed mode)"
                           : c.dlt == 0 ? "loopback" : Fmt("link type %d", c.dlt);
        kv(6, y, "LINK", link, t.fg);
        y += 13;
        kv(6, y, "FILE", c.file.empty() ? "-" : Fit(RelToApp(c.file), 40) + "  " + HumanBytes(c.fileBytes), t.fg);
        y += 17;
        l.Fill(0, y - 3, LW, 1, Scale(t.dim, 0.5f));
        std::vector<std::pair<std::string, uint64_t>> cells;
        if (wifi) {
            cells = {{"PACKETS", c.packets}, {"BEACONS", c.beacons}, {"PROBES", c.probes}, {"DEAUTHS", c.deauths},
                     {"EAPOL", c.eapol}, {"HANDSHAKES", c.handshakes}, {"CLIENTS", c.clients.size()},
                     {"APS HEARD", c.beaconAps.size()}, {"MGMT", c.mgmt}, {"CONTROL", c.ctrl}, {"DATA", c.data},
                     {"BYTES", c.bytes}};
        } else {
            cells = {{"PACKETS", c.packets}, {"BYTES", c.bytes}, {"ARP", c.arp}, {"IPV4", c.ipv4},
                     {"IPV6", c.ipv6}, {"TCP", c.tcp}, {"UDP", c.udp}, {"DNS", c.dns}, {"ICMP", c.icmp}};
        }
        for (size_t i = 0; i < cells.size(); i++) {
            float x = 6.0f + (i % 3) * 158, yy = y + (i / 3) * 15.0f;
            l.Text(x, yy, t.dim, cells[i].first);
            std::string v = cells[i].first == "BYTES" ? HumanBytes(cells[i].second) : std::to_string(cells[i].second);
            l.TextR(x + 148, yy, t.fg, v);
        }
        bool idleOffline = false;
        if (c.running && c.packets == 0 && UnixNow() - c.started >= 3)
            for (auto& d : c.devices)
                if (d.desc == c.devDesc && d.conn == 2) idleOffline = true;
        if (!c.note.empty()) l.Text(6, 192, t.warn, Fit(c.note, 66));
        else if (idleOffline) l.Text(6, 192, t.warn, "Adapter not connected to a network - pick another on SETUP");
        if (in.a) toggleCapture();
        return c.running ? "A: STOP CAPTURE   ARROWS < >: TABS   B: BACK" : "A: START CAPTURE   ARROWS < >: TABS   B: BACK";
    }

    if (s.tab == 3) { // LINUX VM: monitor mode with a USB adapter passed through to a Linux VM
        const std::vector<VmGuideRow>& rows = VmGuideRows(64);
        const std::vector<std::string>& cmds = VmGuideCommands();
        int act = ListView(l, in, s.sel, s.scroll, (int)rows.size() + 1, 2, 35, LW - 8, 206, nullptr,
            [&](int i, float y, bool sel) {
                if (i == 0) {
                    l.Text(6, y, sel ? t.hiFg : t.fg, "> OPEN THIS GUIDE IN NOTEPAD");
                    return;
                }
                const VmGuideRow& r = rows[i - 1];
                if (r.kind == 'C' && !sel) l.Fill(4, y - 1, LW - 12, RH - 1, Scale(t.dim, 0.22f));
                ImU32 col = r.kind == 'H' ? t.accent : r.kind == 'W' ? t.warn : r.kind == 'L' ? t.dim
                          : r.kind == 'C' ? t.good : t.fg;
                l.Text(6, y, sel ? t.hiFg : col, r.text);
                if (!r.label.empty()) l.TextR(LW - 12, y, sel ? t.hiFg : t.dim, r.label);
            }, false);
        if (act == 0) {
            fs::path f = AppPath("LINUX VM CAPTURE GUIDE.txt");
            if (!WriteFileText(f, VmGuideText())) f = LootDir() / "linux_vm_capture_guide.txt";
            if (fs::exists(f) || WriteFileText(f, VmGuideText())) {
                ShellOpen("notepad.exe", "\"" + PathToUtf8(f) + "\"");
                g.SetStatus("OPENED " + ToUpper(RelToApp(f)) + " IN NOTEPAD", 5000);
                Click(Sfx::Confirm);
            } else {
                g.SetStatus("COULD NOT WRITE THE GUIDE FILE");
                PlaySfx(Sfx::Error);
            }
        } else if (act > 0 && rows[act - 1].cmd >= 0) {
            const std::string& cmd = cmds[rows[act - 1].cmd];
            if (CopyToClipboard(g.hwnd, cmd)) { g.SetStatus("COPIED: " + cmd, 5000); Click(Sfx::Confirm); }
            else { g.SetStatus("COULD NOT COPY"); PlaySfx(Sfx::Error); }
        }
        return "A: COPY COMMAND   UP/DOWN: SCROLL   < >: TABS   B: BACK";
    }

    // frames
    std::vector<FrameRec> fr(c.recent.begin(), c.recent.end());
    if (fr.empty()) {
        l.TextC(LW / 2, 90, t.dim, c.running ? "Waiting for interesting frames..." : "Start a capture to see frames here.");
        return "ARROWS < >: TABS   B: BACK";
    }
    int act = ListView(l, in, s.sel, s.scroll, (int)fr.size(), 2, 35, LW - 8, 206, nullptr, [&](int i, float y, bool sel) {
        ImU32 fg = sel ? t.hiFg : t.fg, dim = sel ? t.hiFg : t.dim;
        const FrameRec& f = fr[i];
        l.Text(6, y, dim, TimeOfDay(f.t));
        l.Text(70, y, f.kind == "DEAUTH" || f.kind == "DISASSOC" ? (sel ? t.hiFg : t.bad) : f.kind == "EAPOL" ? (sel ? t.hiFg : t.warn) : fg, PadRight(f.kind, 8));
        std::string who = f.src.empty() ? "" : f.src;
        l.Text(130, y, fg, PadRight(who, 17));
        std::string rest = !f.ssid.empty() ? "\"" + f.ssid + "\" " + f.info : f.info;
        if (!f.vendor.empty() && f.ssid.empty() && f.info.empty()) rest = f.vendor;
        l.Text(256, y, dim, Fit(rest, 31));
    });
    if (act >= 0) {
        const FrameRec& f = fr[act];
        ShowMessage(f.kind, Fmt("Time: %s\nFrom: %s\nVendor: %s\nSSID: %s\nChannel: %d\nSignal: %s\n%s", DateTimeText(f.t).c_str(),
                                f.src.c_str(), f.vendor.c_str(), f.ssid.c_str(), f.channel,
                                f.hasDbm ? Fmt("%d dBm", f.dbm).c_str() : "-", f.info.c_str()));
    }
    return "A: DETAILS   ARROWS < >: TABS   B: BACK";
}

// -------------------------------------------------------------- payloads
// The access point a recon payload runs against: the latest scan, else anything seen this session.
bool FindAp(const std::string& bssid, ApInfo& out) {
    App& g = G();
    std::lock_guard<std::mutex> lk(g.reconMx);
    for (const ApInfo& a : g.recon.aps)
        if (a.bssidStr == bssid) { out = a; return true; }
    auto it = g.recon.seen.find(bssid);
    if (it == g.recon.seen.end()) return false;
    out = it->second;
    return true;
}

std::string ApLabel(const ApInfo& a) { return a.hidden || a.ssid.empty() ? "<hidden> " + a.bssidStr : a.ssid; }

void RunReconPayload(const PayloadInfo& p, const ApInfo& a) {
    AskConfirm("RUN RECON PAYLOAD?",
               p.title + "\n\nTarget: " + ApLabel(a) + "\n" + a.bssidStr + Fmt("   ch %d   %d dBm   ", a.channel, a.rssi) + a.security,
               "RUN", "CANCEL", [p, a] {
                   if (StartPayload(p, &a)) Push(Scr::PayloadRun);
                   else G().SetStatus("A PAYLOAD IS ALREADY RUNNING");
               });
}

// Picks the recon target from the latest scan; `then` runs after a pick.
void ChooseReconTarget(std::function<void()> then) {
    App& g = G();
    std::vector<ApInfo> aps;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        aps = g.recon.aps;
    }
    if (aps.empty()) {
        ShowMessage("NO ACCESS POINTS", "Nothing to aim at yet.\nOpen RECON and let it scan, then come back.");
        return;
    }
    auto d = std::make_shared<Dialog>();
    d->kind = DlgKind::Picker;
    d->title = "CHOOSE TARGET AP";
    for (const ApInfo& a : aps)
        d->items.push_back(PadRight(ApLabel(a), 22) + Fmt(" ch%-3d %4d", a.channel, a.rssi) + "  " + a.bssidStr);
    d->onDone = [aps, then](bool ok, int sel, const std::string&) {
        if (!ok || sel < 0 || sel >= (int)aps.size()) return;
        U.reconTarget = aps[sel].bssidStr;
        G().SetStatus("TARGET: " + ToUpper(ApLabel(aps[sel])));
        if (then) then();
    };
    PushDialog(d);
}

std::string PayloadsScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    if (in.b) { Pop(); return ""; }
    if (in.hot == 'r') { // R: read the payload folders again (new or edited files show up)
        OpenPayloads();
        g.SetStatus(Fmt("PAYLOADS RELOADED: %zu USER  %zu RECON  %zu ALERTS", U.payloads.size(), U.reconPayloads.size(),
                        U.alertPayloads.size()));
        Click(Sfx::Confirm);
    }
    // From an access point's ACTIONS: open the RECON tab aimed at it.
    if (StartsWith(s.arg, "recon:")) {
        U.reconTarget = s.arg.substr(6);
        s.arg.clear();
        s.tab = 1;
        s.sel = s.scroll = 0;
    }
    bool running;
    std::string runTitle;
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        running = g.run.running;
        runTitle = g.run.info.title;
    }
    int oldTab = s.tab;
    const std::vector<PayloadInfo>& list = s.tab == 0 ? U.payloads : s.tab == 1 ? U.reconPayloads : U.alertPayloads;
    Tabs(l, in, {"USER", "RECON", "ALERTS"}, s.tab, 17, Fmt("%zu PAYLOADS", list.size()));
    const char* kHints = "A: RUN   < >: TABS   R: RELOAD   E: EDIT   B: BACK";
    if (s.tab != oldTab) { s.sel = s.scroll = 0; return kHints; }

    ApInfo target;
    bool haveTarget = !U.reconTarget.empty() && FindAp(U.reconTarget, target);
    if (s.tab == 0) {
        l.Text(4, 34, t.dim, "payloads\\user   .lua .ps1 .bat .cmd   run from here");
    } else if (s.tab == 1) {
        if (haveTarget) {
            l.Text(4, 34, t.dim, "TARGET");
            l.Text(52, 34, t.accent, Fit(ApLabel(target), 24));
            l.TextR(LW - 4, 34, t.fg, target.bssidStr + Fmt("  ch%d  %ddBm", target.channel, target.rssi));
        } else {
            l.Text(4, 34, t.warn, "NO TARGET - choose one below, or RECON > an AP > ACTIONS");
        }
    } else {
        Config c = g.Cfg();
        l.Text(4, 34, c.alertPayloads ? t.dim : t.warn,
               c.alertPayloads ? "run by themselves on alerts   A: try one with a test alert"
                               : "OFF in SETTINGS > ALERTS   A: try one with a test alert");
    }
    l.Fill(0, 47, LW, 1, Scale(t.dim, 0.6f));

    // kind: 0 running, 1 reload, 2 folder, 3 header, 4 payload, 5 choose target
    struct Row { int kind; std::string text; int payload; };
    std::vector<Row> rows;
    if (running) rows.push_back({0, "> RUNNING NOW: " + runTitle, -1});
    if (s.tab == 1) rows.push_back({5, haveTarget ? "> CHANGE TARGET AP" : "> CHOOSE TARGET AP", -1});
    rows.push_back({1, "> RELOAD LIST", -1});
    rows.push_back({2, s.tab == 0 ? "> OPEN payloads\\user" : s.tab == 1 ? "> OPEN payloads\\recon" : "> OPEN payloads\\alerts", -1});
    std::string cat = "\x01";
    for (int i = 0; i < (int)list.size(); i++) {
        if (list[i].category != cat) {
            cat = list[i].category;
            rows.push_back({3, ToUpper(cat), -1});
        }
        rows.push_back({4, list[i].title, i});
    }
    if (list.empty()) {
        const char* where = s.tab == 0 ? "payloads\\user" : s.tab == 1 ? "payloads\\recon" : "payloads\\alerts";
        l.TextC(LW / 2, 150, t.dim, std::string("No payloads in ") + where + " yet.");
    }
    int act = ListView(l, in, s.sel, s.scroll, (int)rows.size(), 2, 50, LW - 8, 206,
        [&](int i) { return rows[i].kind != 3; },
        [&](int i, float y, bool sel) {
            const Row& r = rows[i];
            if (r.kind == 3) {
                l.Fill(4, y + 6, 20, 1, t.dim);
                l.Text(28, y, t.accent, r.text);
                l.Fill(32 + l.TextW(r.text), y + 6, LW - 50 - l.TextW(r.text), 1, t.dim);
                return;
            }
            ImU32 fg = sel ? t.hiFg : (r.kind == 0 ? t.warn : r.kind == 5 && !haveTarget ? t.warn : t.fg);
            l.Text(r.kind == 4 ? 14.0f : 6.0f, y, fg, Fit(r.text, 54));
            if (r.kind == 4) l.TextR(LW - 14, y, sel ? t.hiFg : t.dim, "[" + ToUpper(list[r.payload].kind) + "]");
        }, false);
    if (in.hot == 'e') { // E: open the highlighted payload in an editor
        if (s.sel >= 0 && s.sel < (int)rows.size() && rows[s.sel].kind == 4) {
            std::string how;
            bool ok = OpenInEditor(list[rows[s.sel].payload].path, how);
            g.SetStatus(how + (ok ? " - SAVE, THEN R TO RELOAD" : ""), 5000);
            Click(ok ? Sfx::Confirm : Sfx::Error);
        } else {
            g.SetStatus("HIGHLIGHT A PAYLOAD, THEN PRESS E");
        }
    }
    if (act < 0) return kHints;
    const Row& r = rows[act];
    if (r.kind == 0) Push(Scr::PayloadRun);
    else if (r.kind == 1) { OpenPayloads(); g.SetStatus(Fmt("%zu PAYLOADS", list.size())); }
    else if (r.kind == 2) ShowInExplorer(s.tab == 0 ? PayloadDir() / "user" : s.tab == 1 ? PayloadDir() / "recon" : AlertPayloadDir());
    else if (r.kind == 5) ChooseReconTarget(nullptr);
    else if (r.kind == 4) {
        PayloadInfo p = list[r.payload];
        if (running) {
            g.SetStatus("A PAYLOAD IS ALREADY RUNNING");
            Push(Scr::PayloadRun);
        } else if (s.tab == 1) {
            if (haveTarget) RunReconPayload(p, target);
            else ChooseReconTarget([p] {
                ApInfo a;
                if (FindAp(U.reconTarget, a)) RunReconPayload(p, a);
            });
        } else if (s.tab == 2) {
            auto runTest = [p](const std::string& ev) {
                AlertRec a = MakeTestAlert(ev);
                if (StartPayload(p, nullptr, &a)) Push(Scr::PayloadRun);
                else G().SetStatus("A PAYLOAD IS ALREADY RUNNING");
            };
            if (!p.event.empty()) {
                AskConfirm("TEST ALERT PAYLOAD?",
                           p.title + "\n\nRuns it now with a made-up " + ToUpper(p.event) + " alert.\n" + p.event + "\\" + p.file,
                           "RUN", "CANCEL", [runTest, p] { runTest(p.event); });
            } else {
                auto d = std::make_shared<Dialog>();
                d->kind = DlgKind::Picker;
                d->title = "TEST WITH WHICH ALERT?";
                for (const std::string& ev : AlertEvents()) d->items.push_back(ToUpper(ev));
                d->onDone = [runTest](bool ok, int sel, const std::string&) {
                    if (ok && sel >= 0 && sel < (int)AlertEvents().size()) runTest(AlertEvents()[sel]);
                };
                PushDialog(d);
            }
        } else {
            std::string txt = p.title + "\n";
            if (!p.desc.empty()) txt += p.desc + "\n";
            txt += "\n";
            if (!p.author.empty()) txt += "by " + p.author + (p.version.empty() ? "" : "   v" + p.version) + "\n";
            txt += p.category + "\\" + p.file;
            AskConfirm("RUN PAYLOAD?", txt, "RUN", "CANCEL", [p] {
                if (StartPayload(p)) Push(Scr::PayloadRun);
                else G().SetStatus("A PAYLOAD IS ALREADY RUNNING");
            });
        }
    }
    return kHints;
}

std::string PayloadRunScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    RunState r;
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        r.active = g.run.active; r.running = g.run.running; r.failed = g.run.failed; r.stopped = g.run.stopped;
        r.info = g.run.info; r.loot = g.run.loot; r.started = g.run.started; r.ended = g.run.ended; r.note = g.run.note;
        r.exitCode = g.run.exitCode;
        r.lines = g.run.lines;
        r.canvas = g.run.canvas;
        r.keyPollAt = g.run.keyPollAt;
        r.fillOn = g.run.fillOn;
        r.fillRgb = g.run.fillRgb;
    }
    // A payload asking for buttons (pager.get_key) gets the D-pad, A and B.
    uint64_t now = TickMs();
    bool game = r.running && r.keyPollAt && now - r.keyPollAt < 1000;
    if (game) {
        std::vector<const char*> keys;
        if (in.up) keys.push_back("UP");
        if (in.down) keys.push_back("DOWN");
        if (in.left) keys.push_back("LEFT");
        if (in.right) keys.push_back("RIGHT");
        if (in.a) keys.push_back("A");
        bool stopAsk = false;
        if (in.b) {
            if (now - U.gameBAt < 450) stopAsk = true; // B twice: the way out of any game
            else keys.push_back("B");
            U.gameBAt = stopAsk ? 0 : now;
        }
        if (!keys.empty()) {
            std::lock_guard<std::mutex> lk(g.runMx);
            for (const char* k : keys) {
                g.run.keys.push_back(k);
                if (g.run.keys.size() > 16) g.run.keys.pop_front();
            }
        }
        in.up = in.down = in.left = in.right = in.a = in.b = false;
        in.wheel = 0;
        if (stopAsk) AskConfirm("STOP PAYLOAD?", "Stop " + r.info.title + "?", "STOP", "KEEP RUNNING", [] { StopPayload(); });
    }
    std::vector<std::string> wrapped;
    for (const std::string& line : r.lines)
        for (const std::string& w : WrapText(line, 66)) wrapped.push_back(w);
    const float y0 = 33, lh = 13;
    const int rows = (int)((206 - y0) / lh);
    int maxScroll = std::max(0, (int)wrapped.size() - rows);
    if (in.up || in.wheel > 0) { U.runScroll = std::max(0, std::min(U.runScroll, maxScroll) - (in.wheel > 0 ? 3 : 1)); U.runFollow = false; }
    if (in.down || in.wheel < 0) { U.runScroll += in.wheel < 0 ? 3 : 1; }
    if (in.left) { U.runScroll = std::max(0, std::min(U.runScroll, maxScroll) - rows); U.runFollow = false; }
    if (in.right) U.runScroll += rows;
    if (U.runScroll >= maxScroll) { U.runScroll = maxScroll; U.runFollow = true; }
    if (U.runFollow) U.runScroll = maxScroll;

    std::string state = r.running ? std::string("RUNNING ") + "|/-\\"[(int)(ImGui::GetTime() * 8) % 4]
                        : r.stopped ? "STOPPED" : r.failed ? "ERROR" : "DONE";
    ImU32 sc = r.running ? t.warn : r.failed ? t.bad : r.stopped ? t.dim : t.good;
    l.Text(4, 18, t.accent, Fit(r.info.title, r.note.empty() ? 44 : 22));
    if (!r.note.empty()) l.Text(4 + l.TextW(Fit(r.info.title, 22)) + 12, 18, t.dim, Fit(r.note, 22));
    int64_t secs = (r.running ? UnixNow() : r.ended) - r.started;
    l.TextR(LW - 4, 18, sc, state + "  " + AgoText(secs));
    l.Fill(0, 31, LW, 1, Scale(t.dim, 0.6f));
    for (int i = 0; i < rows && U.runScroll + i < (int)wrapped.size(); i++) {
        const std::string& w = wrapped[U.runScroll + i];
        ImU32 c = StartsWith(w, "[lua error]") || StartsWith(w, "[error]") ? t.bad
                  : StartsWith(w, "[") ? t.dim : t.fg;
        l.Text(4, y0 + i * lh, c, w);
    }
    if (wrapped.size() > (size_t)rows) {
        float trackH = rows * lh, thumbH = std::max(6.0f, trackH * rows / wrapped.size());
        l.Fill(LW - 3, y0, 2, trackH, Scale(t.dim, 0.4f));
        l.Fill(LW - 3, y0 + (trackH - thumbH) * U.runScroll / std::max(1, maxScroll), 2, thumbH, t.dim);
    }
    bool filled = r.running && r.fillOn;
    ImU32 ink = 0; // pager.draw() text on a pager.fill() colour: black or white, whichever shows
    if (filled) {  // pager.fill(): everything between the status bar and the footer, one colour
        uint32_t c = r.fillRgb;
        int cr = (c >> 16) & 0xFF, cg = (c >> 8) & 0xFF, cb = c & 0xFF;
        l.Fill(0, 17, LW, 206 - 17, IM_COL32(cr, cg, cb, 255));
        ink = (cr * 299 + cg * 587 + cb * 114) / 1000 > 140 ? IM_COL32(0, 0, 0, 255) : IM_COL32(255, 255, 255, 255);
    }
    bool drawn = r.running && !r.canvas.empty();
    if (drawn) { // pager.draw(): the payload's own screen, centred; # dim, * amber, @ bright
        if (!filled) l.Fill(0, y0 - 1, LW, 206 - y0 + 1, t.bg);
        std::vector<std::string> cl = Split(r.canvas, '\n');
        for (std::string& s : cl)
            if (!s.empty() && s.back() == '\r') s.pop_back();
        if ((int)cl.size() > rows) cl.resize(rows);
        float maxW = 0;
        for (const std::string& s : cl) maxW = std::max(maxW, l.TextW(s));
        float x0 = std::max(4.0f, (LW - maxW) / 2), yy = y0 + std::max(0, rows - (int)cl.size()) * lh / 2;
        for (const std::string& s : cl) {
            std::string base = s;
            for (char& ch : base)
                if (ch == '#' || ch == '*' || ch == '@') ch = ' ';
            l.Text(x0, yy, filled ? ink : t.fg, base);
            for (size_t i = 0; i < s.size(); i++) {
                char ch = s[i];
                if (ch != '#' && ch != '*' && ch != '@') continue;
                ImU32 cc = filled ? ink : ch == '#' ? t.dim : ch == '*' ? t.warn : t.accent;
                l.Text(x0 + l.TextW(s.substr(0, i)), yy, cc, std::string(1, ch));
            }
            yy += lh;
        }
    }
    if (wrapped.empty() && !drawn && !filled) l.Text(4, y0, t.dim, r.running ? "(no output yet)" : "(no output)");
    // spinner from pager.spinner()
    {
        std::lock_guard<std::mutex> lk(g.fxMx);
        if (g.spinOn && r.running) {
            std::string sp = std::string("|/-\\").substr((int)(ImGui::GetTime() * 10) % 4, 1) + " " + ToUpper(g.spinText);
            float w = l.TextW(sp) + 14;
            l.Fill(LW - w - 8, 188, w, 16, t.hiBg);
            l.Text(LW - w - 1, 189, t.hiFg, sp);
        }
    }
    if (in.b) {
        if (r.running) AskConfirm("STOP PAYLOAD?", "Stop " + r.info.title + "?", "STOP", "KEEP RUNNING", [] { StopPayload(); });
        else Pop();
    }
    if (in.a && !r.running && !r.loot.empty()) {
        OpenText(r.loot, PathToUtf8(r.loot.filename()));
        Push(Scr::TextView);
    }
    if (game) return "BUTTONS GO TO THE PAYLOAD   B TWICE QUICKLY: STOP";
    if (drawn) return "B: STOP";
    return r.running ? "UP/DOWN: SCROLL   B: STOP" : "A: OPEN LOOT FILE   UP/DOWN: SCROLL   B: BACK";
}

// ------------------------------------------------------------------ loot
std::string LootScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    if (in.b) { Pop(); return ""; }
    if (U.lootFor != s.arg || TickMs() - U.lootAt > 2500) ListLoot(s.arg);
    l.Text(4, 18, t.dim, Fit("loot\\" + s.arg, 60));
    l.TextR(LW - 4, 18, t.dim, Fmt("%zu items", U.loot.size()));
    l.Fill(0, 32, LW, 1, Scale(t.dim, 0.6f));
    int count = 1 + (int)U.loot.size();
    int act = ListView(l, in, s.sel, s.scroll, count, 2, 35, LW - 8, 206, nullptr, [&](int i, float y, bool sel) {
        ImU32 fg = sel ? t.hiFg : t.fg, dim = sel ? t.hiFg : t.dim;
        if (i == 0) { l.Text(6, y, fg, "> OPEN THIS FOLDER IN EXPLORER"); return; }
        const LootEntry& e = U.loot[i - 1];
        if (e.dir) {
            l.Text(6, y, sel ? t.hiFg : t.accent, "[" + Fit(e.name, 40) + "]");
            l.TextR(LW - 12, y, dim, Fmt("%d items", e.children));
        } else {
            l.Text(6, y, fg, Fit(e.name, 44));
            l.TextR(370, y, dim, HumanBytes(e.size));
            l.TextR(LW - 12, y, dim, e.mtime ? DateTimeText(e.mtime).substr(5, 11) : "");
        }
    }, true);
    if (act == 0) ShowInExplorer(LootDir() / Utf8ToPath(s.arg));
    else if (act > 0) {
        const LootEntry e = U.loot[act - 1];
        std::string ext = ToLower(PathToUtf8(e.path.extension()));
        if (e.dir) Push(Scr::Loot, s.arg.empty() ? e.name : s.arg + "\\" + e.name);
        else if (ext == ".pcap" || ext == ".pcapng" || ext == ".cap") {
            std::string m;
            if (OpenInWireshark(e.path, m)) { g.SetStatus(m); Click(Sfx::Confirm); }
            else {
                PlaySfx(Sfx::Error);
                fs::path p = e.path;
                AskConfirm("WIRESHARK NOT FOUND", "Nothing on this PC opens .pcap files.\nInstall Wireshark from wireshark.org.\n\n" + RelToApp(p),
                           "SHOW FILE", "BACK", [p] { ShowInExplorer(p); });
            }
        } else {
            OpenText(e.path, e.name);
            Push(Scr::TextView);
        }
    }
    return "A: OPEN   < >: PAGE   B: BACK";
}

std::string TextViewScreen(const Lcd& l, Input& in, const std::vector<std::string>& lines, const std::string& title,
                           const fs::path& path) {
    const Theme& t = Th();
    ScrState& s = Top();
    if (in.b) { Pop(); return ""; }
    const float y0 = 33, lh = 13;
    const int rows = (int)((206 - y0) / lh);
    int maxScroll = std::max(0, (int)lines.size() - rows);
    if (in.up || in.wheel > 0) s.scroll -= in.wheel > 0 ? 3 : 1;
    if (in.down || in.wheel < 0) s.scroll += in.wheel < 0 ? 3 : 1;
    if (in.left) s.scroll -= rows;
    if (in.right) s.scroll += rows;
    s.scroll = std::clamp(s.scroll, 0, maxScroll);
    l.Text(4, 18, t.accent, Fit(title, 50));
    l.TextR(LW - 4, 18, t.dim, Fmt("%d/%zu", std::min((int)lines.size(), s.scroll + rows), lines.size()));
    l.Fill(0, 31, LW, 1, Scale(t.dim, 0.6f));
    for (int i = 0; i < rows && s.scroll + i < (int)lines.size(); i++) l.Text(4, y0 + i * lh, t.fg, lines[s.scroll + i]);
    if ((int)lines.size() > rows) {
        float trackH = rows * lh, thumbH = std::max(6.0f, trackH * rows / lines.size());
        l.Fill(LW - 3, y0, 2, trackH, Scale(t.dim, 0.4f));
        l.Fill(LW - 3, y0 + (trackH - thumbH) * s.scroll / std::max(1, maxScroll), 2, thumbH, t.dim);
    }
    if (in.a && !path.empty()) ShellOpen(PathToUtf8(path));
    return path.empty() ? "UP/DOWN: SCROLL   < >: PAGE   B: BACK" : "A: OPEN IN WINDOWS   UP/DOWN: SCROLL   B: BACK";
}

// ---------------------------------------------------------------- alerts
ImU32 WidsSevColor(WidsSev sev, bool sel) {
    const Theme& t = Th();
    if (sel) return t.hiFg;
    switch (sev) {
    case WidsSev::Critical:
    case WidsSev::High: return t.bad;
    case WidsSev::Medium: return t.warn;
    case WidsSev::Low: return t.accent;
    default: return t.dim;
    }
}

// ALERTS tab 0: the plain alert log (what it always was).
std::string AlertsListTab(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    std::vector<AlertRec> al;
    {
        std::lock_guard<std::mutex> lk(g.alertMx);
        al.assign(g.alerts.begin(), g.alerts.end());
        g.alertsUnread = 0;
    }
    int count = 2 + (int)al.size();
    int act = ListView(l, in, s.sel, s.scroll, count, 2, 35, LW - 8, 206, nullptr, [&](int i, float y, bool sel) {
        ImU32 fg = sel ? t.hiFg : t.fg, dim = sel ? t.hiFg : t.dim;
        if (i == 0) { l.Text(6, y, fg, "> CLEAR ALERTS"); return; }
        if (i == 1) { l.Text(6, y, fg, "> OPEN ALERT PAYLOADS FOLDER"); return; }
        const AlertRec& a = al[i - 2];
        l.Text(6, y, dim, TimeOfDay(a.t));
        l.Text(70, y, sel ? t.hiFg : t.warn, PadRight(a.title, 13));
        l.Text(166, y, fg, Fit(a.summary, 43));
    });
    if (act == 0) {
        std::lock_guard<std::mutex> lk(g.alertMx);
        g.alerts.clear();
        g.SetStatus("ALERTS CLEARED");
    } else if (act == 1) {
        ShowInExplorer(AlertPayloadDir());
    } else if (act >= 2) {
        const AlertRec& a = al[act - 2];
        ShowMessage(a.title, DateTimeText(a.t) + "\n\n" + a.detail);
    }
    if (al.empty()) {
        l.TextC(LW / 2, 100, t.dim, "No alerts yet. RECON raises NEW NETWORK alerts once the");
        l.TextC(LW / 2, 114, t.dim, "first scan is done; CAPTURE and WIDS raise the others.");
    }
    return "A: OPEN   < >: TABS   B: BACK";
}

// ALERTS tab 1: WIDS findings (rogue AP, deauth flood, spoofed signal, weak AP ...).
std::string WidsTab(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    std::deque<WidsEvent> evs;
    WidsEngine::Stats st;
    uint64_t logged = 0;
    std::string logErr, busyName, summary;
    bool busy = false;
    int busyPct = 0;
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        evs = g.wids.events;
        st = g.wids.stats;
        logged = g.wids.logged;
        logErr = g.wids.logError;
        busy = g.wids.busy;
        busyName = g.wids.busyName;
        busyPct = g.wids.busyPct;
        summary = g.wids.lastSummary;
        g.wids.unread = 0;
    }
    Config cfg = g.cfg;
    std::string stat = !cfg.widsOn ? "WIDS IS OFF  (SETTINGS > WIDS)"
                                   : Fmt("scans %s  frames %s  %llu logged  %llu frames  %llu scans",
                                         OnOff(cfg.widsScans).c_str(), OnOff(cfg.widsFrames).c_str(),
                                         (unsigned long long)logged, (unsigned long long)st.frames,
                                         (unsigned long long)st.scans);
    l.Text(4, 34, cfg.widsOn ? t.dim : t.warn, Fit(stat, 72));
    if (!logErr.empty()) l.TextR(LW - 4, 34, t.bad, "LOG ERR");
    int count = 1 + (int)evs.size();
    int act = ListView(l, in, s.sel, s.scroll, count, 2, 47, LW - 8, 206, nullptr, [&](int i, float y, bool sel) {
        if (i == 0) { l.Text(6, y, sel ? t.hiFg : t.fg, "> CLEAR WIDS EVENTS"); return; }
        const WidsEvent& e = evs[i - 1];
        l.Text(6, y, sel ? t.hiFg : t.dim, TimeOfDay(e.tMs / 1000));
        l.Text(64, y, WidsSevColor(e.sev, sel), PadRight(WidsSevTag(e.sev), 5));
        l.Text(104, y, sel ? t.hiFg : t.fg, PadRight(e.title, 14));
        l.Text(200, y, sel ? t.hiFg : t.dim, Fit(e.summary, 39));
    });
    if (act == 0) {
        WidsClearEvents();
        g.SetStatus("WIDS EVENTS CLEARED");
    } else if (act >= 1) {
        const WidsEvent& e = evs[act - 1];
        ShowMessage(e.title, DateTimeText(e.tMs / 1000) + "\n\n" + WidsDetailText(e));
    }
    if (busy) l.Text(4, 194, t.accent, Fit(Fmt("Checking %s... %d%%", busyName.c_str(), busyPct), 72));
    else if (evs.empty())
        l.TextC(LW / 2, 110, t.dim, cfg.widsOn ? "No findings yet. WIDS watches scans and captures."
                                               : "Turn WIDS on in SETTINGS > WIDS.");
    return "A: DETAILS   < >: TABS   B: BACK";
}

// ALERTS tab 2: the trusted-network list (what counts as yours).
std::string TrustedTab(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    std::vector<WidsTrust> trusted;
    std::vector<std::string> probs;
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        trusted = g.wids.trusted;
        probs = g.wids.trustProblems;
    }
    l.Text(4, 34, t.dim, Fmt("%zu trusted network%s. A trusted name from an unlisted address = ROGUE AP.",
                             trusted.size(), trusted.size() == 1 ? "" : "s"));
    const int head = 3;
    int count = head + (int)trusted.size();
    int act = ListView(l, in, s.sel, s.scroll, count, 2, 47, LW - 8, 200, nullptr, [&](int i, float y, bool sel) {
        ImU32 fg = sel ? t.hiFg : t.fg;
        if (i == 0) { l.Text(6, y, fg, "> ADD A NETWORK FROM THE LAST SCAN"); return; }
        if (i == 1) { l.Text(6, y, fg, g.demo ? "> EDIT LIST  (demo: made-up, read-only)" : "> EDIT wids_trusted.txt IN NOTEPAD"); return; }
        if (i == 2) { l.Text(6, y, fg, "> RELOAD FROM FILE"); return; }
        const WidsTrust& w = trusted[i - head];
        l.Text(6, y, sel ? t.hiFg : t.accent, PadRight(w.bssid + (w.wildcard ? "*" : ""), 20));
        std::string note = w.ssid;
        if (!w.freqs.empty()) note += Fmt("  (locked to %zu freq)", w.freqs.size());
        l.Text(180, y, sel ? t.hiFg : t.fg, Fit(note, 46));
    });
    if (act == 0) {
        std::vector<ApInfo> aps;
        {
            std::lock_guard<std::mutex> lk(g.reconMx);
            aps = g.recon.aps;
        }
        std::vector<std::string> ssids;
        for (const ApInfo& a : aps)
            if (!a.hidden && !a.ssid.empty() && std::find(ssids.begin(), ssids.end(), a.ssid) == ssids.end())
                ssids.push_back(a.ssid);
        if (ssids.empty()) {
            g.SetStatus("NO SCAN YET - OPEN RECON FIRST");
        } else {
            auto dlg = std::make_shared<Dialog>();
            dlg->kind = DlgKind::Picker;
            dlg->title = "TRUST WHICH NETWORK?";
            for (const std::string& n : ssids) dlg->items.push_back(n);
            dlg->onDone = [ssids, aps](bool ok, int sel, const std::string&) {
                if (!ok || sel < 0 || sel >= (int)ssids.size()) return;
                const std::string& name = ssids[sel];
                std::vector<WidsTrust> add;
                for (const ApInfo& a : aps)
                    if (!a.hidden && a.ssid == name) add.push_back({a.bssidStr, false, name, {}});
                std::string msg;
                WidsAddTrusted(add, msg);
                G().SetStatus(ToUpper(name) + ": " + ToUpper(msg));
            };
            PushDialog(dlg);
        }
    } else if (act == 1) {
        if (g.demo) {
            g.SetStatus("DEMO: THE TRUSTED LIST IS MADE-UP");
        } else {
            ShellOpen("notepad.exe", "\"" + PathToUtf8(WidsTrustedFile()) + "\"");
            g.SetStatus("SAVE IN NOTEPAD, THEN RELOAD", 6000);
        }
    } else if (act == 2) {
        WidsReloadTrusted();
        g.SetStatus("TRUSTED LIST RELOADED");
    } else if (act >= head) {
        WidsTrust w = trusted[act - head];
        AskConfirm("REMOVE?", "Stop trusting\n" + w.bssid + (w.wildcard ? "*" : "") + "\n" + w.ssid + "?", "REMOVE", "KEEP", [w] {
            std::string msg;
            WidsReplaceTrusted(w, nullptr, msg);
            G().SetStatus(ToUpper(msg));
        });
    }
    if (!probs.empty()) l.Text(4, 203, t.warn, Fit(Fmt("%zu line(s) in the file could not be read - EDIT to fix", probs.size()), 72));
    return "A: ADD / EDIT / REMOVE   < >: TABS   B: BACK";
}

// ALERTS tab 3: check a saved capture file (.pcap / .pcapng / .cap) against the rules.
std::string PcapTab(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    bool busy;
    std::string busyName, summary;
    int busyPct;
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        busy = g.wids.busy;
        busyName = g.wids.busyName;
        busyPct = g.wids.busyPct;
        summary = g.wids.lastSummary;
    }
    if (TickMs() - U.widsFilesAt > 2500 || s.arg == "refresh") {
        U.widsFiles = WidsCaptureFiles();
        U.widsFilesAt = TickMs();
        s.arg.clear();
    }
    l.Text(4, 34, t.dim, "Check a monitor-mode capture against every rule. Drop files in loot\\wids\\import.");
    const int head = 2;
    int count = head + (int)U.widsFiles.size();
    int act = ListView(l, in, s.sel, s.scroll, count, 2, 47, LW - 8, 192, nullptr, [&](int i, float y, bool sel) {
        ImU32 fg = sel ? t.hiFg : t.fg;
        if (i == 0) { l.Text(6, y, fg, "> SCAN THE BUILT-IN SAMPLE  (MADE-UP ATTACKS)"); return; }
        if (i == 1) { l.Text(6, y, fg, "> OPEN THE IMPORT FOLDER"); return; }
        const fs::path& f = U.widsFiles[i - head];
        l.Text(6, y, fg, Fit(PathToUtf8(f.filename()), 40));
        std::error_code ec;
        l.TextR(LW - 12, y, sel ? t.hiFg : t.dim, HumanBytes(fs::file_size(f, ec)));
    });
    if (busy) {
        g.SetStatus("");
    }
    if (act == 0) {
        std::string msg;
        if (WidsCheckSample(msg)) { g.SetStatus("SCANNING THE SAMPLE..."); Click(Sfx::Confirm); }
        else g.SetStatus(ToUpper(msg));
    } else if (act == 1) {
        std::error_code ec;
        fs::create_directories(WidsDir() / "import", ec);
        ShowInExplorer(WidsDir() / "import");
    } else if (act >= head) {
        std::string msg;
        if (WidsCheckCaptureFile(U.widsFiles[act - head], msg)) { g.SetStatus(ToUpper(msg)); Click(Sfx::Confirm); }
        else g.SetStatus(ToUpper(msg));
    }
    if (busy) l.Text(4, 196, t.accent, Fit(Fmt("Checking %s... %d%%", busyName.c_str(), busyPct), 72));
    else if (!summary.empty()) {
        std::vector<std::string> sl = WrapText(summary, 72);
        l.Text(4, 196, t.dim, sl.empty() ? "" : Fit(sl.back(), 72));
    } else if (U.widsFiles.empty()) {
        l.TextC(LW / 2, 120, t.dim, "No capture files yet. Try the built-in sample above.");
    }
    return "A: CHECK   < >: TABS   B: BACK";
}

std::string AlertsScreen(const Lcd& l, Input& in) {
    App& g = G();
    ScrState& s = Top();
    if (in.b) { Pop(); return ""; }
    int unread = 0, widsUnread = 0;
    {
        std::lock_guard<std::mutex> lk(g.alertMx);
        unread = (int)g.alerts.size();
    }
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        widsUnread = (int)g.wids.events.size();
    }
    int oldTab = s.tab;
    std::string right = Fmt("%d alerts  %d WIDS", unread, widsUnread);
    Tabs(l, in, {"ALERTS", "WIDS", "TRUSTED", "PCAP"}, s.tab, 17, right);
    if (s.tab != oldTab) { s.sel = 0; s.scroll = 0; s.arg.clear(); }
    switch (s.tab) {
    case 1: return WidsTab(l, in);
    case 2: return TrustedTab(l, in);
    case 3: return PcapTab(l, in);
    default: return AlertsListTab(l, in);
    }
}

// -------------------------------------------------------------- settings
struct SItem {
    std::string label, value;
    std::function<void(int)> change; // -1 / +1
    std::function<void()> act;
    bool info = false;
};

void ApplyScaleFromCfg();

std::vector<SItem> SettingsItems(int tab) {
    App& g = G();
    Config c = g.cfg;
    std::vector<SItem> v;
    auto toggle = [&](const std::string& label, bool val, std::function<void(Config&)> flip) {
        SItem i;
        i.label = label;
        i.value = OnOff(val);
        i.change = [flip](int) { SetCfg(flip); };
        v.push_back(i);
    };
    auto choice = [&](const std::string& label, const std::string& val, std::function<void(int)> ch) {
        SItem i;
        i.label = label;
        i.value = val;
        i.change = ch;
        v.push_back(i);
    };
    auto action = [&](const std::string& label, std::function<void()> fn, const std::string& val = "") {
        SItem i;
        i.label = "> " + label;
        i.value = val;
        i.act = fn;
        v.push_back(i);
    };
    auto info = [&](const std::string& label, const std::string& val = "") {
        SItem i;
        i.label = label;
        i.value = val;
        i.info = true;
        v.push_back(i);
    };
    auto cycle = [](int cur, const std::vector<int>& opts, int dir) {
        int idx = 0;
        for (int i = 0; i < (int)opts.size(); i++)
            if (opts[i] == cur) idx = i;
        idx = (idx + dir + (int)opts.size()) % (int)opts.size();
        return opts[idx];
    };
    switch (tab) {
    case 0: // GENERAL
        toggle("Always on top", c.alwaysOnTop, [](Config& x) { x.alwaysOnTop = !x.alwaysOnTop; });
        toggle("24-hour clock", c.clock24h, [](Config& x) { x.clock24h = !x.clock24h; });
        toggle("Vibrate (shake the pager)", c.vibrateOn, [](Config& x) { x.vibrateOn = !x.vibrateOn; });
        choice("Screen off after", c.screenTimeoutMin ? Fmt("%d MIN", c.screenTimeoutMin) : "NEVER", [cycle](int d) {
            SetCfg([&](Config& x) { x.screenTimeoutMin = cycle(x.screenTimeoutMin, {0, 1, 2, 5, 10, 30}, d); });
        });
        choice("Minimize ( _ ) goes to", c.minimizeToTray ? "TRAY" : "TASKBAR",
               [](int) { SetCfg([](Config& x) { x.minimizeToTray = !x.minimizeToTray; }); });
        action("Hide to the tray now", [] { G().Post([] { MinimizeWindow(); }); });
        choice("Ctrl+Shift+P shows / hides",
               !c.globalHotkey ? "OFF" : GlobalHotkeyState() == -1 ? "IN USE" : "ON", [](int) {
                   SetCfg([](Config& x) { x.globalHotkey = !x.globalHotkey; });
                   G().Post([] {
                       ApplyGlobalHotkey();
                       if (G().Cfg().globalHotkey && GlobalHotkeyState() == -1)
                           G().SetStatus("ANOTHER PROGRAM ALREADY USES CTRL+SHIFT+P", 5000);
                   });
               });
        break;
    case 1: // DISPLAY
        choice("Theme", ToUpper(kThemes[c.theme].name), [](int d) { SetCfg([&](Config& x) { x.theme = (x.theme + d + 3) % 3; }); });
        choice("Screen size", c.lcdScale ? Fmt("%dX", c.lcdScale) : Fmt("AUTO (%dX)", U.k), [cycle](int d) {
            SetCfg([&](Config& x) { x.lcdScale = cycle(x.lcdScale, {0, 1, 2, 3}, d); });
            ApplyScaleFromCfg();
        });
        choice("Brightness", Fmt("%d%%", c.brightness), [](int d) {
            SetCfg([&](Config& x) { x.brightness = std::clamp(x.brightness + d * 10, 20, 100); });
        });
        toggle("Scanlines", c.scanlines, [](Config& x) { x.scanlines = !x.scanlines; });
        toggle("Stats for nerds", c.statsOverlay, [](Config& x) { x.statsOverlay = !x.statsOverlay; });
        toggle("RAM use in the status bar", c.statusRam, [](Config& x) { x.statusRam = !x.statusRam; });
        break;
    case 2: { // SOUND
        toggle("Sound", c.soundOn, [](Config& x) { x.soundOn = !x.soundOn; });
        choice("Volume", Fmt("%d%%", c.volume), [](int d) {
            SetCfg([&](Config& x) { x.volume = std::clamp(x.volume + d * 10, 0, 100); });
            PlaySfx(Sfx::Nav);
        });
        toggle("Key clicks", c.keyClicks, [](Config& x) { x.keyClicks = !x.keyClicks; });
        choice("Alert ringtone", ToUpper(c.alertTone), [](int d) {
            std::vector<std::string> tones = ListRingtones();
            if (tones.empty()) return;
            std::string cur = G().cfg.alertTone;
            int idx = 0;
            for (int i = 0; i < (int)tones.size(); i++)
                if (tones[i] == cur) idx = i;
            idx = (idx + d + (int)tones.size()) % (int)tones.size();
            std::string pick = tones[idx];
            SetCfg([&](Config& x) { x.alertTone = pick; });
            std::vector<Note> n;
            if (LoadTune(pick, n, nullptr)) PlayNotes(n, false);
        });
        action("Play the alert ringtone", [] {
            std::vector<Note> n;
            std::string err;
            if (LoadTune(G().cfg.alertTone, n, &err)) PlayNotes(n, false);
            else G().SetStatus("RINGTONE: " + ToUpper(err));
        });
        action("Open ringtones folder (.rtttl)", [] { ShowInExplorer(RingtoneDir()); });
        break;
    }
    case 3: // RECON
        choice("Auto scan", c.reconInterval ? Fmt("EVERY %dS", c.reconInterval) : "MANUAL", [cycle](int d) {
            SetCfg([&](Config& x) { x.reconInterval = cycle(x.reconInterval, {0, 10, 20, 30, 60, 120, 300}, d); });
        });
        toggle("Scan in background", c.backgroundRecon, [](Config& x) { x.backgroundRecon = !x.backgroundRecon; });
        choice("Sort by", std::vector<std::string>{"SIGNAL", "CHANNEL", "NAME", "SECURITY"}[c.reconSort],
               [](int d) { SetCfg([&](Config& x) { x.reconSort = (x.reconSort + d + 4) % 4; }); RequestScan(false); });
        info("Vendor database", G().ouiBusy || OuiDb::I().Loading() ? "WORKING..." : Fmt("%zu ENTRIES", OuiDb::I().Count()));
        action("Update vendor database (wireshark.org)", [] {
            App& gg = G();
            if (gg.ouiBusy.exchange(true)) return;
            gg.SetStatus("DOWNLOADING VENDOR LIST...", 30000);
            gg.Spawn([] {
                std::string m;
                bool ok = DownloadOuiDatabase(m, G().quitting);
                G().SetStatus(ToUpper(m), 6000);
                PlaySfx(ok ? Sfx::PayloadDone : Sfx::Error);
                G().ouiBusy = false;
            });
        });
        {
            GpsFix last = LastLocation();
            info("Location (GPS)", G().gpsBusy ? "FINDING..." : last.valid ? Fmt("+/-%.0f M  %s", last.accuracy, ToUpper(last.source).c_str())
                                                                       : "NOT CHECKED");
        }
        action("Check location now", [] {
            App& gg = G();
            if (gg.gpsBusy.exchange(true)) return;
            gg.SetStatus("FINDING THIS PC'S LOCATION...", 20000);
            gg.Spawn([] {
                GpsFix f = GetLocation(15000, nullptr);
                auto d = std::make_shared<Dialog>();
                d->kind = DlgKind::Message;
                d->title = "LOCATION";
                if (f.valid) {
                    d->text = Fmt("%.5f, %.5f\n+/- %.0f m, from %s", f.lat, f.lon, f.accuracy,
                                  f.source == "wifi" ? "Wi-Fi" : f.source == "ip" ? "the internet address" : f.source.c_str());
                    if (f.hasAlt) d->text += Fmt("\naltitude %.0f m", f.alt);
                    d->text += "\nPayloads read this with pager.get_gps().";
                } else {
                    d->text = f.error;
                }
                if (!G().quitting) {
                    PushDialog(d);
                    G().SetStatus(f.valid ? "LOCATION FOUND" : "NO LOCATION", 4000);
                    PlaySfx(f.valid ? Sfx::Confirm : Sfx::Error);
                }
                G().gpsBusy = false;
            });
        });
        action("Edit watchlist (Notepad)", [] {
            LoadWatchlist();
            ShellOpen("notepad.exe", "\"" + PathToUtf8(WatchlistFile()) + "\"");
            G().SetStatus("SAVE IN NOTEPAD, THEN RELOAD BELOW", 6000);
        });
        action("Reload watchlist", [] {
            LoadWatchlist();
            std::lock_guard<std::mutex> lk(G().watchMx);
            G().SetStatus(Fmt("WATCHLIST: %zu ENTRIES", G().watch.size()));
        });
        break;
    case 4: // ALERTS
        toggle("New network", c.alertNewAp, [](Config& x) { x.alertNewAp = !x.alertNewAp; });
        toggle("Open network (no password)", c.alertOpenAp, [](Config& x) { x.alertOpenAp = !x.alertOpenAp; });
        toggle("Watchlist network in range", c.alertWatch, [](Config& x) { x.alertWatch = !x.alertWatch; });
        toggle("New probing client (capture)", c.alertProbe, [](Config& x) { x.alertProbe = !x.alertProbe; });
        toggle("Handshake seen (capture)", c.alertHandshake, [](Config& x) { x.alertHandshake = !x.alertHandshake; });
        toggle("Deauth flood (capture)", c.alertDeauth, [](Config& x) { x.alertDeauth = !x.alertDeauth; });
        toggle("WIDS finding (rogue AP, spoof, flood)", c.alertWids, [](Config& x) { x.alertWids = !x.alertWids; });
        toggle("Pop up on screen", c.alertPopup, [](Config& x) { x.alertPopup = !x.alertPopup; });
        toggle("Alert sound", c.alertSound, [](Config& x) { x.alertSound = !x.alertSound; });
        toggle("Run alert payloads", c.alertPayloads, [](Config& x) { x.alertPayloads = !x.alertPayloads; });
        break;
    case 5: { // WIDS (wireless intrusion detection - it only listens)
        toggle("Wireless intrusion detection", c.widsOn, [](Config& x) { x.widsOn = !x.widsOn; });
        toggle("Watch Wi-Fi scans", c.widsScans, [](Config& x) { x.widsScans = !x.widsScans; });
        toggle("Watch captured frames", c.widsFrames, [](Config& x) { x.widsFrames = !x.widsFrames; });
        toggle("Report weak APs (OPEN/WEP/WPA1)", c.widsWeak, [](Config& x) { x.widsWeak = !x.widsWeak; });
        toggle("Strict: flag every unlisted AP", c.widsStrict, [](Config& x) { x.widsStrict = !x.widsStrict; });
        toggle("802.11w PMF audit (your APs)", c.widsPmf, [](Config& x) { x.widsPmf = !x.widsPmf; });
        choice("Client probe requests", std::vector<std::string>{"OFF", "TRUSTED NAMES", "EVERY NAME"}[c.widsProbes],
               [](int d) { SetCfg([&](Config& x) { x.widsProbes = (x.widsProbes + d + 3) % 3; }); });
        choice("Deauth flood: frames", Fmt("%d", c.widsDeauthCount), [cycle](int d) {
            SetCfg([&](Config& x) { x.widsDeauthCount = cycle(x.widsDeauthCount, {5, 10, 15, 20, 30, 50, 100}, d); });
        });
        choice("Deauth flood: window", Fmt("%dS", c.widsDeauthSec), [cycle](int d) {
            SetCfg([&](Config& x) { x.widsDeauthSec = cycle(x.widsDeauthSec, {2, 3, 5, 10, 20, 30}, d); });
        });
        choice("Signal jump = spoof", Fmt("%d dB", c.widsRssiJump), [cycle](int d) {
            SetCfg([&](Config& x) { x.widsRssiJump = cycle(x.widsRssiJump, {12, 16, 18, 22, 26, 30, 40}, d); });
        });
        choice("Pager alert from", std::vector<std::string>{"", "LOW", "MEDIUM", "HIGH", "CRITICAL"}[std::clamp(c.widsAlertMin, 1, 4)],
               [](int d) { SetCfg([&](Config& x) { x.widsAlertMin = std::clamp(x.widsAlertMin + d, 1, 4); }); });
        toggle("Write loot\\wids\\wids.json (SIEM)", c.widsLog, [](Config& x) { x.widsLog = !x.widsLog; });
        toggle("Also the Windows event log", c.widsEventLog, [](Config& x) { x.widsEventLog = !x.widsEventLog; });
        choice("Channel hop (monitor capture)", std::vector<std::string>{"OFF", "2.4 GHZ", "2.4 + 5 GHZ"}[std::clamp(c.widsHop, 0, 2)],
               [](int d) { SetCfg([&](Config& x) { x.widsHop = (x.widsHop + d + 3) % 3; }); });
        action("Edit trusted networks", [] {
            if (G().demo) { G().SetStatus("DEMO: TRUSTED LIST IS MADE-UP"); return; }
            ShellOpen("notepad.exe", "\"" + PathToUtf8(WidsTrustedFile()) + "\"");
            G().SetStatus("SAVE IN NOTEPAD, THEN RELOAD", 6000);
        });
        action("Reload trusted networks", [] { WidsReloadTrusted(); G().SetStatus("TRUSTED LIST RELOADED"); });
        action("Open WIDS log folder", [] { ShowInExplorer(WidsDir()); });
        info("Findings appear in ALERTS > WIDS.");
        info("WIDS only listens; it never transmits.");
        break;
    }
    case 6: // LOCK
        info("PIN", c.pinHash.empty() ? "NOT SET" : "SET");
        action(c.pinHash.empty() ? "Set a PIN" : "Change PIN", [] { StartPin(UiState::PinMode::SetNew); });
        if (!c.pinHash.empty()) action("Remove PIN", [] { StartPin(UiState::PinMode::Remove); });
        action("Lock now", [] {
            U.locked = true;
            StartPin(G().cfg.pinHash.empty() ? UiState::PinMode::None : UiState::PinMode::Unlock);
            PlaySfx(Sfx::Lock);
        });
        info("Unlock: arrows pick digits, A unlocks.");
        info("Forgot it? Close WinPager and delete the");
        info("pinSalt/pinHash lines in config.ini.");
        break;
    case 7: { // SYSTEM
        info("Running as", U.elevated ? "ADMINISTRATOR" : "STANDARD USER");
        if (!U.elevated)
            action("Restart as administrator", [] {
                std::string m;
                if (RelaunchAsAdmin(m)) { G().SetStatus(m); U.quit = true; }
                else G().SetStatus(m);
            });
        std::string np;
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            np = g.cap.npcap ? g.cap.npcapVersion : "NOT INSTALLED";
        }
        info("Npcap", Fit(np, 30));
        info("Wireshark", U.wireshark.empty() ? "NOT FOUND" : "INSTALLED");
        action("Open WinPager folder", [] { ShowInExplorer(AppDir()); });
        action("Open loot folder", [] { ShowInExplorer(LootDir()); });
        action("Reset all settings", [] {
            AskConfirm("RESET SETTINGS?", "Put every setting back to default?\nYour PIN is kept.", "RESET", "CANCEL", [] {
                SetCfg([](Config& x) {
                    Config d;
                    d.pinHash = x.pinHash;
                    d.pinSalt = x.pinSalt;
                    d.winX = x.winX;
                    d.winY = x.winY;
                    x = d;
                });
                ApplyScaleFromCfg();
                G().SetStatus("SETTINGS RESET");
            });
        });
        break;
    }
    case 8: // HELP
        info("D-PAD UP/DOWN", "ARROW KEYS / WHEEL");
        info("D-PAD LEFT/RIGHT", "ARROW KEYS");
        info("A (GREEN) - OK", "A / ENTER / SPACE");
        info("B (RED) - BACK", "B / ESC / BKSP");
        info("POWER: SCREEN OFF/ON", "P");
        info("POWER x2: POWER MENU", "P P");
        info("Mouse: click to select, click again to open");
        info("Drag the case to move the pager.");
        info("An Xbox controller works too (START = power).");
        break;
    case 9: // ABOUT
        info(Fmt("WINPAGER %s", kAppVersion), "BY SODADAPIMP");
        info("A pager-style Wi-Fi toolkit for Windows.");
        info("Not made by or affiliated with Hak5.");
        info(Fmt("Dear ImGui %s  /  Lua 5.4", IMGUI_VERSION));
        info("Vendor names: Wireshark manuf database.");
        info("Use only on networks you own or may test.");
        info(c.devMode ? "Developer mode is ON" : "Press A six times here...");
        break;
    case 10: // DEVELOPER
        toggle("Developer mode", c.devMode, [](Config& x) { x.devMode = !x.devMode; });
        action("Debug log", [] { Push(Scr::DebugLog); });
        action("Reload settings from config.ini", [] {
            Config fresh;
            LoadConfig(fresh, AppPath("config.ini"));
            SetCfg([&](Config& x) { x = fresh; });
            ApplyScaleFromCfg();
            G().SetStatus("CONFIG RELOADED");
        });
        action("Reload payload list", [] { OpenPayloads(); G().SetStatus("PAYLOADS RELOADED"); });
        action("Test alert", [] {
            AlertRec a;
            a.event = "test";
            a.title = "TEST ALERT";
            a.summary = "This is what an alert looks like";
            a.detail = "Raised from SETTINGS > DEVELOPER.";
            RaiseAlert(a);
        });
        break;
    }
    return v;
}

std::string SettingsScreen(const Lcd& l, Input& in) {
    App& g = G();
    const Theme& t = Th();
    ScrState& s = Top();
    std::vector<std::string> tabs = {"GENERAL", "DISPLAY", "SOUND",  "RECON", "ALERTS", "WIDS",
                                     "LOCK",    "SYSTEM",  "HELP",   "ABOUT"};
    const int aboutTab = 9;
    const float tabH = tabs.size() > 10 ? 17.0f : 18.0f;
    if (g.cfg.devMode) tabs.push_back("DEVELOPER");
    s.tab = std::clamp(s.tab, 0, (int)tabs.size() - 1);
    std::vector<SItem> items = SettingsItems(s.tab);
    const float split = 92;
    // mouse: click a tab
    for (int i = 0; i < (int)tabs.size(); i++) {
        if ((in.click || in.dbl) && Hover(in, 0, 19.0f + i * tabH, split, tabH)) {
            if (s.tab != i) { s.tab = i; s.sel = 0; s.scroll = 0; }
            s.right = true;
            in.click = in.dbl = false;
            Click(Sfx::Nav);
            items = SettingsItems(s.tab);
        }
    }
    if (!s.right) {
        int before = s.tab;
        if (in.up) s.tab = (s.tab + (int)tabs.size() - 1) % (int)tabs.size();
        if (in.down) s.tab = (s.tab + 1) % (int)tabs.size();
        if (in.wheel > 0) s.tab = std::max(0, s.tab - 1);
        if (in.wheel < 0) s.tab = std::min((int)tabs.size() - 1, s.tab + 1);
        if (s.tab != before) { s.sel = 0; s.scroll = 0; Click(Sfx::Nav); items = SettingsItems(s.tab); }
        if (in.right || in.a) {
            s.right = true;
            Click(Sfx::Confirm);
            if (s.tab == aboutTab && in.a) { /* fall through to about taps below */ }
        }
        if (in.b) { Pop(); return ""; }
        in.up = in.down = in.right = false;
        in.wheel = 0;
        if (s.tab != aboutTab) in.a = false;
        if ((in.click || in.dbl) && Hover(in, split + 3, 17, LW - split - 3, 190)) s.right = true;
    } else if (in.b) {
        s.right = false;
        Click(Sfx::Back);
        Eat(in);
    }
    for (int i = 0; i < (int)tabs.size(); i++) {
        float y = 19.0f + i * tabH;
        bool sel = i == s.tab;
        if (sel) l.Fill(0, y, split, tabH - 1, s.right ? Scale(t.hiBg, 0.45f) : t.hiBg);
        l.Text(6, y + 2, sel ? (s.right ? t.fg : t.hiFg) : t.dim, tabs[i]);
    }
    l.Fill(split + 2, 17, 1, 190, t.dim);

    bool anySelectable = false;
    for (auto& it : items) anySelectable |= !it.info;
    // About: six presses of A unlock developer mode.
    if (s.tab == aboutTab && in.a) {
        uint64_t now = TickMs();
        if (now - U.aboutTapAt > 3000) U.aboutTaps = 0;
        U.aboutTapAt = now;
        if (++U.aboutTaps >= 6) {
            U.aboutTaps = 0;
            SetCfg([](Config& x) { x.devMode = !x.devMode; });
            g.SetStatus(g.cfg.devMode ? "DEVELOPER MODE ON" : "DEVELOPER MODE OFF");
            PlaySfx(Sfx::PayloadDone);
        } else if (U.aboutTaps >= 3) {
            g.SetStatus(Fmt("%d MORE", 6 - U.aboutTaps), 1000);
        }
        in.a = false;
    }
    if (s.right && !anySelectable) {
        if (in.left) { s.right = false; Click(Sfx::Back); }
        in.left = false;
    }
    int changeDir = 0;
    if (s.right && anySelectable && (in.left || in.right)) {
        SItem& it = items[std::clamp(s.sel, 0, (int)items.size() - 1)];
        if (it.change) changeDir = in.left ? -1 : 1;
        else if (in.left) { s.right = false; Click(Sfx::Back); }
        in.left = in.right = false;
    }
    Input listIn = in;
    if (!s.right) listIn = Input();
    int act = ListView(l, listIn, s.sel, s.scroll, (int)items.size(), split + 6, 19, LW - split - 14, 206,
        [&](int i) { return !items[i].info; },
        [&](int i, float y, bool sel) {
            sel = sel && s.right;
            ImU32 fg = items[i].info ? t.dim : sel ? t.hiFg : t.fg;
            l.Text(split + 10, y, fg, Fit(items[i].label, items[i].value.empty() ? 52 : 34));
            if (!items[i].value.empty()) {
                std::string v = items[i].change ? "< " + items[i].value + " >" : items[i].value;
                l.TextR(LW - 12, y, items[i].info ? t.fg : sel ? t.hiFg : t.accent, v);
            }
        }, false, RH, s.right);
    if (changeDir) {
        SItem& it = items[std::clamp(s.sel, 0, (int)items.size() - 1)];
        it.change(changeDir);
        Click(Sfx::Nav);
    }
    if (act >= 0 && s.right) {
        SItem& it = items[act];
        if (it.change) { it.change(1); Click(Sfx::Confirm); }
        else if (it.act) { it.act(); Click(Sfx::Confirm); }
    }
    return s.right ? "A: CHANGE   < >: VALUE   B: TABS" : "UP/DOWN: SECTION   A/>: OPEN   B: BACK";
}

std::string DebugLogScreen(const Lcd& l, Input& in) {
    static std::vector<std::string> lines;
    static uint64_t at = 0;
    if (TickMs() - at > 1000) {
        lines.clear();
        for (const std::string& s : G().LogLines())
            for (const std::string& w : WrapText(s, 66)) lines.push_back(w);
        at = TickMs();
    }
    return TextViewScreen(l, in, lines, "winpager.log (last 600 lines)", AppPath("winpager.log"));
}

// --------------------------------------------------------------- dialogs
void FinishDialog(const std::shared_ptr<Dialog>& d, bool ok, int sel, const std::string& input) {
    App& g = G();
    {
        std::lock_guard<std::mutex> lk(g.dlgMx);
        auto it = std::find(g.dialogs.begin(), g.dialogs.end(), d);
        if (it != g.dialogs.end()) g.dialogs.erase(it);
    }
    if (d->wait) {
        std::lock_guard<std::mutex> lk(d->wait->m);
        d->wait->done = true;
        d->wait->ok = ok;
        d->wait->sel = sel;
        d->wait->input = input;
        d->wait->cv.notify_all();
    }
    if (d->onDone) d->onDone(ok, sel, input);
    Click(ok ? Sfx::Confirm : Sfx::Back);
}

void DrawBox(const Lcd& l, float x, float y, float w, float h, const std::string& title) {
    const Theme& t = Th();
    l.Fill(0, 16, LW, 191, (t.bg & 0x00FFFFFFu) | (0xC8u << 24)); // dim the screen underneath
    l.Fill(x + 3, y + 3, w, h, IM_COL32(0, 0, 0, 160));
    l.Fill(x, y, w, h, t.bg);
    l.Frame(x, y, w, h, t.fg);
    l.Fill(x, y, w, 15, t.hiBg);
    l.Text(x + 5, y + 1, t.hiFg, Fit(title, (size_t)((w - 10) / CW)));
}

// Returns true if a dialog is on screen (it took the input).
bool DialogLayer(const Lcd& l, Input& in, std::string& hints) {
    App& g = G();
    std::shared_ptr<Dialog> d;
    {
        std::lock_guard<std::mutex> lk(g.dlgMx);
        while (!g.dialogs.empty()) {
            auto& f = g.dialogs.front();
            if (f->wait && f->wait->abandoned) { g.dialogs.pop_front(); continue; }
            break;
        }
        if (!g.dialogs.empty()) d = g.dialogs.front();
    }
    if (!d) return false;
    const Theme& t = Th();
    if (d->kind == DlgKind::FullAlert) {
        bool flash = std::fmod(ImGui::GetTime(), 0.8) < 0.4;
        l.Fill(0, 16, LW, 191, t.bg);
        l.Fill(0, 18, LW, 30, flash ? t.bad : t.hiBg);
        l.TextC(LW / 2, 21, t.hiFg, "!! " + d->title + " !!", 2);
        float y = 64;
        for (auto& line : WrapText(d->text, 64)) {
            if (y > 180) break;
            l.TextC(LW / 2, y, t.fg, line);
            y += 14;
        }
        l.Frame(2, 17, LW - 4, 189, flash ? t.bad : t.dim);
        hints = "A: VIEW ALERTS   B: DISMISS";
        if (in.a || in.click) { FinishDialog(d, true, 0, ""); if (Top().id != Scr::Alerts) Push(Scr::Alerts); }
        else if (in.b) FinishDialog(d, false, 0, "");
        Eat(in);
        return true;
    }
    const float x = 34, w = LW - 68;
    const size_t cols = (size_t)((w - 14) / CW);
    std::vector<std::string> lines;
    float h = 150;
    if (d->kind == DlgKind::Message || d->kind == DlgKind::Confirm) {
        lines = WrapText(d->text, cols);
        h = std::clamp(20.0f + std::min((int)lines.size(), 8) * 14 + 36, 84.0f, 172.0f);
    } else if (d->kind == DlgKind::Picker) {
        h = 20.0f + std::clamp((int)d->items.size(), 3, 11) * RH + 8;
    } else if (d->kind == DlgKind::Prompt) {
        lines = WrapText(d->text, cols);
        h = 20.0f + std::clamp((int)lines.size(), 1, 5) * 14 + 8 + 18 + 6 + 14 + 8;
    }
    const float y = 16 + std::floor((191 - h) / 2);
    DrawBox(l, x, y, w, h, d->title.empty() ? "PAGER" : ToUpper(d->title));
    if (d->kind == DlgKind::Message || d->kind == DlgKind::Confirm) {
        int rows = 8;
        int maxScroll = std::max(0, (int)lines.size() - rows);
        if (in.up || in.wheel > 0) d->scroll--;
        if (in.down || in.wheel < 0) d->scroll++;
        d->scroll = std::clamp(d->scroll, 0, maxScroll);
        for (int i = 0; i < rows && d->scroll + i < (int)lines.size(); i++)
            l.Text(x + 7, y + 20 + i * 14, t.fg, lines[d->scroll + i]);
        if (maxScroll > 0) l.TextR(x + w - 6, y + h - 32, t.dim, Fmt("%d/%d", d->scroll + rows, (int)lines.size()));
        float by = y + h - 18;
        if (d->kind == DlgKind::Confirm) {
            std::string a = "A: " + d->yes, b = "B: " + d->no;
            float aw = l.TextW(a) + 12, bw = l.TextW(b) + 12;
            l.Fill(x + 8, by, aw, 14, t.good);
            l.Text(x + 14, by + 1, t.hiFg, a);
            l.Frame(x + 16 + aw, by, bw, 14, t.bad);
            l.Text(x + 22 + aw, by + 1, t.bad, b);
            bool clickYes = in.click && Hover(in, x + 8, by, aw, 14), clickNo = in.click && Hover(in, x + 16 + aw, by, bw, 14);
            hints = "A: " + d->yes + "   B: " + d->no;
            if (in.a || clickYes) FinishDialog(d, true, 0, "");
            else if (in.b || clickNo) FinishDialog(d, false, 0, "");
        } else {
            l.Fill(x + 8, by, l.TextW("A: OK") + 12, 14, t.hiBg);
            l.Text(x + 14, by + 1, t.hiFg, "A: OK");
            hints = "A: OK   UP/DOWN: SCROLL";
            if (in.a || in.b || (in.click && Hover(in, x, y, w, h))) FinishDialog(d, true, 0, "");
        }
        Eat(in);
        return true;
    }
    if (d->kind == DlgKind::Prompt) {
        int nl = std::clamp((int)lines.size(), 1, 5);
        for (int i = 0; i < nl && i < (int)lines.size(); i++) l.Text(x + 7, y + 20 + i * 14, t.fg, lines[i]);
        // Keyboard typing, or the D-pad character wheel like on the device.
        static const std::string kWheel =
            " abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ.-_:/@!?#$%&*+=,;()";
        std::string& s = d->input;
        if (!in.chars.empty()) {
            for (char ch : in.chars)
                if ((unsigned char)ch >= 0x20 && s.size() < 120) s.push_back(ch);
        }
        if (in.backspace && !s.empty()) {
            do s.pop_back();
            while (!s.empty() && ((unsigned char)s.back() & 0xC0) == 0x80);
        }
        if (in.right && s.size() < 120) s.push_back('a');
        if (in.left && !s.empty()) s.pop_back();
        if ((in.up || in.down) && !s.empty()) {
            size_t pos = kWheel.find(s.back());
            if (pos == std::string::npos) pos = 0;
            pos = (pos + (in.up ? 1 : kWheel.size() - 1)) % kWheel.size();
            s.back() = kWheel[pos];
        } else if ((in.up || in.down) && s.empty()) {
            s.push_back(in.up ? 'a' : ')');
        }
        float by = y + 20 + nl * 14 + 8;
        l.Frame(x + 7, by, w - 14, 18, t.fg);
        std::string shown = s.size() > cols - 3 ? s.substr(s.size() - (cols - 3)) : s;
        l.Text(x + 11, by + 2, t.accent, shown);
        if (std::fmod(ImGui::GetTime(), 1.0) < 0.5) l.Fill(x + 11 + l.TextW(shown), by + 3, 6, 12, t.fg);
        l.Text(x + 7, by + 24, t.dim, "Type, or UP/DOWN letter  > add  < delete");
        hints = "A: OK   B / ESC: CANCEL";
        if (in.a) FinishDialog(d, true, 0, s);
        else if (in.b) FinishDialog(d, false, 0, "");
        Eat(in);
        return true;
    }
    // Picker
    int act = ListView(l, in, d->sel, d->scroll, (int)d->items.size(), x + 4, y + 20, w - 12, y + h - 6, nullptr,
                       [&](int i, float yy, bool sel) { l.Text(x + 9, yy, sel ? t.hiFg : t.fg, Fit(d->items[i], cols - 2)); });
    hints = "A: PICK   B: CANCEL";
    if (act >= 0) FinishDialog(d, true, act, d->items[act]);
    else if (in.b) FinishDialog(d, false, -1, "");
    Eat(in);
    return true;
}

// ---------------------------------------------------- power menu & lock
void PowerMenu(const Lcd& l, Input& in, std::string& hints) {
    App& g = G();
    const Theme& t = Th();
    std::vector<std::string> items = {"SCREEN OFF", "LOCK", U.buttonsLocked ? "UNLOCK BUTTONS" : "LOCK BUTTONS",
                                      "STATS FOR NERDS: " + OnOff(g.cfg.statsOverlay), "SHUT DOWN"};
    const float x = 150, y = 40, w = 180, h = 20 + 5 * RH + 8;
    DrawBox(l, x, y, w, h, "POWER");
    static int powerScroll = 0;
    int act = ListView(l, in, U.powerSel, powerScroll, 5, x + 4, y + 20, w - 10, y + 20 + 5 * RH, nullptr,
                       [&](int i, float yy, bool sel) { l.Text(x + 10, yy, sel ? t.hiFg : (i == 4 ? t.bad : t.fg), items[i]); }, false);
    hints = "A: SELECT   B: CLOSE";
    if (in.b) { U.powerMenu = false; Click(Sfx::Back); }
    if (act == 0) { U.powerMenu = false; U.screenOff = true; }
    else if (act == 1) {
        U.powerMenu = false;
        U.locked = true;
        StartPin(g.cfg.pinHash.empty() ? UiState::PinMode::None : UiState::PinMode::Unlock);
        PlaySfx(Sfx::Lock);
    } else if (act == 2) {
        U.powerMenu = false;
        U.buttonsLocked = !U.buttonsLocked;
        g.SetStatus(U.buttonsLocked ? "BUTTONS LOCKED - DOUBLE-TAP POWER TO UNLOCK" : "BUTTONS UNLOCKED", 4000);
    } else if (act == 3) {
        SetCfg([](Config& x) { x.statsOverlay = !x.statsOverlay; });
    } else if (act == 4) {
        U.powerMenu = false;
        AskConfirm("SHUT DOWN", "Close WinPager?\nCapture and payloads will stop.", "SHUT DOWN", "CANCEL", [] { U.quit = true; });
    }
    Eat(in);
}

// PIN pad used for unlocking and for setting/removing a PIN.
void PinPad(const Lcd& l, Input& in, std::string& hints) {
    App& g = G();
    const Theme& t = Th();
    using PM = UiState::PinMode;
    bool lockScreen = U.locked;
    if (lockScreen) {
        l.Fill(0, 16, LW, 191, t.bg);
        l.TextC(LW / 2, 26, t.fg, ClockText(g.cfg.clock24h), 4);
        l.TextC(LW / 2, 84, t.dim, DateTimeText(UnixNow()).substr(0, 10));
    } else {
        DrawBox(l, 110, 40, 260, 140, "PIN");
    }
    if (U.pinMode == PM::None) {
        l.TextC(LW / 2, 130, t.accent, "LOCKED");
        l.TextC(LW / 2, 150, t.dim, "Press A to unlock");
        hints = "A: UNLOCK";
        if (in.a || in.click) { U.locked = false; PlaySfx(Sfx::Unlock); }
        Eat(in);
        return;
    }
    const char* title = U.pinMode == PM::Unlock ? "ENTER PIN" : U.pinMode == PM::SetNew ? "NEW PIN"
                        : U.pinMode == PM::ConfirmNew ? "CONFIRM NEW PIN" : "CURRENT PIN";
    float top = lockScreen ? 104.0f : 60.0f;
    l.TextC(LW / 2, top, t.accent, title);
    uint64_t now = TickMs();
    bool cooling = now < U.pinCoolUntil;
    for (int i = 0; i < 4; i++) {
        float bx = LW / 2 - 70.0f + i * 36, by = top + 18;
        bool cur = i == U.pinPos;
        if (cur) l.Fill(bx, by, 28, 30, t.hiBg);
        else l.Frame(bx, by, 28, 30, t.dim);
        std::string ch = i < U.pinPos ? "*" : std::to_string(U.pin[i]);
        l.TextC(bx + 14, by + 2, cur ? t.hiFg : t.fg, ch, 2);
    }
    if (cooling) l.TextC(LW / 2, top + 56, t.bad, Fmt("TOO MANY TRIES - WAIT %llus", (unsigned long long)((U.pinCoolUntil - now) / 1000 + 1)));
    else if (!U.pinMsg.empty()) l.TextC(LW / 2, top + 56, t.warn, U.pinMsg);
    hints = lockScreen ? "UP/DOWN: DIGIT   < >: MOVE   A: ENTER" : "UP/DOWN: DIGIT   < >: MOVE   A: ENTER   B: CANCEL";
    if (!in.chars.empty()) {
        for (char ch : in.chars) {
            if (ch >= '0' && ch <= '9' && U.pinPos < 4) {
                U.pin[U.pinPos] = ch - '0';
                if (U.pinPos < 3) U.pinPos++;
                else in.a = true;
            }
        }
    }
    if (in.backspace && U.pinPos > 0) U.pinPos--;
    if (in.up) U.pin[U.pinPos] = (U.pin[U.pinPos] + 1) % 10;
    if (in.down) U.pin[U.pinPos] = (U.pin[U.pinPos] + 9) % 10;
    if (in.left && U.pinPos > 0) U.pinPos--;
    if (in.right && U.pinPos < 3) U.pinPos++;
    if (in.up || in.down || in.left || in.right) Click(Sfx::Nav);
    if (in.b && !lockScreen) { U.pinMode = PM::None; Click(Sfx::Back); Eat(in); return; }
    if (in.a && !cooling) {
        if (U.pinPos < 3) { U.pinPos++; Click(Sfx::Nav); Eat(in); return; }
        std::string entered;
        for (int d : U.pin) entered.push_back((char)('0' + d));
        Config c = g.cfg;
        switch (U.pinMode) {
        case PM::Unlock:
            if (CheckPin(entered, c.pinSalt, c.pinHash)) {
                U.locked = false;
                U.pinMode = PM::None;
                U.pinFails = 0;
                PlaySfx(Sfx::Unlock);
            } else {
                U.pinFails++;
                PlaySfx(Sfx::Error);
                StartPin(PM::Unlock);
                U.pinMsg = "WRONG PIN";
                if (U.pinFails >= 5) { U.pinCoolUntil = now + 30000; U.pinFails = 0; }
            }
            break;
        case PM::SetNew:
            U.pinFirst = entered;
            StartPin(PM::ConfirmNew);
            break;
        case PM::ConfirmNew:
            if (entered == U.pinFirst) {
                std::string salt, hash;
                if (MakePinHash(entered, salt, hash)) {
                    SetCfg([&](Config& x) { x.pinSalt = salt; x.pinHash = hash; });
                    g.SetStatus("PIN SET - IT IS ASKED AT START AND WHEN LOCKED");
                    PlaySfx(Sfx::PayloadDone);
                }
                U.pinMode = PM::None;
            } else {
                StartPin(PM::SetNew);
                U.pinMsg = "PINS DID NOT MATCH - TRY AGAIN";
                PlaySfx(Sfx::Error);
            }
            break;
        case PM::Remove:
            if (CheckPin(entered, c.pinSalt, c.pinHash)) {
                SetCfg([](Config& x) { x.pinSalt.clear(); x.pinHash.clear(); });
                g.SetStatus("PIN REMOVED");
                U.pinMode = PM::None;
                PlaySfx(Sfx::Confirm);
            } else {
                StartPin(PM::Remove);
                U.pinMsg = "WRONG PIN";
                PlaySfx(Sfx::Error);
            }
            break;
        default: break;
        }
    }
    Eat(in);
}

void StatsOverlay(const Lcd& l, float fps) {
    const Theme& t = Th();
    std::vector<std::string> rows = {
        Fmt("FPS %5.0f", fps), Fmt("CPU %4.0f%%", U.stats.cpuSystem), Fmt("APP %4.1f%%", U.stats.cpuProcess),
        Fmt("MEM %5s", HumanBytes(U.stats.workingSet).c_str()), Fmt("THR %5d", U.stats.threads),
        Fmt("HND %5llu", (unsigned long long)U.stats.handles), "UP  " + AgoText((int64_t)((TickMs() - G().startTick) / 1000))};
    float w = 82, h = 6.0f + rows.size() * 12.0f;
    float x = LW - w - 4, y = 20;
    l.Fill(x, y, w, h, t.bg);
    l.Frame(x, y, w, h, t.dim);
    for (size_t i = 0; i < rows.size(); i++) l.Text(x + 5, y + 3 + i * 12, t.accent, rows[i]);
}

// ---------------------------------------------------------------- chassis
Layout MakeLayout(int k) {
    Layout L;
    float u = (float)k;
    L.u = u;
    float pad = 20 * u, top = 24 * u, bez = 7 * u;
    L.W = std::floor(480 * u + 2 * pad);
    L.lcd = ImVec2(pad, top + bez);
    float deckTop = top + bez + 222 * u + bez + 8 * u;
    float deckH = 80 * u;
    L.H = std::floor(deckTop + deckH + 10 * u);
    L.dpad = ImVec2(pad + 48 * u, deckTop + deckH / 2);
    L.arm = 34 * u;
    L.armW = 20 * u;
    L.btnR = 17 * u;
    L.aBtn = ImVec2(L.W - pad - 30 * u, deckTop + deckH / 2 - 11 * u);
    L.bBtn = ImVec2(L.W - pad - 78 * u, deckTop + deckH / 2 + 12 * u);
    L.ledGap = 40 * u;
    L.led0 = ImVec2(L.W / 2 - 2 * L.ledGap, deckTop + 22 * u);
    L.power = ImVec4(pad, 6 * u, 34 * u, 12 * u);
    L.close = ImVec4(L.W - pad - 16 * u, 6 * u, 16 * u, 12 * u);
    L.mini = ImVec4(L.close.x - 20 * u, 6 * u, 16 * u, 12 * u);
    L.pin = ImVec4(L.mini.x - 32 * u, 6 * u, 28 * u, 12 * u);
    return L;
}

// Hold-to-repeat for on-screen buttons. Returns true on press and on each repeat.
bool HeldButton(const char* id, ImVec2 pos, ImVec2 size, bool repeat) {
    ImGui::SetCursorScreenPos(pos);
    ImGui::InvisibleButton(id, size);
    U.hits.push_back(ImVec4(pos.x, pos.y, size.x, size.y));
    uint64_t now = TickMs();
    if (ImGui::IsItemActivated()) {
        U.holdStart[id] = now;
        U.holdRepeat[id] = now + 380;
        return true;
    }
    if (repeat && ImGui::IsItemActive() && now >= U.holdRepeat[id]) {
        U.holdRepeat[id] = now + 75;
        return true;
    }
    return false;
}

void DrawLed(ImDrawList* dl, ImVec2 c, float r, ImU32 col, bool lit, const char* label, float u) {
    if (lit) {
        dl->AddCircleFilled(c, r * 2.6f, (col & 0x00FFFFFF) | 0x22000000);
        dl->AddCircleFilled(c, r * 1.7f, (col & 0x00FFFFFF) | 0x44000000);
    }
    dl->AddCircleFilled(c, r, lit ? col : IM_COL32(40, 44, 42, 255));
    dl->AddCircle(c, r, IM_COL32(0, 0, 0, 200), 0, 1.0f);
    if (lit) dl->AddCircleFilled(ImVec2(c.x - r * 0.35f, c.y - r * 0.35f), r * 0.3f, IM_COL32(255, 255, 255, 140));
    float fs = u <= 1.0f ? 10.0f : 13.0f * (u - 1);
    ImVec2 ts = U.font->CalcTextSizeA(fs, FLT_MAX, 0, label);
    dl->AddText(U.font, fs, ImVec2(std::floor(c.x - ts.x / 2), std::floor(c.y + r + 3 * u)), Th().label, label);
}

// Case lettering: 13 px at 2x and 3x, smaller at 1x so it fits the smaller case.
float ChassisFs(float u) { return u <= 1.0f ? 10.0f : 13.0f * (u - 1); }

void ChassisText(ImDrawList* dl, ImVec2 p, ImU32 col, const char* s, float u, bool center = true) {
    float fs = ChassisFs(u);
    ImVec2 ts = U.font->CalcTextSizeA(fs, FLT_MAX, 0, s);
    dl->AddText(U.font, fs, ImVec2(std::floor(center ? p.x - ts.x / 2 : p.x), std::floor(p.y - ts.y / 2)), col, s);
}

void GamepadInput(Input& in) {
    if (!U.xinput) {
        if (U.padProbeAt) return;
        U.padProbeAt = 1;
        U.xinput = LoadLibraryW(L"xinput1_4.dll");
        if (!U.xinput) U.xinput = LoadLibraryW(L"xinput9_1_0.dll");
        if (U.xinput) U.xget = reinterpret_cast<DWORD(WINAPI*)(DWORD, XINPUT_STATE*)>(
                          reinterpret_cast<void*>(GetProcAddress(U.xinput, "XInputGetState")));
        if (!U.xget) return;
    }
    if (!U.xget) return;
    uint64_t now = TickMs();
    XINPUT_STATE st{};
    if (U.padIndex < 0) {
        if (now < U.padProbeAt) return;
        U.padProbeAt = now + 2000; // probing missing pads is slow; do it rarely
        for (DWORD i = 0; i < 4; i++)
            if (U.xget(i, &st) == ERROR_SUCCESS) { U.padIndex = (int)i; break; }
        if (U.padIndex < 0) return;
    }
    if (U.xget((DWORD)U.padIndex, &st) != ERROR_SUCCESS) { U.padIndex = -1; return; }
    WORD b = st.Gamepad.wButtons;
    const WORD dirs = XINPUT_GAMEPAD_DPAD_UP | XINPUT_GAMEPAD_DPAD_DOWN | XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_RIGHT;
    WORD pressed = b & ~U.padPrev;
    if ((b & dirs) && (b & dirs) == (U.padPrev & dirs)) {
        if (now >= U.padRepeatAt) { pressed |= b & dirs; U.padRepeatAt = now + 80; }
    } else if (b & dirs) {
        U.padRepeatAt = now + 400;
    }
    U.padPrev = b;
    if (pressed & XINPUT_GAMEPAD_DPAD_UP) in.up = true;
    if (pressed & XINPUT_GAMEPAD_DPAD_DOWN) in.down = true;
    if (pressed & XINPUT_GAMEPAD_DPAD_LEFT) in.left = true;
    if (pressed & XINPUT_GAMEPAD_DPAD_RIGHT) in.right = true;
    if (pressed & XINPUT_GAMEPAD_A) in.a = true;
    if (pressed & XINPUT_GAMEPAD_B) in.b = true;
    if (pressed & XINPUT_GAMEPAD_START) in.power = true;
}

void ApplyScaleFromCfg() {
    App& g = G();
    int k = UiPickScale(g.hwnd, g.cfg.lcdScale);
    if (k == U.k) return;
    U.k = k;
    int w, h;
    UiChassisSize(k, w, h);
    if (g.hwnd) SetWindowPos(g.hwnd, nullptr, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

} // namespace

// ================================================================== public

void UiInit() {
    App& g = G();
    ImGuiIO& io = ImGui::GetIO();
    ImFontConfig cfg;
    cfg.PixelSnapH = true;
    cfg.OversampleH = 1;
    cfg.OversampleV = 1;
    U.font = io.Fonts->AddFontDefaultBitmap(&cfg);
    ImGuiStyle& st = ImGui::GetStyle();
    st.WindowPadding = ImVec2(0, 0);
    st.WindowBorderSize = 0;
    st.WindowRounding = 0;
    U.stack.clear();
    U.stack.reserve(64); // screens keep a reference to their state while pushing
    U.stack.push_back(ScrState());
    U.elevated = g.elevated;
    U.lastInput = TickMs();
    U.wireshark = FindWireshark();
    if (!g.cfg.pinHash.empty()) {
        U.locked = true;
        StartPin(UiState::PinMode::Unlock);
    }
    U.power = GetPower();
    U.stats = SampleProcStats();
}

int UiPickScale(HWND hwnd, int wanted) {
    if (wanted >= 1 && wanted <= 3) return wanted;
    float dpi = hwnd ? GetDpiForWindow(hwnd) / 96.0f : 1.0f;
    int k = std::clamp((int)std::lround(1.5f * dpi), 1, 3);
    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{sizeof(mi)};
    if (GetMonitorInfoW(mon, &mi)) {
        int aw = mi.rcWork.right - mi.rcWork.left, ah = mi.rcWork.bottom - mi.rcWork.top;
        while (k > 1) {
            int w, h;
            UiChassisSize(k, w, h);
            if (w <= aw * 0.92 && h <= ah * 0.92) break;
            k--;
        }
    }
    return k;
}

void UiChassisSize(int k, int& w, int& h) {
    Layout L = MakeLayout(k);
    w = (int)L.W;
    h = (int)L.H;
}

int UiScale() { return U.k; }
void UiSetScale(int k) { U.k = std::clamp(k, 1, 3); }
bool UiQuitRequested() { return U.quit; }
bool UiIsShaking() { return U.shaking; }

void UiInjectKey(const std::string& k) {
    Input& j = U.injected;
    if (k == "up") j.up = true;
    else if (k == "down") j.down = true;
    else if (k == "left") j.left = true;
    else if (k == "right") j.right = true;
    else if (k == "a") j.a = true;
    else if (k == "b") j.b = true;
    else if (k == "p") j.power = true;
    else if (k == "bksp") j.backspace = true;
    else if (k == "c" || k == "j" || k == "r" || k == "e") j.hot = k[0];
}

void UiInjectText(const std::string& text) { U.injected.chars += text; }

std::string UiDebugState() {
    size_t dialogs;
    {
        std::lock_guard<std::mutex> lk(G().dlgMx);
        dialogs = G().dialogs.size();
    }
    const ScrState& s = U.stack.back();
    return Fmt("%s tab=%d sel=%d right=%d dialogs=%zu locked=%d pin=%d power=%d off=%d", ScreenTitle(s.id), s.tab,
               s.sel, s.right ? 1 : 0, dialogs, U.locked ? 1 : 0, (int)U.pinMode, U.powerMenu ? 1 : 0, U.screenOff ? 1 : 0);
}

bool UiIsInteractive(int x, int y) {
    for (const ImVec4& r : U.hits)
        if (x >= r.x && x < r.x + r.z && y >= r.y && y < r.y + r.w) return true;
    return false;
}

void UiApplyWindowLook() {
    App& g = G();
    if (!g.hwnd) return;
    COLORREF border = Th().border;
    DwmSetWindowAttribute(g.hwnd, 34 /*DWMWA_BORDER_COLOR*/, &border, sizeof(border));
    int corner = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(g.hwnd, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &corner, sizeof(corner));
    SetWindowPos(g.hwnd, g.cfg.alwaysOnTop ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

void UiOnWindowMoved(int x, int y) {
    if (U.shaking) return;
    SetCfg([&](Config& c) { c.winX = x; c.winY = y; });
}

void UiFrame() {
    App& g = G();
    ImGuiIO& io = ImGui::GetIO();
    const Theme& t = Th();
    Layout L = MakeLayout(U.k);
    float u = L.u;
    uint64_t now = TickMs();
    U.hits.clear();

    // housekeeping once a second
    if (now - U.statsAt > 1000) {
        U.stats = SampleProcStats();
        U.statsAt = now;
    }
    if (now - U.powerAt > 3000) { // plugging in shows within a few seconds
        U.power = GetPower();
        U.powerAt = now;
    }
    static int lastTheme = -1;
    static bool lastTop = false;
    if (lastTheme != g.cfg.theme || lastTop != g.cfg.alwaysOnTop) {
        lastTheme = g.cfg.theme;
        lastTop = g.cfg.alwaysOnTop;
        UiApplyWindowLook();
    }

    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(io.DisplaySize);
    ImGui::Begin("pager", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize |
                     ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBackground |
                     ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoScrollbar |
                     ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoNav);
    ImDrawList* dl = ImGui::GetWindowDrawList();

    // ---- case
    dl->AddRectFilled(ImVec2(0, 0), ImVec2(L.W, L.H), t.body);
    dl->AddRect(ImVec2(3 * u, 3 * u), ImVec2(L.W - 3 * u, L.H - 3 * u), (t.edge & 0x00FFFFFF) | 0x70000000, 6 * u, 1.0f);
    ChassisText(dl, ImVec2(L.W / 2, 12 * u), t.label, "WINPAGER   Created by SodaDaPimp   Copyright 2026", u);
    // screen bezel
    ImVec2 lcd0 = L.lcd, lcd1 = ImVec2(L.lcd.x + LW * u, L.lcd.y + LH * u);
    dl->AddRectFilled(ImVec2(lcd0.x - 7 * u, lcd0.y - 7 * u), ImVec2(lcd1.x + 7 * u, lcd1.y + 7 * u), t.bezel, 6 * u);
    dl->AddRect(ImVec2(lcd0.x - 7 * u, lcd0.y - 7 * u), ImVec2(lcd1.x + 7 * u, lcd1.y + 7 * u), (t.edge & 0x00FFFFFF) | 0x90000000, 6 * u);

    // ---- buttons
    Input in;
    float armW = L.armW, arm = L.arm;
    ImVec2 c = L.dpad;
    dl->AddCircleFilled(c, arm + 8 * u, IM_COL32(0, 0, 0, 90));
    struct Arm { const char* id; ImVec2 p0, p1; bool* flag; int dir; };
    Arm arms[4] = {
        {"dpad_up", ImVec2(c.x - armW / 2, c.y - arm), ImVec2(c.x + armW / 2, c.y - armW / 2), &in.up, 0},
        {"dpad_down", ImVec2(c.x - armW / 2, c.y + armW / 2), ImVec2(c.x + armW / 2, c.y + arm), &in.down, 1},
        {"dpad_left", ImVec2(c.x - arm, c.y - armW / 2), ImVec2(c.x - armW / 2, c.y + armW / 2), &in.left, 2},
        {"dpad_right", ImVec2(c.x + armW / 2, c.y - armW / 2), ImVec2(c.x + arm, c.y + armW / 2), &in.right, 3},
    };
    dl->AddRectFilled(ImVec2(c.x - armW / 2, c.y - arm), ImVec2(c.x + armW / 2, c.y + arm), t.dpad, 4 * u);
    dl->AddRectFilled(ImVec2(c.x - arm, c.y - armW / 2), ImVec2(c.x + arm, c.y + armW / 2), t.dpad, 4 * u);
    for (Arm& a : arms) {
        if (HeldButton(a.id, a.p0, ImVec2(a.p1.x - a.p0.x, a.p1.y - a.p0.y), true)) *a.flag = true;
        bool active = ImGui::IsItemActive(), hov = ImGui::IsItemHovered();
        if (active || hov) dl->AddRectFilled(a.p0, a.p1, active ? (t.fg & 0x00FFFFFF) | 0x60000000 : IM_COL32(255, 255, 255, 18), 3 * u);
        ImVec2 m((a.p0.x + a.p1.x) / 2, (a.p0.y + a.p1.y) / 2);
        float s = 5 * u;
        ImU32 tc = t.label;
        if (a.dir == 0) dl->AddTriangleFilled(ImVec2(m.x, m.y - s), ImVec2(m.x - s, m.y + s * 0.6f), ImVec2(m.x + s, m.y + s * 0.6f), tc);
        if (a.dir == 1) dl->AddTriangleFilled(ImVec2(m.x, m.y + s), ImVec2(m.x + s, m.y - s * 0.6f), ImVec2(m.x - s, m.y - s * 0.6f), tc);
        if (a.dir == 2) dl->AddTriangleFilled(ImVec2(m.x - s, m.y), ImVec2(m.x + s * 0.6f, m.y + s), ImVec2(m.x + s * 0.6f, m.y - s), tc);
        if (a.dir == 3) dl->AddTriangleFilled(ImVec2(m.x + s, m.y), ImVec2(m.x - s * 0.6f, m.y - s), ImVec2(m.x - s * 0.6f, m.y + s), tc);
    }
    dl->AddCircleFilled(c, 5 * u, IM_COL32(0, 0, 0, 70));
    auto roundBtn = [&](const char* id, ImVec2 ctr, ImU32 col, const char* label, const char* caption, bool& flag) {
        if (HeldButton(id, ImVec2(ctr.x - L.btnR, ctr.y - L.btnR), ImVec2(2 * L.btnR, 2 * L.btnR), false)) flag = true;
        bool active = ImGui::IsItemActive(), hov = ImGui::IsItemHovered();
        dl->AddCircleFilled(ImVec2(ctr.x, ctr.y + 2 * u), L.btnR, IM_COL32(0, 0, 0, 120));
        ImU32 fill = active ? Scale(col, 0.7f) : hov ? Scale(col, 1.1f) : col;
        dl->AddCircleFilled(ctr, L.btnR, fill);
        dl->AddCircle(ctr, L.btnR, IM_COL32(0, 0, 0, 160), 0, 1.5f);
        dl->AddCircleFilled(ImVec2(ctr.x - L.btnR * 0.35f, ctr.y - L.btnR * 0.4f), L.btnR * 0.25f, IM_COL32(255, 255, 255, 50));
        ChassisText(dl, ctr, IM_COL32(255, 255, 255, 230), label, u + 1);
        ChassisText(dl, ImVec2(ctr.x, ctr.y + L.btnR + 8 * u), t.label, caption, u);
    };
    roundBtn("btn_b", L.bBtn, IM_COL32(205, 45, 45, 255), "B", "BACK", in.b);
    roundBtn("btn_a", L.aBtn, IM_COL32(40, 175, 70, 255), "A", "OK", in.a);
    // power button (top-left, recessed)
    {
        ImVec2 p(L.power.x, L.power.y), sz(L.power.z, L.power.w);
        bool pw = HeldButton("btn_power", p, sz, false);
        if (pw) in.power = true;
        bool active = ImGui::IsItemActive(), hov = ImGui::IsItemHovered();
        dl->AddRectFilled(p, ImVec2(p.x + sz.x, p.y + sz.y), active ? IM_COL32(10, 10, 10, 255) : IM_COL32(16, 16, 16, 255), 6 * u);
        dl->AddRect(p, ImVec2(p.x + sz.x, p.y + sz.y), hov ? t.fg : t.edge, 6 * u);
        ChassisText(dl, ImVec2(p.x + sz.x / 2, p.y + sz.y / 2), t.label, "PWR", u);
    }
    // window buttons
    auto smallBtn = [&](const char* id, ImVec4 r, const char* label, ImU32 hoverCol, bool on) {
        bool pressed = HeldButton(id, ImVec2(r.x, r.y), ImVec2(r.z, r.w), false);
        bool hov = ImGui::IsItemHovered();
        dl->AddRectFilled(ImVec2(r.x, r.y), ImVec2(r.x + r.z, r.y + r.w), hov ? hoverCol : on ? Scale(t.fg, 0.35f) : IM_COL32(0, 0, 0, 60), 4 * u);
        ChassisText(dl, ImVec2(r.x + r.z / 2, r.y + r.w / 2), on ? t.fg : t.label, label, u);
        return pressed;
    };
    if (smallBtn("win_pin", L.pin, "PIN", Scale(t.fg, 0.4f), g.cfg.alwaysOnTop)) {
        SetCfg([](Config& x) { x.alwaysOnTop = !x.alwaysOnTop; });
        g.SetStatus(g.cfg.alwaysOnTop ? "ALWAYS ON TOP" : "NORMAL WINDOW");
    }
    if (smallBtn("win_min", L.mini, "_", IM_COL32(80, 80, 80, 200), false)) MinimizeWindow();
    if (smallBtn("win_close", L.close, "X", IM_COL32(200, 40, 40, 230), false)) {
        bool busy;
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            busy = g.cap.running;
        }
        {
            std::lock_guard<std::mutex> lk(g.runMx);
            busy = busy || g.run.running;
        }
        if (busy) AskConfirm("CLOSE WINPAGER?", "A capture or payload is still running.\nClose anyway?", "CLOSE", "CANCEL", [] { U.quit = true; });
        else U.quit = true;
    }
    // LEDs
    {
        bool scanning, capturing, running;
        int unread;
        {
            std::lock_guard<std::mutex> lk(g.reconMx);
            scanning = g.recon.scanning;
        }
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            capturing = g.cap.running;
        }
        {
            std::lock_guard<std::mutex> lk(g.runMx);
            running = g.run.running;
        }
        {
            std::lock_guard<std::mutex> lk(g.alertMx);
            unread = g.alertsUnread;
        }
        double tm = ImGui::GetTime();
        bool blinkFast = std::fmod(tm, 0.4) < 0.2, blinkSlow = std::fmod(tm, 1.2) < 0.6;
        float r = 4.5f * u;
        uint32_t rgb = g.usrLedRgb;
        ImU32 usr = IM_COL32((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF, 255);
        DrawLed(dl, ImVec2(L.led0.x, L.led0.y), r, IM_COL32(60, 255, 100, 255), !U.screenOff || blinkSlow, "PWR", u);
        DrawLed(dl, ImVec2(L.led0.x + L.ledGap, L.led0.y), r, IM_COL32(0, 210, 255, 255), (scanning || capturing) && blinkFast, "RF", u);
        DrawLed(dl, ImVec2(L.led0.x + 2 * L.ledGap, L.led0.y), r, IM_COL32(255, 185, 30, 255), running && blinkFast, "LUA", u);
        DrawLed(dl, ImVec2(L.led0.x + 3 * L.ledGap, L.led0.y), r, IM_COL32(255, 50, 50, 255), unread > 0 && blinkSlow, "ALRT", u);
        DrawLed(dl, ImVec2(L.led0.x + 4 * L.ledGap, L.led0.y), r, usr, g.usrLedOn.load(), "USR", u);
    }
    ChassisText(dl, ImVec2(L.W / 2, L.H - 12 * u), Scale(t.label, 0.7f), "ARROWS: D-PAD   A / ENTER: OK   B / ESC: BACK   P: POWER", u);

    // ---- keyboard / gamepad
    bool promptActive = false;
    {
        std::lock_guard<std::mutex> lk(g.dlgMx);
        promptActive = !g.dialogs.empty() && g.dialogs.front()->kind == DlgKind::Prompt;
    }
    bool pinActive = U.locked || U.pinMode != UiState::PinMode::None;
    if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) in.up = true;
    if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) in.down = true;
    if (ImGui::IsKeyPressed(ImGuiKey_LeftArrow)) in.left = true;
    if (ImGui::IsKeyPressed(ImGuiKey_RightArrow)) in.right = true;
    if (ImGui::IsKeyPressed(ImGuiKey_Enter, false) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter, false)) in.a = true;
    if (ImGui::IsKeyPressed(ImGuiKey_Escape, false)) in.b = true;
    if (promptActive || pinActive) {
        for (int i = 0; i < io.InputQueueCharacters.Size; i++) {
            ImWchar wc = io.InputQueueCharacters[i];
            if (wc < 0x20 || wc == 0x7F) continue;
            in.chars += Narrow(std::wstring(1, (wchar_t)wc));
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Backspace)) in.backspace = true;
    } else {
        if (ImGui::IsKeyPressed(ImGuiKey_Space, false)) in.a = true;
        if (ImGui::IsKeyPressed(ImGuiKey_Backspace, false)) in.b = true;
        // The A and B letter keys are the pager's A and B buttons too (not while typing in a
        // text box or PIN, which take the else-branch above, and not with Ctrl/Alt held).
        if (!io.KeyCtrl && !io.KeyAlt) {
            if (ImGui::IsKeyPressed(ImGuiKey_A, false)) in.a = true;
            if (ImGui::IsKeyPressed(ImGuiKey_B, false)) in.b = true;
        }
        if (ImGui::IsKeyPressed(ImGuiKey_P, false) && !io.KeyCtrl) in.power = true; // Ctrl+Shift+P is the show/hide key
        bool dialogUp;
        {
            std::lock_guard<std::mutex> lk(g.dlgMx);
            dialogUp = !g.dialogs.empty();
        }
        if (!dialogUp) {
            if (ImGui::IsKeyPressed(ImGuiKey_C, false)) in.hot = 'c';
            if (ImGui::IsKeyPressed(ImGuiKey_J, false)) in.hot = 'j';
            if (ImGui::IsKeyPressed(ImGuiKey_R, false)) in.hot = 'r';
            if (ImGui::IsKeyPressed(ImGuiKey_E, false)) in.hot = 'e';
        }
    }
    GamepadInput(in);
    {
        const Input& j = U.injected;
        in.up |= j.up; in.down |= j.down; in.left |= j.left; in.right |= j.right;
        in.a |= j.a; in.b |= j.b; in.power |= j.power; in.backspace |= j.backspace;
        if (j.hot) in.hot = j.hot;
        in.chars += j.chars;
        U.injected = Input();
    }

    // ---- mouse over the LCD
    ImVec2 mp = io.MousePos;
    in.mouseIn = ImGui::IsWindowHovered() && mp.x >= lcd0.x && mp.x < lcd1.x && mp.y >= lcd0.y && mp.y < lcd1.y;
    if (in.mouseIn) {
        in.mx = (mp.x - lcd0.x) / u;
        in.my = (mp.y - lcd0.y) / u;
        in.click = ImGui::IsMouseClicked(ImGuiMouseButton_Left);
        in.dbl = ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
        if (in.dbl) in.click = false;
        in.wheel = io.MouseWheel;
    }
    U.hits.push_back(ImVec4(lcd0.x, lcd0.y, lcd1.x - lcd0.x, lcd1.y - lcd0.y));

    // ---- power button: tap = screen off/on, double tap = power menu
    if (in.power) {
        if (U.powerTapPending && now - U.powerTapAt < 400) {
            U.powerTapPending = false;
            if (U.buttonsLocked) {
                U.buttonsLocked = false;
                g.SetStatus("BUTTONS UNLOCKED");
            } else {
                U.screenOff = false;
                U.powerMenu = !U.powerMenu;
                U.powerSel = 0;
            }
            Click(Sfx::Confirm);
        } else {
            U.powerTapPending = true;
            U.powerTapAt = now;
        }
        in.power = false;
    }
    if (U.powerTapPending && now - U.powerTapAt >= 400) {
        U.powerTapPending = false;
        if (!U.buttonsLocked && !U.powerMenu) {
            U.screenOff = !U.screenOff;
            Click(U.screenOff ? Sfx::Back : Sfx::Confirm);
        }
    }
    bool anyInput = in.Any();
    if (anyInput) U.lastInput = now;
    { // a payload showing its own screen (pager.draw / pager.fill) keeps the screen on
        std::lock_guard<std::mutex> lk(g.runMx);
        if (g.run.running && (g.run.fillOn || !g.run.canvas.empty())) U.lastInput = now;
    }
    if (g.cfg.screenTimeoutMin > 0 && !U.screenOff && now - U.lastInput > (uint64_t)g.cfg.screenTimeoutMin * 60000)
        U.screenOff = true;
    if (U.screenOff && anyInput && (in.a || in.b || in.up || in.down || in.left || in.right || in.click)) {
        U.screenOff = false;
        Eat(in); // waking the screen does not also press the button
        U.lastInput = now;
    }
    if (U.buttonsLocked && (in.a || in.b || in.up || in.down || in.left || in.right || in.click)) {
        g.SetStatus("BUTTONS LOCKED - DOUBLE-TAP POWER", 2000);
        Eat(in);
    }

    // recon runs while its screen is visible
    Scr top = Top().id;
    g.reconOnScreen = !U.screenOff && (top == Scr::Recon || top == Scr::ApDetail);
    g.reconFast = !U.screenOff && top == Scr::ApDetail;

    // ---- LCD
    Lcd l;
    l.dl = dl;
    l.o = lcd0;
    l.k = u;
    l.bright = g.cfg.brightness / 100.0f;
    dl->PushClipRect(lcd0, lcd1, true);
    if (U.screenOff) {
        dl->AddRectFilled(lcd0, lcd1, IM_COL32(0, 0, 0, 255));
    } else {
        l.Fill(0, 0, LW, LH, t.bg);
        std::string hints;
        bool pinOverlay = U.locked || U.pinMode != UiState::PinMode::None;
        Input screenIn = in;
        if (pinOverlay || U.powerMenu) screenIn = Input();
        // Dialogs and overlays get input first; the screen underneath still draws.
        // A dialog the screen opens this frame waits for the next press, so the
        // A (or click) that opened it can't also answer it.
        bool dialogUp = false;
        {
            std::shared_ptr<Dialog> front;
            {
                std::lock_guard<std::mutex> lk(g.dlgMx);
                if (!g.dialogs.empty()) front = g.dialogs.front();
            }
            dialogUp = front && !(front->wait && front->wait->abandoned);
            if (dialogUp) screenIn = Input();
        }
        if (U.locked) {
            // nothing underneath
        } else {
            switch (top) {
            case Scr::Dashboard: hints = DashboardScreen(l, screenIn); break;
            case Scr::Recon: hints = ReconScreen(l, screenIn); break;
            case Scr::ApDetail: hints = ApDetailScreen(l, screenIn); break;
            case Scr::Capture: hints = CaptureScreen(l, screenIn); break;
            case Scr::Payloads: hints = PayloadsScreen(l, screenIn); break;
            case Scr::PayloadRun: hints = PayloadRunScreen(l, screenIn); break;
            case Scr::Loot: hints = LootScreen(l, screenIn); break;
            case Scr::TextView: hints = TextViewScreen(l, screenIn, U.text, U.textTitle, U.textPath); break;
            case Scr::Alerts: hints = AlertsScreen(l, screenIn); break;
            case Scr::Settings: hints = SettingsScreen(l, screenIn); break;
            case Scr::DebugLog: hints = DebugLogScreen(l, screenIn); break;
            }
        }
        if (U.stack.empty()) U.stack.push_back(ScrState());
        if (pinOverlay) PinPad(l, in, hints);
        else if (U.powerMenu) PowerMenu(l, in, hints);
        else if (dialogUp) DialogLayer(l, in, hints);
        else {
            Input none;
            none.mouseIn = in.mouseIn;
            none.mx = in.mx;
            none.my = in.my;
            DialogLayer(l, none, hints);
        }
        DrawStatusBar(l);
        DrawFooter(l, hints);
        if (g.cfg.statsOverlay) StatsOverlay(l, io.Framerate);
        if (g.cfg.scanlines && u >= 2) {
            for (int y = 1; y < LH; y += 2)
                dl->AddRectFilled(ImVec2(lcd0.x, lcd0.y + y * u + u / 2), ImVec2(lcd1.x, lcd0.y + (y + 1) * u),
                                  IM_COL32(0, 0, 0, 38));
        }
        // glass reflection
        dl->AddRectFilledMultiColor(lcd0, ImVec2(lcd1.x, lcd0.y + 40 * u), IM_COL32(255, 255, 255, 10),
                                    IM_COL32(255, 255, 255, 10), IM_COL32(255, 255, 255, 0), IM_COL32(255, 255, 255, 0));
    }
    dl->PopClipRect();
    ImGui::End();

    // ---- vibration: shake the whole window
    bool vib = false;
    {
        std::lock_guard<std::mutex> lk(g.fxMx);
        if (!g.vibNotes.empty()) {
            uint64_t el = now - g.vibStart;
            uint64_t tt = 0;
            bool found = false;
            for (const Note& n : g.vibNotes) {
                if (el < tt + (uint64_t)n.ms) {
                    vib = n.freq > 0 && el < tt + (uint64_t)n.ms * 85 / 100;
                    found = true;
                    break;
                }
                tt += n.ms;
            }
            if (!found) g.vibNotes.clear();
        }
    }
    if (g.hwnd) {
        if (vib && !U.shaking) {
            RECT r;
            GetWindowRect(g.hwnd, &r);
            U.shakeBase = {r.left, r.top};
            U.shaking = true;
        }
        if (U.shaking) {
            if (vib) {
                static int phase = 0;
                phase++;
                int dx = (phase % 2 ? 1 : -1) * (int)(2 * u), dy = (phase % 4 < 2 ? 1 : -1) * (int)u;
                SetWindowPos(g.hwnd, nullptr, U.shakeBase.x + dx, U.shakeBase.y + dy, 0, 0,
                             SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            } else {
                SetWindowPos(g.hwnd, nullptr, U.shakeBase.x, U.shakeBase.y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                U.shaking = false;
            }
        }
    }
}

} // namespace wp
