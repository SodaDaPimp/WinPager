// Payloads: Lua 5.4 runs inside WinPager (no console windows) with a pager.*
// API; .ps1/.bat/.cmd run hidden with their output streamed to the screen.
#include "app.h"
#include "location.h"
#include "oui.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <map>

// Lua is compiled as C++ (see CMakeLists.txt), so errors unwind with C++
// exceptions and destructors/locks in these bindings are always released.
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

namespace wp {

// ------------------------------------------------------------ dialogs/fx

void PushDialog(std::shared_ptr<Dialog> d) {
    App& g = G();
    std::lock_guard<std::mutex> lk(g.dlgMx);
    g.dialogs.push_back(std::move(d));
}

std::shared_ptr<DialogWait> AskAndWait(const Dialog& d, const std::atomic<bool>* cancel) {
    App& g = G();
    auto w = std::make_shared<DialogWait>();
    if (g.headless) { // self-test: answer like a user pressing A on the default
        w->done = true;
        w->ok = d.kind != DlgKind::Picker || !d.items.empty();
        w->sel = d.items.empty() ? -1 : 0;
        w->input = d.input;
        return w;
    }
    auto dlg = std::make_shared<Dialog>(d);
    dlg->wait = w;
    PushDialog(dlg);
    std::unique_lock<std::mutex> lk(w->m);
    while (!w->done) {
        if (g.quitting || (cancel && cancel->load())) {
            w->abandoned = true; // the UI drops it on its next frame
            return w;
        }
        w->cv.wait_for(lk, std::chrono::milliseconds(100));
    }
    return w;
}

void Vibrate(const std::vector<Note>& notes) {
    App& g = G();
    if (g.headless) return;
    std::lock_guard<std::mutex> lk(g.fxMx);
    g.vibNotes = notes;
    g.vibStart = TickMs();
}

// ------------------------------------------------------------- discovery

PayloadInfo ReadPayloadInfo(const fs::path& p, const std::string& category) {
    PayloadInfo info;
    info.path = p;
    info.file = PathToUtf8(p.filename());
    info.category = category;
    std::string ext = ToLower(PathToUtf8(p.extension()));
    info.kind = ext == ".lua" ? "lua" : ext == ".ps1" ? "ps1" : "bat";
    std::string text = ReadFileText(p, 8192);
    int lines = 0;
    for (const std::string& raw : Split(text, '\n')) {
        if (++lines > 40) break;
        std::string t = Trim(raw);
        for (const char* mark : {"--", "#", "::", "REM ", "rem "}) {
            if (StartsWith(t, mark)) {
                t = Trim(t.substr(strlen(mark)));
                break;
            }
        }
        auto take = [&](const char* key, std::string& dst) {
            size_t kl = strlen(key);
            if (dst.empty() && t.size() > kl && ToLower(t.substr(0, kl)) == key) dst = Trim(t.substr(kl));
        };
        take("title:", info.title);
        take("description:", info.desc);
        take("author:", info.author);
        take("version:", info.version);
    }
    if (info.title.empty()) info.title = PathToUtf8(p.stem());
    return info;
}

namespace {
// Files in `root` get category `topCat`; files one folder down get that folder's name.
std::vector<PayloadInfo> ScanTier(const fs::path& root, const std::string& tier, const std::string& topCat, bool luaOnly) {
    std::vector<PayloadInfo> out;
    std::error_code ec;
    auto isPayload = [luaOnly](const fs::path& f) {
        std::string e = ToLower(PathToUtf8(f.extension()));
        return e == ".lua" || (!luaOnly && (e == ".ps1" || e == ".bat" || e == ".cmd"));
    };
    auto add = [&](const fs::path& f, const std::string& cat, const std::string& event) {
        PayloadInfo p = ReadPayloadInfo(f, cat);
        p.tier = tier;
        p.event = event;
        out.push_back(p);
    };
    for (auto& e : fs::directory_iterator(root, ec)) {
        if (e.is_regular_file() && isPayload(e.path())) add(e.path(), topCat, "");
        if (!e.is_directory()) continue;
        std::string cat = ToLower(PathToUtf8(e.path().filename()));
        std::error_code ec2;
        for (auto& f : fs::directory_iterator(e.path(), ec2))
            if (f.is_regular_file() && isPayload(f.path())) add(f.path(), cat, tier == "alerts" ? cat : "");
    }
    std::sort(out.begin(), out.end(), [&](const PayloadInfo& a, const PayloadInfo& b) {
        if (a.category != b.category) {
            if (a.category == topCat) return true; // the top folder's own files first
            if (b.category == topCat) return false;
            return a.category < b.category;
        }
        return ToLower(a.title) < ToLower(b.title);
    });
    return out;
}
} // namespace

int CheckLuaFiles(const std::vector<fs::path>& files, std::string& report) {
    int bad = 0;
    for (const fs::path& f : files) {
        std::error_code ec;
        std::string shown = PathToUtf8(f);
        if (!fs::is_regular_file(f, ec)) {
            report += "ERROR " + shown + ": file not found\n";
            bad++;
            continue;
        }
        std::string code = ReadFileText(f, 8 * 1024 * 1024);
        lua_State* L = luaL_newstate();
        if (!L) return bad + 1;
        int rc = luaL_loadbufferx(L, code.data(), code.size(), ("@" + PathToUtf8(f.filename())).c_str(), "t");
        if (rc == LUA_OK) {
            report += "OK " + shown + "\n";
        } else {
            const char* m = lua_tostring(L, -1);
            report += "ERROR " + shown + ": " + (m ? m : "?") + "\n";
            bad++;
        }
        lua_close(L);
    }
    return bad;
}

std::vector<PayloadInfo> ScanPayloads() { return ScanTier(PayloadDir() / "user", "user", "general", false); }
std::vector<PayloadInfo> ScanReconPayloads() { return ScanTier(PayloadDir() / "recon", "recon", "general", false); }
std::vector<PayloadInfo> ScanAlertPayloads() { return ScanTier(AlertPayloadDir(), "alerts", "every event", true); }

// ---------------------------------------------------------------- Lua API

namespace {

struct LuaCtx {
    bool alertMode = false;
    const std::atomic<bool>* cancel = nullptr;
    uint64_t deadline = 0;                       // alert payloads get a time limit
    std::function<void(const std::string&)> out;
    std::string name;
    const AlertRec* alert = nullptr;
    const ApInfo* target = nullptr;              // recon payloads
    int keyCalls = 0;                            // self-test: get_key() calls so far
    std::string dir;                             // the payload's own folder (pager.payload_dir)
};

LuaCtx* Ctx(lua_State* L) { return *static_cast<LuaCtx**>(lua_getextraspace(L)); }

bool Stopped(LuaCtx* c) {
    return G().quitting || (c->cancel && c->cancel->load()) || (c->deadline && TickMs() > c->deadline);
}

void CheckStop(lua_State* L) {
    if (Stopped(Ctx(L))) luaL_error(L, "payload stopped");
}

void Hook(lua_State* L, lua_Debug*) { CheckStop(L); }

void SleepMs(lua_State* L, int ms) {
    uint64_t end = TickMs() + (uint64_t)std::max(0, ms);
    while (TickMs() < end) {
        CheckStop(L);
        Sleep((DWORD)std::min<uint64_t>(20, end - TickMs() + 1));
    }
}

std::string JoinArgs(lua_State* L, int from) {
    std::string s;
    int n = lua_gettop(L);
    for (int i = from; i <= n; i++) {
        size_t len = 0;
        const char* t = luaL_tolstring(L, i, &len);
        if (i > from) s += "\t";
        s.append(t, len);
        lua_pop(L, 1);
    }
    return s;
}

void SetStr(lua_State* L, const char* k, const std::string& v) {
    lua_pushlstring(L, v.data(), v.size());
    lua_setfield(L, -2, k);
}
void SetInt(lua_State* L, const char* k, long long v) {
    lua_pushinteger(L, (lua_Integer)v);
    lua_setfield(L, -2, k);
}
void SetBool(lua_State* L, const char* k, bool v) {
    lua_pushboolean(L, v);
    lua_setfield(L, -2, k);
}
void SetNum(lua_State* L, const char* k, double v) {
    lua_pushnumber(L, (lua_Number)v);
    lua_setfield(L, -2, k);
}

int L_log(lua_State* L) {
    LuaCtx* c = Ctx(L);
    std::string s = JoinArgs(L, 1);
    for (const std::string& line : Split(s, '\n'))
        if (c->out) c->out(line);
    return 0;
}

int L_sleep(lua_State* L) {
    SleepMs(L, (int)luaL_checkinteger(L, 1));
    return 0;
}

int L_scan(lua_State* L) {
    LuaCtx* c = Ctx(L);
    App& g = G();
    uint64_t gen;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        gen = g.recon.gen;
    }
    RequestScan(false);
    WaitForScan(gen, 20000, c->cancel);
    CheckStop(L);
    int count;
    std::string problem;
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        count = (int)g.recon.aps.size();
        if (g.recon.problem != ReconProblem::None) problem = g.recon.problemText;
    }
    lua_pushinteger(L, count);
    if (problem.empty()) lua_pushnil(L);
    else lua_pushstring(L, problem.c_str());
    return 2;
}

void PushAp(lua_State* L, const ApInfo& a) {
    lua_createtable(L, 0, 20);
    SetStr(L, "ssid", a.ssid);
    SetStr(L, "bssid", a.bssidStr);
    SetStr(L, "vendor", a.vendor);
    SetStr(L, "vendor_long", a.vendorLong);
    SetInt(L, "channel", a.channel);
    SetInt(L, "band", a.band);
    SetInt(L, "freq", a.freqMHz);
    SetInt(L, "rssi", a.rssi);
    SetInt(L, "signal", a.quality);
    SetStr(L, "security", a.security);
    SetStr(L, "auth", a.security);
    SetStr(L, "akm", a.akm);
    SetBool(L, "hidden", a.hidden);
    SetStr(L, "phy", a.phy);
    SetBool(L, "connected", a.connected);
    SetInt(L, "stations", a.stations);
    SetInt(L, "utilization", a.utilPct);
    SetInt(L, "first_seen", a.firstSeen);
    SetInt(L, "last_seen", a.lastSeen);
    SetInt(L, "times_seen", a.timesSeen);
}

int L_get_aps(lua_State* L) {
    std::vector<ApInfo> aps;
    {
        std::lock_guard<std::mutex> lk(G().reconMx);
        aps = G().recon.aps;
    }
    lua_createtable(L, (int)aps.size(), 0);
    for (size_t i = 0; i < aps.size(); i++) {
        PushAp(L, aps[i]);
        lua_rawseti(L, -2, (lua_Integer)i + 1);
    }
    return 1;
}

int L_get_channel_stats(lua_State* L) {
    struct St { int count = 0, maxSignal = 0, bestRssi = -200; };
    std::map<int, St> stats;
    {
        std::lock_guard<std::mutex> lk(G().reconMx);
        for (const ApInfo& a : G().recon.aps) {
            if (a.channel <= 0) continue;
            St& s = stats[a.channel];
            s.count++;
            s.maxSignal = std::max(s.maxSignal, a.quality);
            s.bestRssi = std::max(s.bestRssi, a.rssi);
        }
    }
    lua_newtable(L);
    for (auto& [ch, s] : stats) {
        lua_createtable(L, 0, 3);
        SetInt(L, "count", s.count);
        SetInt(L, "max_signal", s.maxSignal);
        SetInt(L, "best_rssi", s.bestRssi);
        lua_rawseti(L, -2, ch);
    }
    return 1;
}

int L_get_frames(lua_State* L) {
    std::vector<FrameRec> frames;
    {
        std::lock_guard<std::mutex> lk(G().capMx);
        frames.assign(G().cap.recent.begin(), G().cap.recent.end());
    }
    lua_createtable(L, (int)frames.size(), 0);
    int i = 1;
    for (auto it = frames.rbegin(); it != frames.rend(); ++it) { // oldest first
        lua_createtable(L, 0, 9);
        SetInt(L, "time", it->t);
        SetStr(L, "kind", it->kind);
        SetStr(L, "type", it->kind == "PROBE" ? std::string("PROBE_REQ") : it->kind);
        SetStr(L, "mac", it->src);
        SetStr(L, "vendor", it->vendor);
        SetStr(L, "ssid", it->ssid);
        SetStr(L, "info", it->info);
        SetInt(L, "channel", it->channel);
        if (it->hasDbm) SetInt(L, "rssi", it->dbm);
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

int L_get_clients(lua_State* L) {
    std::vector<ClientRec> cl;
    {
        std::lock_guard<std::mutex> lk(G().capMx);
        for (auto& [k, v] : G().cap.clients) cl.push_back(v);
    }
    lua_createtable(L, (int)cl.size(), 0);
    for (size_t i = 0; i < cl.size(); i++) {
        lua_createtable(L, 0, 7);
        SetStr(L, "mac", cl[i].mac);
        SetStr(L, "vendor", cl[i].vendor);
        SetInt(L, "probes", (long long)cl[i].probes);
        SetInt(L, "first_seen", cl[i].first);
        SetInt(L, "last_seen", cl[i].last);
        SetInt(L, "rssi", cl[i].dbm);
        lua_createtable(L, (int)cl[i].ssids.size(), 0);
        for (size_t k = 0; k < cl[i].ssids.size(); k++) {
            lua_pushstring(L, cl[i].ssids[k].c_str());
            lua_rawseti(L, -2, (lua_Integer)k + 1);
        }
        lua_setfield(L, -2, "ssids");
        lua_rawseti(L, -2, (lua_Integer)i + 1);
    }
    return 1;
}

int L_get_capture(lua_State* L) {
    CaptureState c;
    {
        std::lock_guard<std::mutex> lk(G().capMx);
        const CaptureState& s = G().cap;
        c.npcap = s.npcap; c.running = s.running; c.rfmon = s.rfmon; c.dlt = s.dlt; c.file = s.file;
        c.packets = s.packets; c.bytes = s.bytes; c.beacons = s.beacons; c.probes = s.probes;
        c.deauths = s.deauths; c.eapol = s.eapol; c.handshakes = s.handshakes; c.arp = s.arp;
        c.ipv4 = s.ipv4; c.ipv6 = s.ipv6; c.tcp = s.tcp; c.udp = s.udp; c.dns = s.dns; c.error = s.error;
        c.devDesc = s.devDesc;
    }
    lua_createtable(L, 0, 20);
    SetBool(L, "npcap", c.npcap);
    SetBool(L, "running", c.running);
    SetBool(L, "monitor", c.rfmon);
    SetInt(L, "link_type", c.dlt);
    SetStr(L, "adapter", c.devDesc);
    SetStr(L, "file", PathToUtf8(c.file));
    SetInt(L, "packets", (long long)c.packets);
    SetInt(L, "bytes", (long long)c.bytes);
    SetInt(L, "beacons", (long long)c.beacons);
    SetInt(L, "probes", (long long)c.probes);
    SetInt(L, "deauths", (long long)c.deauths);
    SetInt(L, "eapol", (long long)c.eapol);
    SetInt(L, "handshakes", (long long)c.handshakes);
    SetInt(L, "arp", (long long)c.arp);
    SetInt(L, "ipv4", (long long)c.ipv4);
    SetInt(L, "ipv6", (long long)c.ipv6);
    SetInt(L, "tcp", (long long)c.tcp);
    SetInt(L, "udp", (long long)c.udp);
    SetInt(L, "dns", (long long)c.dns);
    SetStr(L, "error", c.error);
    return 1;
}

int L_get_arp_table(lua_State* L) {
    std::vector<ArpEntry> arp = GetArpTable();
    lua_createtable(L, (int)arp.size(), 0);
    for (size_t i = 0; i < arp.size(); i++) {
        lua_createtable(L, 0, 4);
        SetStr(L, "ip", arp[i].ip);
        SetStr(L, "mac", arp[i].mac);
        SetStr(L, "vendor", arp[i].vendor);
        SetStr(L, "type", arp[i].type);
        lua_rawseti(L, -2, (lua_Integer)i + 1);
    }
    return 1;
}

int L_get_local_ip(lua_State* L) {
    std::vector<LocalIp> ips = GetLocalIps();
    lua_createtable(L, (int)ips.size(), 0);
    for (size_t i = 0; i < ips.size(); i++) {
        lua_createtable(L, 0, 4);
        SetStr(L, "adapter", ips[i].adapter);
        SetStr(L, "ip", ips[i].ip);
        SetStr(L, "gateway", ips[i].gateway);
        SetBool(L, "wifi", ips[i].wifi);
        lua_rawseti(L, -2, (lua_Integer)i + 1);
    }
    return 1;
}

int L_vendor(lua_State* L) {
    Vendor v;
    uint8_t m[6];
    if (ParseMac(luaL_checkstring(L, 1), m)) v = OuiDb::I().Find(m);
    else v = {"Unknown", "Unknown vendor"};
    lua_pushstring(L, v.shortName.c_str());
    lua_pushstring(L, v.longName.c_str());
    return 2;
}

// A colour from Lua at stack index idx: a name ("red", "white", "off" ...) or
// r, g, b numbers 0-255. Returns 0xRRGGBB.
uint32_t CheckRgb(lua_State* L, int idx) {
    if (lua_type(L, idx) == LUA_TSTRING) {
        static const std::map<std::string, uint32_t> kNamed = {
            {"off", 0}, {"black", 0}, {"red", 0xFF2020}, {"green", 0x20FF40}, {"blue", 0x2060FF},
            {"cyan", 0x10E0FF}, {"magenta", 0xFF30C0}, {"yellow", 0xFFD020}, {"amber", 0xFFA020},
            {"white", 0xFFFFFF}, {"purple", 0xA040FF}, {"orange", 0xFF7010}};
        auto it = kNamed.find(ToLower(lua_tostring(L, idx)));
        if (it == kNamed.end()) luaL_error(L, "unknown colour '%s'", lua_tostring(L, idx));
        return it->second;
    }
    auto part = [&](int i) { return (uint32_t)std::clamp((int)std::lround(luaL_checknumber(L, i)), 0, 255); };
    return (part(idx) << 16) | (part(idx + 1) << 8) | part(idx + 2);
}

int L_led(lua_State* L) {
    App& g = G();
    uint32_t rgb = CheckRgb(L, 1);
    g.usrLedRgb = rgb;
    g.usrLedOn = rgb != 0;
    return 0;
}

// pager.fill(r, g, b) or pager.fill("white"): the run screen turns one solid colour
// (a flashlight, a strobe, a colour test); pager.draw() text shows on top of it.
// pager.fill() or pager.fill("off") goes back.
int L_fill(lua_State* L) {
    if (Ctx(L)->alertMode) return 0; // alert payloads have no screen
    bool on = !lua_isnoneornil(L, 1);
    uint32_t rgb = on ? CheckRgb(L, 1) : 0;
    if (on && lua_type(L, 1) == LUA_TSTRING && ToLower(lua_tostring(L, 1)) == "off") on = false;
    App& g = G();
    std::lock_guard<std::mutex> lk(g.runMx);
    g.run.fillOn = on;
    g.run.fillRgb = rgb;
    g.run.gen++;
    return 0;
}

// pager.ping(host [, timeout_ms]): one ICMP echo (like "ping -n 1"). Returns the
// round trip in ms and the address, or nil and why ("timed out", "host not found").
int L_ping(lua_State* L) {
    LuaCtx* c = Ctx(L);
    std::string host = Trim(luaL_checkstring(L, 1));
    int timeout = (int)std::clamp<lua_Integer>(luaL_optinteger(L, 2, 1000), 100, 10000);
    if (c->deadline) timeout = (int)std::clamp<int64_t>((int64_t)c->deadline - (int64_t)TickMs(), 100, timeout);
    std::string ip, err;
    int ms = PingOnce(host, timeout, ip, err);
    CheckStop(L);
    if (ms < 0) {
        lua_pushnil(L);
        lua_pushstring(L, err.c_str());
        return 2;
    }
    lua_pushinteger(L, ms);
    lua_pushstring(L, ip.c_str());
    return 2;
}

// pager.resolve(host): DNS lookup. Returns the IPv4 address and the time it took in
// ms, or nil and why.
int L_resolve(lua_State* L) {
    std::string host = Trim(luaL_checkstring(L, 1)), ip, err;
    uint64_t t0 = TickMs();
    bool ok = ResolveIPv4(host, ip, nullptr, err);
    CheckStop(L);
    if (!ok) {
        lua_pushnil(L);
        lua_pushstring(L, err.c_str());
        return 2;
    }
    lua_pushstring(L, ip.c_str());
    lua_pushinteger(L, (lua_Integer)(TickMs() - t0));
    return 2;
}

// A Windows command line run through cmd.exe with no window (pager.run, os.execute,
// io.popen). stdout and stderr are collected; B or an alert's time limit stops it.
struct HiddenRun {
    bool started = false, timedOut = false;
    int code = 0;
    std::string out, err;
};

HiddenRun RunHidden(LuaCtx* c, const std::string& command, int timeoutMs) {
    HiddenRun r;
    std::wstring cmd = L"cmd.exe /d /s /c \"" + Widen(command) + L"\"";
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        r.err = "could not create a pipe";
        return r;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = si.hStdError = wr;
    si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
    lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job) SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim));
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    std::wstring dir = AppDir().wstring();
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                             nullptr, dir.c_str(), &si, &pi);
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) {
        r.err = "could not start cmd.exe: " + WinErrorText(GetLastError());
        CloseHandle(rd);
        if (job) CloseHandle(job);
        return r;
    }
    r.started = true;
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    uint64_t end = TickMs() + (uint64_t)std::max(100, timeoutMs);
    std::string raw;
    bool killed = false;
    for (;;) {
        DWORD avail = 0;
        bool pipeOk = PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) != 0;
        if (pipeOk && avail > 0) {
            char b[4096];
            DWORD got = 0;
            if (ReadFile(rd, b, std::min<DWORD>(avail, sizeof(b)), &got, nullptr) && got) {
                if (raw.size() < 4 * 1024 * 1024) raw.append(b, got);
                continue;
            }
        }
        if (!pipeOk) break; // the command (and anything it started) is done
        bool stop = Stopped(c);
        if (!killed && (stop || TickMs() > end)) {
            killed = true;
            r.timedOut = !stop;
            if (job) TerminateJobObject(job, 1);
            else TerminateProcess(pi.hProcess, 1);
        }
        Sleep(15);
    }
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (job) CloseHandle(job);
    r.code = (int)code;
    r.out = FromCodePage(raw, CP_OEMCP);
    r.out.erase(std::remove(r.out.begin(), r.out.end(), '\r'), r.out.end());
    if (r.timedOut) r.err = "timed out";
    return r;
}

// pager.run(command [, timeout_ms]): runs a Windows command line with no window.
// Returns what it printed and its exit code, or the output, nil and why.
int L_run(lua_State* L) {
    LuaCtx* c = Ctx(L);
    std::string cmd = luaL_checkstring(L, 1);
    int timeout = (int)std::clamp<lua_Integer>(luaL_optinteger(L, 2, 60000), 100, 600000);
    HiddenRun r = RunHidden(c, cmd, timeout);
    CheckStop(L);
    lua_pushlstring(L, r.out.data(), r.out.size());
    if (!r.started || r.timedOut) {
        lua_pushnil(L);
        lua_pushstring(L, r.err.c_str());
        return 3;
    }
    lua_pushinteger(L, r.code);
    return 2;
}

// os.execute(command) without the black console window that Lua's own one opens
// from a windowed program. What the command prints goes to the payload log.
// Returns like Lua's: true or nil, "exit", exit code.
int L_os_execute(lua_State* L) {
    if (lua_isnoneornil(L, 1)) { // "is there a shell?"
        lua_pushboolean(L, 1);
        return 1;
    }
    LuaCtx* c = Ctx(L);
    HiddenRun r = RunHidden(c, luaL_checkstring(L, 1), 600000);
    CheckStop(L);
    if (c->out) {
        for (const std::string& line : Split(r.out, '\n'))
            if (!Trim(line).empty()) c->out(line);
        if (!r.started || r.timedOut) c->out("[os.execute] " + r.err);
    }
    bool good = r.started && !r.timedOut && r.code == 0;
    if (good) lua_pushboolean(L, 1);
    else lua_pushnil(L);
    lua_pushstring(L, "exit");
    lua_pushinteger(L, good ? 0 : (r.started && !r.timedOut ? r.code : 1));
    return 3;
}

int L_led_off(lua_State*) {
    G().usrLedOn = false;
    return 0;
}

int L_beep(lua_State* L) {
    int f = std::clamp((int)luaL_checkinteger(L, 1), 37, 20000);
    int ms = std::clamp((int)luaL_optinteger(L, 2, 100), 10, 5000);
    PlayNotes({{f, ms}}, true, Ctx(L)->cancel);
    CheckStop(L);
    return 0;
}

int L_ringtone(lua_State* L) {
    std::vector<Note> n;
    std::string err;
    if (!LoadTune(luaL_checkstring(L, 1), n, &err)) return luaL_error(L, "ringtone: %s", err.c_str());
    PlayNotes(n, true, Ctx(L)->cancel);
    CheckStop(L);
    return 0;
}

int L_vibrate(lua_State* L) {
    std::vector<Note> n;
    if (lua_type(L, 1) == LUA_TNUMBER || lua_isnoneornil(L, 1)) {
        n = {{1, (int)std::clamp<lua_Integer>(luaL_optinteger(L, 1, 400), 20, 5000)}};
    } else {
        std::string err;
        if (!LoadTune(luaL_checkstring(L, 1), n, &err)) return luaL_error(L, "vibrate: %s", err.c_str());
    }
    if (G().Cfg().vibrateOn) Vibrate(n);
    SleepMs(L, NotesDurationMs(n));
    return 0;
}

int L_alert(lua_State* L) {
    LuaCtx* c = Ctx(L);
    std::string text = luaL_checkstring(L, 1);
    std::string title = luaL_optstring(L, 2, "ALERT");
    if (c->alertMode) {
        auto d = std::make_shared<Dialog>();
        d->kind = DlgKind::FullAlert;
        d->title = ToUpper(title);
        d->text = text;
        d->yes = "VIEW";
        d->no = "DISMISS";
        if (!G().headless) PushDialog(d);
        if (c->out) c->out("[alert] " + text);
        return 0;
    }
    Dialog d;
    d.kind = DlgKind::Message;
    d.title = title;
    d.text = text;
    AskAndWait(d, c->cancel);
    CheckStop(L);
    return 0;
}

bool InteractiveAllowed(lua_State* L, const char* fn) {
    LuaCtx* c = Ctx(L);
    if (!c->alertMode) return true;
    if (c->out) c->out(std::string("[") + fn + " skipped: alert payloads can't ask questions]");
    return false;
}

int L_confirm(lua_State* L) {
    if (!InteractiveAllowed(L, "confirm")) { lua_pushnil(L); return 1; }
    Dialog d;
    d.kind = DlgKind::Confirm;
    d.text = luaL_checkstring(L, 1);
    d.title = luaL_optstring(L, 2, "CONFIRM");
    d.yes = "YES";
    d.no = "NO";
    auto w = AskAndWait(d, Ctx(L)->cancel);
    CheckStop(L);
    lua_pushboolean(L, w->done && w->ok);
    return 1;
}

// pager.prompt(message): shows the message and waits for A (DuckyScript PROMPT).
// pager.prompt(question, default [, title]): text box, returns the text or nil (older payloads).
int L_prompt(lua_State* L) {
    if (lua_gettop(L) < 2) {
        if (!InteractiveAllowed(L, "prompt")) { lua_pushboolean(L, 0); return 1; }
        Dialog d;
        d.kind = DlgKind::Message;
        d.title = "PAYLOAD";
        d.text = luaL_checkstring(L, 1);
        auto w = AskAndWait(d, Ctx(L)->cancel);
        CheckStop(L);
        lua_pushboolean(L, w->done);
        return 1;
    }
    if (!InteractiveAllowed(L, "prompt")) { lua_pushnil(L); return 1; }
    Dialog d;
    d.kind = DlgKind::Prompt;
    d.text = luaL_checkstring(L, 1);
    d.input = luaL_optstring(L, 2, "");
    d.title = luaL_optstring(L, 3, "INPUT");
    auto w = AskAndWait(d, Ctx(L)->cancel);
    CheckStop(L);
    if (w->done && w->ok) lua_pushstring(L, w->input.c_str());
    else lua_pushnil(L);
    return 1;
}

// pager.text_picker(title [, default]): text box; returns the text, or "" when cancelled.
int L_text_picker(lua_State* L) {
    if (!InteractiveAllowed(L, "text_picker")) { lua_pushstring(L, ""); return 1; }
    Dialog d;
    d.kind = DlgKind::Prompt;
    d.text = luaL_optstring(L, 1, "Enter text");
    d.input = luaL_optstring(L, 2, "");
    d.title = "TEXT";
    auto w = AskAndWait(d, Ctx(L)->cancel);
    CheckStop(L);
    lua_pushstring(L, w->done && w->ok ? w->input.c_str() : "");
    return 1;
}

int L_pick(lua_State* L) {
    if (!InteractiveAllowed(L, "pick")) { lua_pushnil(L); return 1; }
    Dialog d;
    d.kind = DlgKind::Picker;
    d.title = luaL_checkstring(L, 1);
    luaL_checktype(L, 2, LUA_TTABLE);
    lua_Integer n = luaL_len(L, 2);
    for (lua_Integer i = 1; i <= n && i <= 500; i++) {
        lua_geti(L, 2, i);
        size_t len = 0;
        const char* s = luaL_tolstring(L, -1, &len);
        d.items.emplace_back(s, len);
        lua_pop(L, 2);
    }
    if (d.items.empty()) { lua_pushnil(L); return 1; }
    auto w = AskAndWait(d, Ctx(L)->cancel);
    CheckStop(L);
    if (w->done && w->ok && w->sel >= 0 && w->sel < (int)d.items.size()) {
        lua_pushstring(L, d.items[w->sel].c_str());
        lua_pushinteger(L, w->sel + 1);
        return 2;
    }
    lua_pushnil(L);
    return 1;
}

int L_spinner(lua_State* L) {
    App& g = G();
    std::lock_guard<std::mutex> lk(g.fxMx);
    g.spinOn = true;
    g.spinText = luaL_optstring(L, 1, "WORKING");
    return 0;
}

int L_spinner_stop(lua_State*) {
    App& g = G();
    std::lock_guard<std::mutex> lk(g.fxMx);
    g.spinOn = false;
    return 0;
}

int L_status(lua_State* L) {
    G().SetStatus(ToUpper(JoinArgs(L, 1)));
    return 0;
}

int L_loot_dir(lua_State* L) {
    LuaCtx* c = Ctx(L);
    fs::path d = LootDir() / (c->alertMode ? "alerts" : "payloads");
    std::error_code ec;
    fs::create_directories(d, ec);
    lua_pushstring(L, PathToUtf8(d).c_str());
    return 1;
}

int L_save_loot(lua_State* L) {
    LuaCtx* c = Ctx(L);
    std::string name = luaL_checkstring(L, 1);
    size_t len = 0;
    const char* text = luaL_checklstring(L, 2, &len);
    for (char& ch : name)
        if (strchr("\\/:*?\"<>|", ch)) ch = '_';
    if (name.empty()) name = "loot.txt";
    fs::path p = LootDir() / (c->alertMode ? "alerts" : "payloads") / Utf8ToPath(name);
    bool append = lua_toboolean(L, 3);
    bool ok = append ? AppendFileText(p, std::string(text, len)) : WriteFileText(p, std::string(text, len));
    if (!ok) return luaL_error(L, "could not write %s", name.c_str());
    lua_pushstring(L, PathToUtf8(p).c_str());
    return 1;
}

// pager.get_gps([timeout_ms]): where this PC is, from the Windows location
// service (a GPS receiver if there is one, else Wi-Fi/IP). Always a table;
// .valid says whether .lat/.lon are real, .error says why not.
int L_get_gps(lua_State* L) {
    LuaCtx* c = Ctx(L);
    int timeout = (int)std::clamp<lua_Integer>(luaL_optinteger(L, 1, 10000), 1000, 60000);
    if (c->deadline) timeout = (int)std::clamp<int64_t>((int64_t)c->deadline - (int64_t)TickMs(), 1000, timeout);
    GpsFix f = GetLocation(timeout, c->cancel);
    CheckStop(L);
    lua_createtable(L, 0, 14);
    SetBool(L, "valid", f.valid);
    SetNum(L, "lat", f.lat);
    SetNum(L, "lon", f.lon);
    SetNum(L, "latitude", f.lat);
    SetNum(L, "longitude", f.lon);
    SetNum(L, "alt", f.alt);
    SetNum(L, "altitude", f.alt);
    SetBool(L, "has_alt", f.hasAlt);
    SetNum(L, "accuracy", f.accuracy);
    SetNum(L, "alt_accuracy", f.altAccuracy);
    SetInt(L, "time", f.time);
    SetStr(L, "source", f.source);
    SetStr(L, "error", f.error);
    return 1;
}

// pager.draw(text): shows text (lines split by \n) on the run screen in place
// of the log - for games and live displays. # is drawn dim, * amber, @ bright.
// pager.draw() or pager.draw("") goes back to the log.
int L_draw(lua_State* L) {
    if (Ctx(L)->alertMode) return 0; // alert payloads have no screen
    size_t len = 0;
    const char* s = luaL_optlstring(L, 1, "", &len);
    App& g = G();
    std::lock_guard<std::mutex> lk(g.runMx);
    g.run.canvas.assign(s, std::min<size_t>(len, 16384));
    g.run.gen++;
    return 0;
}

// pager.get_key([wait_ms]): the next pager button pressed on the run screen:
// "UP" "DOWN" "LEFT" "RIGHT" "A" "B", or "" when none (after waiting up to
// wait_ms, default 0). While a payload keeps asking (at least once a second)
// the buttons go to it; pressing B twice quickly still offers to stop it.
int L_get_key(lua_State* L) {
    LuaCtx* c = Ctx(L);
    int wait = (int)std::clamp<lua_Integer>(luaL_optinteger(L, 1, 0), 0, 600000);
    App& g = G();
    if (c->alertMode) { lua_pushstring(L, ""); return 1; }
    if (g.headless) { // self-test: nobody is there, so after a few tries "B" ends games
        lua_pushstring(L, ++c->keyCalls > 20 ? "B" : "");
        return 1;
    }
    uint64_t end = TickMs() + (uint64_t)wait;
    std::string key;
    for (;;) {
        {
            std::lock_guard<std::mutex> lk(g.runMx);
            g.run.keyPollAt = TickMs();
            if (!g.run.keys.empty()) {
                key = g.run.keys.front();
                g.run.keys.pop_front();
            }
        }
        if (!key.empty() || TickMs() >= end) break;
        CheckStop(L);
        Sleep(10);
    }
    CheckStop(L);
    lua_pushstring(L, key.c_str());
    return 1;
}

int L_cancelled(lua_State* L) {
    lua_pushboolean(L, Stopped(Ctx(L)));
    return 1;
}

int L_no_exit(lua_State* L) { return luaL_error(L, "os.exit is turned off in WinPager payloads"); }

int MsgHandler(lua_State* L) {
    const char* msg = lua_tostring(L, 1);
    if (!msg) msg = luaL_tolstring(L, 1, nullptr);
    luaL_traceback(L, L, msg, 1);
    return 1;
}

const char* kAliases =
    "LOG=pager.log ALERT=pager.alert CONFIRMATION_DIALOG=pager.confirm PROMPT=pager.prompt "
    "LIST_PICKER=pager.pick RINGTONE=pager.ringtone VIBRATE=pager.vibrate LED=pager.led "
    "SPINNER=pager.spinner SPINNER_STOP=pager.spinner_stop SLEEP=pager.sleep TEXT_PICKER=pager.text_picker\n"
    "print=pager.log\n"
    // io.popen without a console window: runs the command to the end with pager.run,
    // then reads its output like a file (read "a"/"l"/"L"/"n"/count, lines, close).
    "do local run = pager.run local F = {} F.__index = F\n"
    "function F:read(...)\n"
    "  local fs = table.pack(...) if fs.n == 0 then fs = {'l', n = 1} end\n"
    "  local res = {}\n"
    "  for i = 1, fs.n do\n"
    "    local f, v = fs[i]\n"
    "    if type(f) == 'string' then f = f:gsub('^%*', ''):sub(1, 1) end\n"
    "    local d, p = self.data, self.pos\n"
    "    if f == 'a' then v = d:sub(p) self.pos = #d + 1\n"
    "    elseif p > #d then v = nil\n"
    "    elseif f == 'l' or f == 'L' then\n"
    "      local e = d:find('\\n', p, true) or #d\n"
    "      v = d:sub(p, e) self.pos = e + 1\n"
    "      if f == 'l' then v = v:gsub('\\n$', '') end\n"
    "    elseif f == 'n' then\n"
    "      local s, e = d:find('^%s*[-+]?%d*%.?%d+[eE]?[-+]?%d*', p)\n"
    "      if s then v = tonumber(d:sub(s, e)) self.pos = e + 1 end\n"
    "    elseif type(f) == 'number' then v = d:sub(p, p + f - 1) self.pos = p + f\n"
    "    else error(\"bad read format '\" .. tostring(f) .. \"'\", 2) end\n"
    "    res[i] = v\n"
    "    if v == nil then return table.unpack(res, 1, i) end\n"
    "  end\n"
    "  return table.unpack(res, 1, fs.n)\n"
    "end\n"
    "function F:lines(f) return function() return self:read(f or 'l') end end\n"
    "function F:close() if self.code == 0 then return true, 'exit', 0 end return nil, 'exit', self.code or 1 end\n"
    "function F:write() return nil, 'io.popen output is read-only in WinPager' end\n"
    "function F:setvbuf() return true end function F:flush() return self end\n"
    "io.popen = function(cmd, mode)\n"
    "  if mode ~= nil and not tostring(mode):find('^r') then error('io.popen: only reading is supported here (use pager.run)', 2) end\n"
    "  local out, code = run(cmd, 600000)\n"
    "  return setmetatable({data = out or '', pos = 1, code = code}, F)\n"
    "end end\n";

// Runs one Lua chunk. Returns true on success; error text goes to ctx.out.
bool RunLua(LuaCtx& ctx, const std::string& code, const std::string& chunkName) {
    lua_State* L = luaL_newstate();
    if (!L) {
        if (ctx.out) ctx.out("[error] out of memory");
        return false;
    }
    *static_cast<LuaCtx**>(lua_getextraspace(L)) = &ctx;
    bool ok = false;
    try {
        luaL_openlibs(L);
        static const luaL_Reg kFns[] = {
            {"log", L_log}, {"sleep", L_sleep}, {"scan", L_scan}, {"get_aps", L_get_aps},
            {"get_channel_stats", L_get_channel_stats}, {"get_frames", L_get_frames}, {"get_clients", L_get_clients},
            {"get_capture", L_get_capture}, {"get_arp_table", L_get_arp_table}, {"get_local_ip", L_get_local_ip},
            {"vendor", L_vendor}, {"led", L_led}, {"set_led", L_led}, {"led_off", L_led_off}, {"beep", L_beep},
            {"ringtone", L_ringtone}, {"vibrate", L_vibrate}, {"alert", L_alert}, {"confirm", L_confirm},
            {"prompt", L_prompt}, {"text_picker", L_text_picker}, {"pick", L_pick}, {"spinner", L_spinner}, {"spinner_stop", L_spinner_stop},
            {"status", L_status}, {"loot_dir", L_loot_dir}, {"save_loot", L_save_loot}, {"cancelled", L_cancelled},
            {"get_gps", L_get_gps}, {"draw", L_draw}, {"get_key", L_get_key}, {"fill", L_fill},
            {"ping", L_ping}, {"resolve", L_resolve}, {"run", L_run},
            {nullptr, nullptr}};
        luaL_newlib(L, kFns);
        SetStr(L, "version", kAppVersion);
        SetStr(L, "home", PathToUtf8(AppDir()));
        SetStr(L, "payload_dir", ctx.dir);
        lua_setglobal(L, "pager");
        lua_getglobal(L, "os");
        lua_pushcfunction(L, L_no_exit);
        lua_setfield(L, -2, "exit");
        lua_pushcfunction(L, L_os_execute); // hidden, no console window
        lua_setfield(L, -2, "execute");
        lua_pop(L, 1);
        if (ctx.alert) {
            lua_createtable(L, 0, (int)ctx.alert->vars.size() + 4);
            SetStr(L, "event", ctx.alert->event);
            SetStr(L, "title", ctx.alert->title);
            SetStr(L, "summary", ctx.alert->summary);
            SetStr(L, "detail", ctx.alert->detail);
            SetInt(L, "time", ctx.alert->t);
            for (auto& [k, v] : ctx.alert->vars) SetStr(L, k.c_str(), v);
            lua_setglobal(L, "alert");
            lua_pushstring(L, ctx.alert->event.c_str());
            lua_setglobal(L, "_ALERT");
        }
        auto setGlobalStr = [&](const char* k, const std::string& v) {
            lua_pushlstring(L, v.data(), v.size());
            lua_setglobal(L, k);
        };
        auto setGlobalInt = [&](const char* k, long long v) {
            lua_pushinteger(L, (lua_Integer)v);
            lua_setglobal(L, k);
        };
        if (ctx.alert) { // ALERT_EVENT is upper case: "OPEN_AP"
            setGlobalStr("ALERT_EVENT", ToUpper(ctx.alert->event));
            setGlobalStr("ALERT_TITLE", ctx.alert->title);
            setGlobalStr("ALERT_SUMMARY", ctx.alert->summary);
            setGlobalStr("ALERT_DETAIL", ctx.alert->detail);
        }
        if (ctx.target) { // recon payload: the access point it was aimed at
            const ApInfo& t = *ctx.target;
            PushAp(L, t);
            lua_setglobal(L, "target");
            setGlobalStr("TARGET_SSID", t.ssid);
            setGlobalStr("TARGET_BSSID", t.bssidStr);
            setGlobalStr("TARGET_MAC", t.bssidStr);
            setGlobalStr("TARGET_VENDOR", t.vendor);
            setGlobalInt("TARGET_CHANNEL", t.channel);
            setGlobalInt("TARGET_FREQ", t.freqMHz);
            setGlobalInt("TARGET_RSSI", t.rssi);
            setGlobalStr("TARGET_AUTH", t.security);
            setGlobalStr("TARGET_ENCRYPTION", t.security);
        }
        if (luaL_dostring(L, kAliases) != LUA_OK) { // a bug in the prelude: say so instead of failing quietly
            const char* m = lua_tostring(L, -1);
            G().Log(std::string("lua prelude: ") + (m ? m : "?"));
            lua_pop(L, 1);
        }
        lua_sethook(L, Hook, LUA_MASKCOUNT, 2000);

        lua_pushcfunction(L, MsgHandler);
        int handler = lua_gettop(L);
        int rc = luaL_loadbufferx(L, code.data(), code.size(), ("@" + chunkName).c_str(), "t");
        if (rc == LUA_OK) rc = lua_pcall(L, 0, 0, handler);
        if (rc == LUA_OK) {
            ok = true;
        } else {
            const char* m = lua_tostring(L, -1);
            std::string msg = m ? m : "unknown Lua error";
            bool stopped = msg.find("payload stopped") != std::string::npos;
            if (ctx.out) {
                if (stopped) ctx.out("[stopped]");
                else
                    for (const std::string& line : Split(msg, '\n')) ctx.out("[lua error] " + Trim(line));
            }
        }
    } catch (const std::exception& e) {
        if (ctx.out) ctx.out(std::string("[error] ") + e.what());
    }
    lua_close(L);
    return ok;
}

// ------------------------------------------------------- external scripts

int RunExternal(const PayloadInfo& p, const fs::path& lootFile, const std::atomic<bool>& cancel,
                const std::function<void(const std::string&)>& out, const ApInfo* target) {
    std::wstring path = p.path.wstring();
    std::wstring cmd;
    if (p.kind == "ps1") {
        wchar_t sys[MAX_PATH];
        GetSystemDirectoryW(sys, MAX_PATH);
        cmd = L"\"" + std::wstring(sys) + L"\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile "
              L"-NonInteractive -ExecutionPolicy Bypass -File \"" + path + L"\"";
    } else {
        cmd = L"cmd.exe /d /s /c \"\"" + path + L"\"\"";
    }
    // Environment block: ours plus WINPAGER_* variables.
    std::vector<std::wstring> env;
    if (wchar_t* block = GetEnvironmentStringsW()) {
        for (wchar_t* e = block; *e; e += wcslen(e) + 1) {
            std::wstring v = e;
            if (_wcsnicmp(v.c_str(), L"WINPAGER_", 9) != 0 && _wcsnicmp(v.c_str(), L"TARGET_", 7) != 0) env.push_back(v);
        }
        FreeEnvironmentStringsW(block);
    }
    env.push_back(L"WINPAGER_HOME=" + AppDir().wstring());
    env.push_back(L"WINPAGER_LOOT=" + lootFile.parent_path().wstring());
    env.push_back(L"WINPAGER_LOOT_FILE=" + lootFile.wstring());
    env.push_back(L"WINPAGER_PAYLOAD=" + path);
    if (target) { // recon payloads: $env:TARGET_BSSID (PowerShell) or %TARGET_BSSID% (batch)
        auto both = [&](const wchar_t* k, const std::string& v) {
            env.push_back(std::wstring(L"TARGET_") + k + L"=" + Widen(v));
            env.push_back(std::wstring(L"WINPAGER_TARGET_") + k + L"=" + Widen(v));
        };
        both(L"SSID", target->ssid);
        both(L"BSSID", target->bssidStr);
        both(L"VENDOR", target->vendor);
        both(L"CHANNEL", std::to_string(target->channel));
        both(L"FREQ", std::to_string(target->freqMHz));
        both(L"RSSI", std::to_string(target->rssi));
        both(L"AUTH", target->security);
    }
    std::sort(env.begin(), env.end(), [](const std::wstring& a, const std::wstring& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });
    std::vector<wchar_t> envBlock;
    for (auto& v : env) {
        envBlock.insert(envBlock.end(), v.begin(), v.end());
        envBlock.push_back(0);
    }
    envBlock.push_back(0);

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        out("[error] could not create pipe");
        return -1;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = si.hStdError = wr;
    si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
    lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job) SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim));
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(0);
    std::wstring dir = p.path.parent_path().wstring();
    BOOL ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, envBlock.data(),
                             dir.c_str(), &si, &pi);
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) {
        out("[error] could not start: " + WinErrorText(GetLastError()));
        CloseHandle(rd);
        if (job) CloseHandle(job);
        return -1;
    }
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    std::string pending;
    auto flushLines = [&](bool all) {
        size_t nl;
        while ((nl = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, nl);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            out(FromCodePage(line, CP_OEMCP));
            pending.erase(0, nl + 1);
        }
        if (all && !pending.empty()) {
            out(FromCodePage(pending, CP_OEMCP));
            pending.clear();
        }
    };
    bool killed = false;
    while (true) {
        DWORD avail = 0;
        bool pipeOk = PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) != 0;
        if (pipeOk && avail > 0) {
            char buf[4096];
            DWORD got = 0;
            if (ReadFile(rd, buf, std::min<DWORD>(avail, sizeof(buf)), &got, nullptr) && got) {
                pending.append(buf, got);
                flushLines(false);
                continue;
            }
        }
        if (!pipeOk) break; // writer closed: process (and children) done
        if ((cancel || G().quitting) && !killed) {
            killed = true;
            if (job) TerminateJobObject(job, 1);
            else TerminateProcess(pi.hProcess, 1);
            out("[stopped]");
        }
        Sleep(30);
    }
    flushLines(true);
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (job) CloseHandle(job);
    return killed ? -2 : (int)code;
}

void RunMain(PayloadInfo info, std::shared_ptr<ApInfo> target, std::shared_ptr<AlertRec> alert) {
    App& g = G();
    fs::path lootFile = LootDir() / "payloads" / Utf8ToPath(PathToUtf8(info.path.stem()) + "_" + NowStamp() + ".txt");
    std::error_code ec;
    fs::create_directories(lootFile.parent_path(), ec);
    std::ofstream loot(lootFile, std::ios::binary);
    auto out = [&](const std::string& line) {
        if (loot) {
            loot << line << "\r\n";
            loot.flush();
        }
        std::lock_guard<std::mutex> lk(g.runMx);
        g.run.lines.push_back(line);
        if (g.run.lines.size() > 4000) g.run.lines.erase(g.run.lines.begin(), g.run.lines.begin() + 500);
        g.run.gen++;
    };
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        g.run.loot = lootFile;
    }
    if (loot) loot << "# " << info.title << "  (" << info.file << ")  " << DateTimeText(UnixNow()) << "\r\n";
    if (loot && target) loot << "# target: " << target->ssid << "  " << target->bssidStr << "  ch" << target->channel << "\r\n";
    if (loot && alert) loot << "# test alert: " << ToUpper(alert->event) << "\r\n";
    g.Log("payload start: " + info.file);
    bool ok;
    int exitCode = 0;
    if (info.kind == "lua") {
        LuaCtx ctx;
        ctx.cancel = &g.runCancel;
        ctx.out = out;
        ctx.name = info.file;
        ctx.dir = PathToUtf8(info.path.parent_path());
        ctx.target = target.get();
        ctx.alert = alert.get();
        ctx.alertMode = alert != nullptr; // a test run behaves like the real alert run
        std::string code = ReadFileText(info.path, 8 * 1024 * 1024);
        ok = RunLua(ctx, code, info.file);
    } else {
        exitCode = RunExternal(info, lootFile, g.runCancel, out, target.get());
        ok = exitCode == 0;
        if (exitCode > 0) out(Fmt("[exit code %d]", exitCode));
    }
    bool stopped = g.runCancel.load();
    {
        std::lock_guard<std::mutex> fl(g.fxMx);
        g.spinOn = false;
    }
    g.usrLedOn = false;
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        g.run.running = false;
        g.run.canvas.clear(); // back to the log
        g.run.fillOn = false;
        g.run.keys.clear();
        g.run.keyPollAt = 0;
        g.run.failed = !ok && !stopped;
        g.run.stopped = stopped;
        g.run.exitCode = exitCode;
        g.run.ended = UnixNow();
        g.run.gen++;
    }
    loot.close();
    g.Log(Fmt("payload end: %s ok=%d stopped=%d", info.file.c_str(), ok ? 1 : 0, stopped ? 1 : 0));
    if (!g.quitting) {
        PlaySfx(ok ? Sfx::PayloadDone : stopped ? Sfx::Back : Sfx::Error);
        g.SetStatus(ok ? "PAYLOAD DONE - LOOT SAVED" : stopped ? "PAYLOAD STOPPED" : "PAYLOAD ERROR");
    }
}

} // namespace

bool StartPayload(const PayloadInfo& info, const ApInfo* target, const AlertRec* testAlert) {
    App& g = G();
    auto tgt = target ? std::make_shared<ApInfo>(*target) : nullptr;
    auto al = testAlert ? std::make_shared<AlertRec>(*testAlert) : nullptr;
    {
        std::lock_guard<std::mutex> lk(g.runMx);
        if (g.run.running) return false;
        g.run = RunState();
        g.run.active = true;
        g.run.running = true;
        g.run.info = info;
        g.run.started = UnixNow();
        g.run.gen = 1;
        if (tgt) g.run.note = "TARGET: " + (tgt->hidden || tgt->ssid.empty() ? tgt->bssidStr : tgt->ssid);
        if (al) g.run.note = "TEST: " + ToUpper(al->event);
    }
    if (g.runThread.joinable()) g.runThread.join();
    g.runCancel = false;
    g.runThread = std::thread(RunMain, info, tgt, al);
    return true;
}

void StopPayload() { G().runCancel = true; }

int RunAlertPayloads(const AlertRec& a) {
    App& g = G();
    std::vector<fs::path> files;
    for (const fs::path& dir : {AlertPayloadDir() / Utf8ToPath(a.event), AlertPayloadDir()}) {
        std::vector<fs::path> here; // payloads\alerts\<event>\*.lua first, then payloads\alerts\*.lua (every event)
        std::error_code ec;
        for (auto& e : fs::directory_iterator(dir, ec))
            if (e.is_regular_file() && EndsWithI(PathToUtf8(e.path().filename()), ".lua")) here.push_back(e.path());
        std::sort(here.begin(), here.end());
        files.insert(files.end(), here.begin(), here.end());
    }
    fs::path log = LootDir() / "alerts" / Utf8ToPath(a.event + ".log");
    int ran = 0;
    for (const fs::path& f : files) {
        if (g.quitting) break;
        std::string name = PathToUtf8(f.filename());
        LuaCtx ctx;
        ctx.alertMode = true;
        ctx.alert = &a;
        ctx.cancel = &g.quitting;
        ctx.deadline = TickMs() + 30000;
        ctx.name = name;
        ctx.dir = PathToUtf8(f.parent_path());
        ctx.out = [&](const std::string& line) { AppendFileText(log, TimeOfDay(UnixNow()) + " [" + name + "] " + line + "\r\n"); };
        bool ok = RunLua(ctx, ReadFileText(f, 4 * 1024 * 1024), name);
        g.Log(Fmt("alert payload %s/%s ok=%d", a.event.c_str(), name.c_str(), ok ? 1 : 0));
        ran++;
    }
    g.usrLedOn = false;
    return ran;
}

// ------------------------------------------------------- bundled payloads

void WriteDefaultPayloads() {
    fs::path root = PayloadDir();
    fs::path marker = root / ".samples-installed";
    std::error_code ec;
    for (const char* ev : {"new_ap", "open_ap", "watchlist_seen", "client_probe", "handshake_captured", "deauth_flood_detected"})
        fs::create_directories(AlertPayloadDir() / ev, ec);
    fs::create_directories(root / "user", ec);
    fs::create_directories(root / "recon", ec);
    // Samples go in once per sample set; a sample the user deleted stays deleted.
    // The marker holds the newest set installed ("set=2"); an older marker without it means set 1.
    constexpr int kSampleSet = 4;
    int installed = 0;
    if (fs::exists(marker, ec)) {
        installed = 1;
        std::string m = ReadFileText(marker, 4096);
        size_t at = m.find("set=");
        if (at != std::string::npos) installed = atoi(m.c_str() + at + 4);
    }
    if (installed >= kSampleSet) return;

    struct File { int set; const char* path; const char* text; };
    static const File kFiles[] = {
        {1, "user/recon/open_networks.lua",
         "-- Title: Open Network Finder\n"
         "-- Description: Scans and lists Wi-Fi networks that have no password\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "LED(\"cyan\")\n"
         "SPINNER(\"SCANNING\")\n"
         "local count, problem = pager.scan()\n"
         "SPINNER_STOP()\n"
         "if problem then LOG(\"Scan problem: \" .. problem) end\n"
         "local open = 0\n"
         "for _, ap in ipairs(pager.get_aps()) do\n"
         "  if ap.security == \"OPEN\" or ap.security == \"OWE\" then\n"
         "    open = open + 1\n"
         "    LOG(string.format(\"[%s] %-22s %s ch%-3d %4ddBm %s\", ap.security, ap.ssid, ap.bssid, ap.channel, ap.rssi, ap.vendor))\n"
         "  end\n"
         "end\n"
         "LOG(string.format(\"%d of %d networks have no password\", open, count))\n"
         "if open > 0 then LED(\"red\") RINGTONE(\"warning\") else LED(\"green\") RINGTONE(\"bonus\") end\n"
         "pager.sleep(600)\n"},
        {1, "user/recon/hidden_networks.lua",
         "-- Title: Hidden SSID Tracker\n"
         "-- Description: Lists access points that hide their network name\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "LED(\"purple\")\n"
         "pager.scan()\n"
         "local n = 0\n"
         "for _, ap in ipairs(pager.get_aps()) do\n"
         "  if ap.hidden then\n"
         "    n = n + 1\n"
         "    LOG(string.format(\"#%d %s  %s  ch%d  %ddBm  %s\", n, ap.bssid, ap.vendor_long, ap.channel, ap.rssi, ap.security))\n"
         "  end\n"
         "end\n"
         "LOG(\"Hidden access points: \" .. n)\n"},
        {1, "user/recon/channel_planner.lua",
         "-- Title: Channel Planner\n"
         "-- Description: Suggests the least crowded 2.4 GHz and 5 GHz channels\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "pager.scan()\n"
         "local load = {}\n"
         "local five = {}\n"
         "for _, ap in ipairs(pager.get_aps()) do\n"
         "  -- stronger neighbours count more; 2.4 GHz channels overlap +/-4\n"
         "  local w = math.max(1, ap.rssi + 100) / 10\n"
         "  if ap.band == 2 then\n"
         "    for c = ap.channel - 4, ap.channel + 4 do load[c] = (load[c] or 0) + w * (5 - math.abs(c - ap.channel)) / 5 end\n"
         "  elseif ap.band == 5 then\n"
         "    five[ap.channel] = (five[ap.channel] or 0) + w\n"
         "  end\n"
         "end\n"
         "local best, bestLoad = 1, math.huge\n"
         "for _, c in ipairs({1, 6, 11}) do\n"
         "  LOG(string.format(\"2.4 GHz ch%-2d load %.1f\", c, load[c] or 0))\n"
         "  if (load[c] or 0) < bestLoad then best, bestLoad = c, (load[c] or 0) end\n"
         "end\n"
         "LOG(\"Best 2.4 GHz channel: \" .. best)\n"
         "local best5, best5Load = 36, math.huge\n"
         "for _, c in ipairs({36, 40, 44, 48, 149, 153, 157, 161, 165}) do\n"
         "  if (five[c] or 0) < best5Load then best5, best5Load = c, (five[c] or 0) end\n"
         "end\n"
         "LOG(\"Quietest 5 GHz channel (non-DFS): \" .. best5)\n"
         "ALERT(\"2.4 GHz: channel \" .. best .. \"\\n5 GHz: channel \" .. best5, \"CHANNEL PLAN\")\n"},
        {1, "user/recon/survey_to_csv.lua",
         "-- Title: Site Survey to CSV\n"
         "-- Description: Scans several times and saves every network seen to a CSV file in loot\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "local rounds = tonumber(PROMPT(\"How many scans? (10 s apart)\", \"3\")) or 0\n"
         "if rounds < 1 then LOG(\"Cancelled\") return end\n"
         "local seen = {}\n"
         "for r = 1, rounds do\n"
         "  SPINNER(\"SCAN \" .. r .. \"/\" .. rounds)\n"
         "  pager.scan()\n"
         "  for _, ap in ipairs(pager.get_aps()) do\n"
         "    local s = seen[ap.bssid]\n"
         "    if not s or ap.rssi > s.rssi then seen[ap.bssid] = ap end\n"
         "  end\n"
         "  LOG(\"Scan \" .. r .. \" done\")\n"
         "  if r < rounds then pager.sleep(10000) end\n"
         "end\n"
         "SPINNER_STOP()\n"
         "local lines = {\"bssid,ssid,vendor,channel,band_ghz,best_rssi,security,phy\"}\n"
         "local n = 0\n"
         "for _, ap in pairs(seen) do\n"
         "  n = n + 1\n"
         "  lines[#lines + 1] = string.format('%s,\"%s\",\"%s\",%d,%d,%d,%s,%s', ap.bssid, ap.ssid:gsub('\"', \"'\"), ap.vendor, ap.channel, ap.band, ap.rssi, ap.security, ap.phy)\n"
         "end\n"
         "local path = pager.save_loot(\"survey_\" .. os.date(\"%Y%m%d_%H%M%S\") .. \".csv\", table.concat(lines, \"\\r\\n\") .. \"\\r\\n\")\n"
         "LOG(n .. \" networks saved to \" .. path)\n"
         "RINGTONE(\"bonus\")\n"},
        {1, "user/network/lan_neighbors.lua",
         "-- Title: LAN Neighbors\n"
         "-- Description: Lists devices in this PC's ARP cache with their vendors (sends nothing)\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "for _, ip in ipairs(pager.get_local_ip()) do\n"
         "  LOG(string.format(\"This PC: %-15s gw %-15s %s\", ip.ip, ip.gateway, ip.adapter))\n"
         "end\n"
         "LOG(\"\")\n"
         "local n = 0\n"
         "for _, h in ipairs(pager.get_arp_table()) do\n"
         "  if h.type == \"dynamic\" then\n"
         "    n = n + 1\n"
         "    LOG(string.format(\"%-15s %s  %s\", h.ip, h.mac, h.vendor))\n"
         "  end\n"
         "end\n"
         "LOG(n .. \" neighbours in the ARP cache\")\n"},
        {1, "user/network/net_diag.ps1",
         "# Title: Network Diagnostics\n"
         "# Description: Wi-Fi interface, IP setup and a quick ping test (PowerShell)\n"
         "# Author: WinPager\n"
         "# Version: 1.0\n"
         "Write-Output '=== Wi-Fi interface ==='\n"
         "netsh wlan show interfaces\n"
         "Write-Output '=== IP configuration ==='\n"
         "Get-NetIPConfiguration | Format-List InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer | Out-String -Width 120\n"
         "Write-Output '=== Ping 1.1.1.1 ==='\n"
         "Test-Connection -Count 2 1.1.1.1 -ErrorAction SilentlyContinue | Format-Table Address, ResponseTime | Out-String\n"
         "Write-Output \"Loot folder: $env:WINPAGER_LOOT\"\n"},
        {1, "user/capture/probe_report.lua",
         "-- Title: Probe Request Report\n"
         "-- Description: Summarises devices seen probing for networks during CAPTURE (monitor mode)\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "local cap = pager.get_capture()\n"
         "if not cap.npcap then LOG(\"Npcap is not installed - see CAPTURE\") return end\n"
         "local clients = pager.get_clients()\n"
         "if #clients == 0 then LOG(\"No probing devices yet. Run CAPTURE with monitor mode on.\") return end\n"
         "table.sort(clients, function(a, b) return a.probes > b.probes end)\n"
         "for _, c in ipairs(clients) do\n"
         "  LOG(string.format(\"%s %-10s %3d probes: %s\", c.mac, c.vendor, c.probes, table.concat(c.ssids, \", \")))\n"
         "end\n"
         "LOG(#clients .. \" devices\")\n"},
        {1, "user/examples/ui_demo.lua",
         "-- Title: Pager UI Demo\n"
         "-- Description: Shows every dialog, the LED, ringtones and vibrate\n"
         "-- Author: WinPager\n"
         "-- Version: 1.0\n"
         "LED(\"magenta\")\n"
         "if not CONFIRMATION_DIALOG(\"Run the UI demo?\") then LOG(\"No thanks\") return end\n"
         "local name = PROMPT(\"Your handle?\", \"hacker\")\n"
         "LOG(\"Hello, \" .. tostring(name))\n"
         "local tones = {}\n"
         "for _, t in ipairs({\"alert\", \"bonus\", \"warning\", \"urgent\", \"chirp\"}) do tones[#tones + 1] = t end\n"
         "local pick = LIST_PICKER(\"Pick a ringtone\", tones)\n"
         "if pick then RINGTONE(pick) end\n"
         "SPINNER(\"THINKING\")\n"
         "pager.sleep(1500)\n"
         "SPINNER_STOP()\n"
         "VIBRATE(\"chirp\")\n"
         "for _, c in ipairs({\"red\", \"amber\", \"green\", \"cyan\", \"blue\"}) do LED(c) pager.sleep(250) end\n"
         "ALERT(\"Demo finished, \" .. tostring(name) .. \"!\", \"DONE\")\n"},
        {1, "alerts/new_ap/log_new_networks.lua",
         "-- Title: Log New Networks\n"
         "-- Description: Appends every new network to loot\\alerts\\new_networks.csv\n"
         "-- Alert payloads run by themselves and cannot ask questions.\n"
         "local line = string.format('%s,\"%s\",%s,%s,%s,%s\\r\\n', os.date(\"%Y-%m-%d %H:%M:%S\"), alert.ssid, alert.bssid, alert.channel, alert.rssi, alert.security)\n"
         "pager.save_loot(\"new_networks.csv\", line, true)\n"},
        // ---- sample set 2 (WinPager 1.1)
        {2, "user/recon/channel_recommender.lua", R"LUA(-- Title: Channel Recommender
-- Description: Scores 2.4 GHz channels 1, 6 and 11 by crowding and signal, lists 5 GHz use, recommends a channel
-- Author: WinPager
-- Version: 1.0
pager.set_led("cyan")
pager.spinner("SCANNING")
local count, problem = pager.scan()
pager.spinner_stop()
if problem then pager.log("Scan problem: " .. problem) end
local stats = pager.get_channel_stats()
pager.log(string.format("%d networks in range", count))
pager.log("")
pager.log("2.4 GHz   score = networks x 40 + strongest signal %  (lower is better)")
local best, bestScore = 1, math.huge
for _, c in ipairs({1, 6, 11}) do
  local n, strongest = 0, 0
  for ch = c - 2, c + 2 do -- 2.4 GHz channels this close overlap
    local s = stats[ch]
    if s then
      n = n + s.count
      strongest = math.max(strongest, s.max_signal)
    end
  end
  local score = n * 40 + strongest
  pager.log(string.format("  ch %-2d  %2d networks  strongest %3d%%  score %d", c, n, strongest, score))
  if score < bestScore then best, bestScore = c, score end
end
pager.log("")
pager.log("5 GHz channels in use:")
local used5 = 0
for ch = 32, 177 do
  local s = stats[ch]
  if s then
    used5 = used5 + 1
    pager.log(string.format("  ch %-3d %2d networks  best %d dBm", ch, s.count, s.best_rssi))
  end
end
if used5 == 0 then pager.log("  none") end
local free5
for _, c in ipairs({36, 40, 44, 48, 149, 153, 157, 161, 165}) do
  if not stats[c] then free5 = c break end
end
pager.log("")
pager.log("Recommended 2.4 GHz channel: " .. best)
pager.log("Free 5 GHz channel (non-DFS): " .. (free5 and tostring(free5) or "none free - use the least busy one above"))
pager.set_led("green")
pager.beep(1200, 120)
pager.beep(1600, 120)
)LUA"},
        {2, "user/network/device_presence_watch.lua", R"LUA(-- Title: Device Presence Watch
-- Description: Devices in this PC's ARP cache, plus phones probing for Wi-Fi (probes need CAPTURE in monitor mode)
-- Author: WinPager
-- Version: 1.0
pager.set_led("blue")
pager.log("== LAN devices (this PC's ARP cache; nothing is sent) ==")
local lan = 0
for _, h in ipairs(pager.get_arp_table()) do
  if h.type == "dynamic" then
    lan = lan + 1
    pager.log(string.format("%-15s %s  %s", h.ip, h.mac, h.vendor))
  end
end
pager.log(lan .. " devices on the LAN")
pager.log("")
pager.log("== Devices probing for Wi-Fi (from CAPTURE) ==")
local seen, order = {}, {}
for _, f in ipairs(pager.get_frames()) do
  if f.type == "PROBE_REQ" then
    local d = seen[f.mac]
    if not d then
      d = {mac = f.mac, vendor = f.vendor, ssids = {}, count = 0}
      seen[f.mac] = d
      order[#order + 1] = d
    end
    d.count = d.count + 1
    if f.ssid ~= "" and f.ssid ~= "<any>" then d.ssids[f.ssid] = true end
    if f.rssi then d.rssi = f.rssi end
  end
end
if #order == 0 then
  local cap = pager.get_capture()
  if not cap.npcap then pager.log("Npcap is not installed, so there are no probe requests to read.")
  elseif not cap.running then pager.log("CAPTURE is not running. Start it in monitor mode, then run this again.")
  else pager.log("No probe requests captured yet.") end
end
for _, d in ipairs(order) do
  local names = {}
  for s in pairs(d.ssids) do names[#names + 1] = s end
  table.sort(names)
  pager.log(string.format("%s %-10s %3d probes %6s  %s", d.mac, d.vendor, d.count, d.rssi and (d.rssi .. "dBm") or "",
    #names > 0 and table.concat(names, ", ") or "(any network)"))
end
pager.log(#order .. " probing devices")
)LUA"},
        {2, "user/examples/interactive_audit.lua", R"LUA(-- Title: Interactive Audit
-- Description: Asks first, lets you name the report, logs every network, then waits for you
-- Author: WinPager
-- Version: 1.0
if not pager.confirm("Scan the networks around you and save a report?") then
  pager.log("Cancelled")
  return
end
local name = pager.text_picker("Report name", "audit")
if name == "" then
  pager.log("No name given - cancelled")
  return
end
name = name:gsub("[^%w%-_]", "_")
pager.spinner("SCANNING")
local count, problem = pager.scan()
pager.spinner_stop()
if problem then pager.log("Scan problem: " .. problem) end
local lines = {}
for i, ap in ipairs(pager.get_aps()) do
  local name = ap.hidden and "<hidden>" or ap.ssid
  local line = string.format("%2d %-19s %s ch%-3d %4ddBm %s", i, name:sub(1, 19), ap.bssid, ap.channel, ap.rssi, ap.security)
  pager.log(line)
  lines[#lines + 1] = line
end
local path = pager.save_loot(name .. "_" .. os.date("%Y%m%d_%H%M%S") .. ".txt", table.concat(lines, "\r\n") .. "\r\n")
pager.log(count .. " networks saved to " .. path)
pager.prompt("Audit done: " .. count .. " networks.\nThe report is in loot\\payloads.")
)LUA"},
        {2, "recon/target_ap_profile.lua", R"LUA(-- Title: Target AP Profile
-- Description: Everything WinPager knows about the chosen access point, a fresh reading, and radios with the same OUI
-- Author: WinPager
-- Version: 1.0
if not TARGET_BSSID then
  pager.log("No target. Open RECON, pick an AP, then ACTIONS > RUN A RECON PAYLOAD.")
  return
end
pager.log("SSID:      " .. (TARGET_SSID ~= "" and TARGET_SSID or "<hidden>"))
pager.log("BSSID:     " .. TARGET_BSSID .. "   OUI " .. TARGET_BSSID:sub(1, 8):upper())
pager.log("Vendor:    " .. TARGET_VENDOR .. "  (" .. target.vendor_long .. ")")
pager.log("Channel:   " .. TARGET_CHANNEL .. "  (" .. TARGET_FREQ .. " MHz)")
pager.log("Signal:    " .. TARGET_RSSI .. " dBm")
pager.log("Security:  " .. TARGET_AUTH .. (target.akm ~= "" and ("  (" .. target.akm .. ")") or ""))
pager.log("Standard:  " .. target.phy)
pager.spinner("RE-SCANNING")
pager.scan()
pager.spinner_stop()
local now
for _, ap in ipairs(pager.get_aps()) do
  if ap.bssid == TARGET_BSSID then now = ap end
end
if now then
  pager.log(string.format("Now:       %d dBm (%+d since you picked it)", now.rssi, now.rssi - TARGET_RSSI))
else
  pager.log("Now:       not in this scan (out of range?)")
end
local prefix, same = TARGET_BSSID:sub(1, 8), 0
for _, ap in ipairs(pager.get_aps()) do
  if ap.bssid ~= TARGET_BSSID and ap.bssid:sub(1, 8) == prefix then
    same = same + 1
    pager.log(string.format("Same OUI:  %s  %-20s ch%d", ap.bssid, ap.hidden and "<hidden>" or ap.ssid, ap.channel))
  end
end
pager.log(same .. " other radios share OUI " .. prefix:upper())
)LUA"},
        {2, "alerts/open_ap_alert.lua", R"LUA(-- Title: Open Network Alarm
-- Description: Runs on every alert; for OPEN_AP it flashes red, beeps and logs the network
-- Author: WinPager
-- Version: 1.0
-- Files right in payloads\alerts run for EVERY event; check ALERT_EVENT.
if ALERT_EVENT ~= "OPEN_AP" then return end
for i = 1, 3 do
  pager.set_led("red")
  pager.sleep(120)
  pager.led_off()
  pager.sleep(120)
end
pager.beep(1800, 150)
local line = os.date("%Y-%m-%d %H:%M:%S") .. "  " .. ALERT_DETAIL:gsub("\n", "  |  ") .. "\r\n"
pager.save_loot("open_networks.log", line, true)
pager.log("Open network logged: " .. tostring(alert.ssid))
)LUA"},
        {3, "user/recon/wigle_wardrive.lua", R"LUA(-- Title: WiGLE Wardrive
-- Description: Passive wardrive log in WiGLE CSV with this PC's location from Windows; upload it at wigle.net
-- Author: WinPager
-- Version: 1.0
-- Listens only: it writes down networks this PC already sees, and where it was.
if not pager.confirm("Start a passive WiGLE wardrive?\nIt only records networks this PC can already see.", "WARDRIVE") then
  pager.log("Wardrive cancelled.")
  return
end

pager.spinner("FINDING LOCATION")
local gps = pager.get_gps(15000)
pager.spinner_stop()
local live = gps.valid
local here = gps
if live then
  pager.log(string.format("Location from %s, +/- %.0f m", gps.source, gps.accuracy))
  pager.prompt(string.format("LOCATION FOUND\n%.5f, %.5f\n+/- %.0f m (from %s)", gps.lat, gps.lon, gps.accuracy, gps.source))
else
  pager.log("No location from Windows: " .. gps.error)
  local lat = tonumber(pager.text_picker("No location from Windows. Latitude?", ""))
  local lon = lat and tonumber(pager.text_picker("Longitude?", ""))
  if not lat or not lon or lat < -90 or lat > 90 or lon < -180 or lon > 180 then
    pager.prompt("A wardrive needs a location. Turn on Windows Location, or type latitude and longitude as numbers, like 40.7128 and -74.0060.")
    return
  end
  here = {lat = lat, lon = lon, alt = 0, accuracy = 50}
end

local answer = pager.text_picker("How many scan passes? (about 6 s each)", "5")
if answer == "" then pager.log("Wardrive cancelled.") return end
local passes = math.max(1, math.min(tonumber(answer) or 5, 10000))

-- WiGLE wants Android-style security tags
local AUTH = {
  ["OPEN"] = "[ESS]", ["WEP"] = "[WEP][ESS]", ["WPA"] = "[WPA-PSK-TKIP][ESS]", ["WPA-ENT"] = "[WPA-EAP-TKIP][ESS]",
  ["WPA/WPA2"] = "[WPA-PSK-CCMP+TKIP][WPA2-PSK-CCMP+TKIP][ESS]", ["WPA2"] = "[WPA2-PSK-CCMP][ESS]",
  ["WPA2-ENT"] = "[WPA2-EAP-CCMP][ESS]", ["WPA2/WPA3"] = "[WPA2-PSK-CCMP][RSN-SAE-CCMP][ESS]",
  ["WPA3"] = "[RSN-SAE-CCMP][ESS]", ["WPA3-ENT"] = "[RSN-EAP-SUITE-B-192-GCMP-256][ESS]", ["OWE"] = "[RSN-OWE-CCMP][ESS]",
}
local function csv(s) -- quote a field only when it needs it
  s = tostring(s or "")
  if s:find('[,"\r\n]') then s = '"' .. (s:gsub('"', '""')) .. '"' end
  return s
end
local function metres(a, b) -- rough distance between two places
  local dx = (a.lon - b.lon) * 111320 * math.cos(math.rad((a.lat + b.lat) / 2))
  local dy = (a.lat - b.lat) * 111320
  return math.sqrt(dx * dx + dy * dy)
end

local file = "wigle_" .. os.date("%Y%m%d_%H%M%S") .. ".csv"
local path = pager.save_loot(file,
  "WigleWifi-1.4,appRelease=" .. pager.version .. ",model=WinPager,release=" .. pager.version ..
  ",device=WinPager,display=WinPager,board=Windows,brand=WinPager\n" ..
  "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type\n")
pager.log("Writing " .. path)

local logged, unique, rows = {}, 0, 0 -- logged[bssid] = where it was last written
pager.set_led(0, 220, 140)
for pass = 1, passes do
  if live then -- moving? ask again every pass
    local g = pager.get_gps(8000)
    if g.valid then here = g end
  end
  local started = os.time()
  pager.spinner(string.format("PASS %d/%d", pass, passes))
  local count, problem = pager.scan()
  pager.spinner_stop()
  if problem then pager.log("Scan problem: " .. problem) end
  local when = os.date("!%Y-%m-%d %H:%M:%S") -- WiGLE times are UTC
  local out, new = {}, 0
  for _, ap in ipairs(pager.get_aps()) do
    local last = logged[ap.bssid]
    -- once per network, and again after really moving (more than 25 m and more than the
    -- location's own accuracy, so a PC that sits still doesn't log everything twice)
    if ap.last_seen >= started - 1 and
       (not last or (live and metres(last, here) > math.max(25, here.accuracy or 0, last.accuracy or 0))) then
      if not last then unique, new = unique + 1, new + 1 end
      logged[ap.bssid] = {lat = here.lat, lon = here.lon, accuracy = here.accuracy}
      out[#out + 1] = table.concat({ap.bssid, csv(ap.hidden and "" or ap.ssid), AUTH[ap.security] or "[ESS]", when,
        ap.channel, ap.rssi, string.format("%.7f", here.lat), string.format("%.7f", here.lon),
        string.format("%.1f", here.alt or 0), string.format("%.0f", math.max(1, here.accuracy or 0)), "WIFI"}, ",")
    end
  end
  if #out > 0 then
    pager.save_loot(file, table.concat(out, "\n") .. "\n", true)
    rows = rows + #out
  end
  pager.log(string.format("Pass %d/%d: %d heard, %d new, %d networks so far", pass, passes, count or 0, new, unique))
  if new > 0 then
    pager.set_led(50, 255, 90)
    pager.beep(1250, 45)
  else
    pager.set_led(0, 180, 255)
  end
  if pass < passes then pager.sleep(2000) end
end

pager.set_led(50, 255, 90)
pager.beep(1568, 90)
pager.log(string.format("Done: %d networks, %d rows in %s", unique, rows, file))
pager.log("Upload it at wigle.net > Uploads (free account).")
pager.prompt(string.format("Wardrive done: %d networks.\nThe WiGLE file is in loot\\payloads:\n%s", unique, file))
pager.led_off()
)LUA"},
        {3, "user/games/snake.lua", R"LUA(-- Title: Snake
-- Description: D-pad snake on the pager screen. Arrows steer, A pauses, B quits
-- Author: WinPager
-- Version: 1.0
-- Shows how a payload draws its own screen (pager.draw) and reads buttons (pager.get_key).
local W, H = 28, 11 -- board, walls included (13 lines fit the screen with the two text lines)
local snake = {{x = 14, y = 6}, {x = 13, y = 6}, {x = 12, y = 6}}
local dir = {x = 1, y = 0}
local food = {x = 20, y = 6}
local score, best, tick = 0, 0, 150
local bestFile = pager.loot_dir() .. "\\snake_best.txt"
local f = io.open(bestFile, "r")
if f then
  best = tonumber(f:read("l") or "") or 0
  f:close()
end
math.randomseed(os.time())

local function onSnake(x, y)
  for _, s in ipairs(snake) do
    if s.x == x and s.y == y then return true end
  end
  return false
end

local function spawnFood()
  repeat
    food.x, food.y = math.random(2, W - 1), math.random(2, H - 1)
  until not onSnake(food.x, food.y)
end

local function fit(s, centre) -- every line exactly W wide, so the board never shifts
  if centre then s = string.rep(" ", math.floor((W - #s) / 2)) .. s end
  return (s .. string.rep(" ", W)):sub(1, W)
end

local function render(msg)
  local lines = {fit(string.format("SCORE %03d          BEST %03d", score, math.max(best, score)))}
  for y = 1, H do
    local row = {}
    for x = 1, W do
      local ch = " "
      if y == 1 or y == H or x == 1 or x == W then
        ch = "#"
      elseif x == food.x and y == food.y then
        ch = "*"
      else
        for i, s in ipairs(snake) do
          if s.x == x and s.y == y then
            ch = (i == 1) and "@" or "o"
            break
          end
        end
      end
      row[x] = ch
    end
    lines[#lines + 1] = table.concat(row)
  end
  lines[#lines + 1] = fit(msg or "B: QUIT     A: PAUSE", true)
  pager.draw(table.concat(lines, "\n"))
end

pager.set_led("green")
render("READY")
pager.sleep(700)
local ending -- "quit", "over" or "won"
while not ending do
  -- the first press that changes direction wins; others wait for the next step
  local k = pager.get_key()
  while k ~= "" do
    if k == "B" then ending = "quit" break
    elseif k == "A" then
      render("PAUSED - A: GO ON")
      repeat k = pager.get_key(500) until k == "A" or k == "B"
      if k == "B" then ending = "quit" end
      break
    elseif k == "UP" and dir.y == 0 then dir = {x = 0, y = -1} break
    elseif k == "DOWN" and dir.y == 0 then dir = {x = 0, y = 1} break
    elseif k == "LEFT" and dir.x == 0 then dir = {x = -1, y = 0} break
    elseif k == "RIGHT" and dir.x == 0 then dir = {x = 1, y = 0} break
    end
    k = pager.get_key()
  end
  if ending then break end

  local head = {x = snake[1].x + dir.x, y = snake[1].y + dir.y}
  local eating = head.x == food.x and head.y == food.y
  local crash = head.x <= 1 or head.x >= W or head.y <= 1 or head.y >= H
  for i, s in ipairs(snake) do -- the tail moves away unless the snake grows
    if s.x == head.x and s.y == head.y and (eating or i < #snake) then crash = true end
  end
  if crash then
    pager.set_led("red")
    pager.beep(220, 250)
    render("GAME OVER")
    ending = "over"
  else
    table.insert(snake, 1, head)
    if eating then
      score = score + 10
      pager.beep(1320, 35)
      if #snake >= (W - 2) * (H - 2) then
        render("YOU WIN")
        ending = "won"
      else
        spawnFood()
        tick = math.max(70, tick - 4)
      end
    else
      table.remove(snake)
    end
    if not ending then
      render()
      pager.sleep(tick)
    end
  end
end

local newBest = score > best
pager.log("Snake score: " .. score .. (newBest and "  (new best)" or ""))
if newBest then
  local w = io.open(bestFile, "w")
  if w then
    w:write(tostring(score))
    w:close()
  end
end
if ending ~= "quit" then
  pager.prompt((ending == "won" and "YOU WIN!" or "GAME OVER") .. "\nScore " .. score .. (newBest and " - new best!" or ""))
end
pager.draw("")
pager.led_off()
)LUA"},
        {4, "recon/signal_fence.lua", R"LUA(-- Title: SignalFence
-- Description: Proximity alarm: watches one access point and sounds when its signal gets strong (close)
-- Author: WinPager
-- Version: 1.0
-- Run it on an access point: RECON > open an AP > ACTIONS > RUN A RECON PAYLOAD.
-- A stronger signal usually means the device is closer. Passive: it only scans.
-- A: sound on/off   B: stop

local function norm(mac) return (tostring(mac or ""):upper():gsub("-", ":")) end

local bssid = norm(TARGET_BSSID)
local name = (TARGET_SSID and TARGET_SSID ~= "") and TARGET_SSID or "(hidden network)"
if bssid == "" then
  bssid = norm(pager.text_picker("BSSID to watch (AA:BB:CC:DD:EE:FF)", ""))
  if bssid == "" then pager.log("SignalFence cancelled: no access point.") return end
  name = bssid
end

local now = target and target.signal or nil
local ask = "Alarm when the signal reaches what %? (1-100)"
if now then ask = string.format("Signal is %d%% now. Alarm at what %%? (1-100)", now) end
local threshold
while true do
  local txt = pager.text_picker(ask, now and tostring(math.min(95, now + 15)) or "70")
  if txt == "" then pager.log("SignalFence cancelled.") return end
  threshold = tonumber(txt)
  if threshold and threshold >= 1 and threshold <= 100 then threshold = math.floor(threshold) break end
  pager.alert("Type a number from 1 to 100.", "SIGNALFENCE")
end
local GAP = 5 -- the signal must fall this far below the line before it counts as gone

local sound, inside, breaches, misses, best = true, false, 0, 0, 0

local function bar(sig)
  local n, t = 30, {}
  local lit = math.floor((sig or 0) * n / 100 + 0.5)
  local mark = math.max(1, math.min(n, math.floor(threshold * n / 100 + 0.5)))
  for i = 1, n do t[i] = (i == mark) and "*" or (i <= lit and "@" or "#") end
  return "[" .. table.concat(t) .. "]"
end

local function screen(state, ap)
  local sig = ap and string.format("Signal %3d%%  %4d dBm  best %d%%", ap.signal, ap.rssi, best)
              or "Signal  --  not heard"
  pager.draw(table.concat({
    "SIGNALFENCE - " .. state,
    name:sub(1, 32),
    bssid,
    "",
    sig,
    bar(ap and ap.signal or 0),
    string.format("Alarm at %d%%    breaches %d", threshold, breaches),
    "",
    "A: SOUND " .. (sound and "ON " or "OFF") .. "     B: STOP",
  }, "\n"))
end

-- Between scans, keep reading the buttons. Returns true when B was pressed.
local function buttons(ms, state, ap)
  for _ = 1, ms // 100 do
    local k = pager.get_key(100)
    if k == "B" then return true end
    if k == "A" then
      sound = not sound
      pager.log("Sound " .. (sound and "on" or "off"))
      screen(state, ap)
    end
  end
  return false
end

pager.log(string.format("SignalFence on %s (%s): alarm at %d%% signal", name, bssid, threshold))
pager.led("cyan")
screen("STARTING", nil)
local state, ap
repeat
  local started = os.time()
  local _, problem = pager.scan()
  if problem then pager.log("Scan problem: " .. problem) end
  ap = nil
  for _, a in ipairs(pager.get_aps()) do
    if norm(a.bssid) == bssid and a.last_seen >= started - 1 then ap = a break end
  end
  if ap then
    misses = 0
    best = math.max(best, ap.signal)
    if not inside and ap.signal >= threshold then
      inside, breaches = true, breaches + 1
      pager.led("red")
      pager.log(string.format("[BREACH %d] %s  %d%% (%d dBm)  %s", breaches, name, ap.signal, ap.rssi, os.date("%H:%M:%S")))
      if sound then
        pager.beep(1500, 90) pager.beep(1800, 90) pager.beep(1500, 90) pager.beep(1800, 160)
      end
      pager.vibrate(300)
    elseif inside and ap.signal < threshold - GAP then
      inside = false
      pager.log(string.format("[CLEAR] %s  back to %d%% (%d dBm)  %s", name, ap.signal, ap.rssi, os.date("%H:%M:%S")))
    elseif inside and sound then
      pager.beep(1500, 60) -- still close: a short tick every scan
    end
    if not inside then pager.led("green") end
    state = inside and "INSIDE!" or "WATCHING"
  else
    misses = misses + 1
    if inside and misses >= 2 then
      inside = false
      pager.log(string.format("[LOST] %s not heard  %s", name, os.date("%H:%M:%S")))
    end
    if not inside then pager.led("amber") end
    state = "SEARCHING"
  end
  screen(state, ap)
until buttons(2000, state, ap)

pager.draw("")
pager.led_off()
pager.log(string.format("SignalFence stopped: %d breach%s, strongest signal %d%%.", breaches, breaches == 1 and "" or "es", best))
)LUA"},
        {4, "user/prank/noise_maker.lua", R"LUA(-- Title: Noise Maker
-- Description: 8-bit sound and light toy: siren, Geiger counter, sonar, UFO, red alert. LEFT/RIGHT mode, A pause, B quit
-- Author: WinPager
-- Version: 1.0
-- Uses the pager buzzer (Settings > Sound must be ON) and the USR LED.

local modes = {"POLICE SIREN", "GEIGER COUNTER", "SONAR PING", "UFO WARBLE", "RED ALERT"}
local idx, paused = 1, false
math.randomseed(os.time())

local function screen()
  local lines = {"NOISE MAKER", ""}
  for i, m in ipairs(modes) do
    lines[#lines + 1] = (i == idx) and ("@ " .. m .. " @") or ("  " .. m)
  end
  lines[#lines + 1] = ""
  lines[#lines + 1] = paused and "PAUSED - A: PLAY" or "A: PAUSE"
  lines[#lines + 1] = "< >: MODE    B: QUIT"
  lines[#lines + 1] = "(Settings > Sound must be ON)"
  pager.draw(table.concat(lines, "\n"))
end

-- One short burst of the current mode (well under a second, so buttons stay quick).
local function play(i)
  if i == 1 then
    pager.led(255, 30, 30) pager.beep(950, 180)
    pager.led(30, 120, 255) pager.beep(680, 180)
  elseif i == 2 then
    if math.random(3) == 1 then
      pager.led(255, 220, 40) pager.beep(2400, 12) pager.led_off()
    end
    pager.sleep(math.random(20, 120))
  elseif i == 3 then
    pager.led(0, 240, 180) pager.beep(1320, 70) pager.led_off()
    pager.sleep(500)
  elseif i == 4 then
    pager.led(180, 50, 255)
    for f = 500, 1400, 150 do pager.beep(f, 25) end
    for f = 1400, 500, -150 do pager.beep(f, 25) end
  else
    pager.led("red")
    for f = 400, 1000, 60 do pager.beep(f, 20) end
    pager.led_off() pager.sleep(150)
  end
end

pager.log("Noise Maker on")
screen()
local quit = false
while not quit do
  repeat -- handle every button press that is waiting
    local k = pager.get_key(paused and 100 or 0)
    if k == "B" then quit = true
    elseif k == "LEFT" then idx = (idx - 2) % #modes + 1 screen()
    elseif k == "RIGHT" then idx = idx % #modes + 1 screen()
    elseif k == "A" then paused = not paused pager.led_off() screen()
    end
  until k == "" or quit
  if not quit and not paused then play(idx) end
end

pager.draw("")
pager.led_off()
pager.log("Noise Maker off")
)LUA"},
        {4, "user/general/flashlight.lua", R"LUA(-- Title: Flashlight
-- Description: Lights the whole pager screen white, night-vision red or amber. LEFT/RIGHT colour, A text on/off, B off
-- Author: WinPager
-- Version: 1.0
-- The screen stays on while it runs. For the most light: Settings > Display > Brightness 100%, Scanlines OFF.

local colours = {
  {name = "WHITE", r = 255, g = 255, b = 255},
  {name = "NIGHT RED", r = 255, g = 0, b = 0},
  {name = "AMBER", r = 255, g = 176, b = 0},
}
local i, label = 1, true

local function show()
  local c = colours[i]
  pager.fill(c.r, c.g, c.b)
  pager.led(c.r, c.g, c.b)
  pager.draw(label and (c.name .. "\n\n< >: COLOUR    A: HIDE TEXT    B: OFF") or "")
end

pager.log("Flashlight on")
show()
while true do
  local k = pager.get_key(200)
  if k == "B" then break
  elseif k == "LEFT" then i = (i - 2) % #colours + 1 show()
  elseif k == "RIGHT" then i = i % #colours + 1 show()
  elseif k == "A" then label = not label show()
  end
end
pager.fill()
pager.draw("")
pager.led_off()
pager.log("Flashlight off")
)LUA"},
        {4, "user/network/network_thermometer.lua", R"LUA(-- Title: Network Thermometer
-- Description: Grades your connection from ICE COLD to ON FIRE: Wi-Fi signal, router, DNS and internet pings
-- Author: WinPager
-- Version: 1.0
-- Pings with Windows' own ICMP (no console windows). Some routers and hosts ignore
-- ping; the result says so instead of counting it as an outage.

local host = pager.text_picker("Internet host to ping", "1.1.1.1")
host = (host or ""):match("^%s*(.-)%s*$")
if host == "" then pager.log("Network Thermometer cancelled.") return end

local PROBES = 4
local rows = {wifi = "testing...", router = "waiting", dns = "waiting", net = "waiting"}
local function screen(tail)
  pager.draw(table.concat({
    "NETWORK THERMOMETER",
    "",
    "Wi-Fi     " .. rows.wifi,
    "Router    " .. rows.router,
    "DNS       " .. rows.dns,
    "Internet  " .. rows.net,
    "",
    tail or "",
  }, "\n"))
end

-- 1. Wi-Fi: the access point this PC is connected to
pager.led("cyan")
screen()
local aps = pager.get_aps()
if #aps == 0 then pager.scan() aps = pager.get_aps() end
local wifi
for _, a in ipairs(aps) do if a.connected then wifi = a break end end
if wifi then
  rows.wifi = string.format("%-14s %3d%%  %d dBm", (wifi.ssid ~= "" and wifi.ssid or "(hidden)"):sub(1, 14), wifi.signal, wifi.rssi)
else
  rows.wifi = "not connected"
end
pager.log("Wi-Fi:    " .. rows.wifi)

-- the router: this PC's default gateway (the Wi-Fi adapter's first)
local gateway
for _, a in ipairs(pager.get_local_ip()) do
  if a.gateway ~= "" and (a.wifi or not gateway) then gateway = a.gateway end
end

local function probe(addr, key)
  local r = {got = 0, total = 0}
  for i = 1, PROBES do
    rows[key] = string.format("%-15s %d/%d ...", addr:sub(1, 15), r.got, i - 1)
    screen()
    local ms, why = pager.ping(addr, 1000)
    if ms then
      r.got, r.total = r.got + 1, r.total + ms
      r.best, r.worst = math.min(r.best or ms, ms), math.max(r.worst or ms, ms)
      pager.beep(1100, 30)
    else
      r.err = why
      pager.beep(300, 50)
      if why == "host not found" then break end
    end
    pager.sleep(250)
  end
  if r.got > 0 then
    r.avg = math.floor(r.total / r.got + 0.5)
    rows[key] = string.format("%-15s %d/%d  %d ms", addr:sub(1, 15), r.got, PROBES, r.avg)
  else
    rows[key] = string.format("%-15s %s", addr:sub(1, 15), r.err or "no reply")
  end
  return r
end

-- 2. router
local router
if gateway then
  router = probe(gateway, "router")
else
  rows.router = "no default gateway"
end
pager.log("Router:   " .. rows.router)

-- 3. DNS: look up the host (or Windows' own connectivity-check name if the host is an address)
local name = host:match("^[%d%.]+$") and "www.msftconnecttest.com" or host
rows.dns = "looking up..."
screen()
local ip, dnsMs = pager.resolve(name)
rows.dns = ip and string.format("%-15s %d ms", "answered", dnsMs) or ("no answer: " .. tostring(dnsMs))
pager.log("DNS:      " .. name .. (ip and string.format(" answered in %d ms", dnsMs) or (": " .. tostring(dnsMs))))

-- 4. internet
local net = probe(host, "net")
pager.log("Internet: " .. rows.net)

-- score out of 100
local function latency(ms, steps)
  for _, s in ipairs(steps) do if ms <= s[1] then return s[2] end end
  return steps[#steps][2] * 0.6
end
local score, notes = 0, {}
if wifi then score = score + wifi.signal * 25 / 100
elseif gateway then score = score + 25 notes[#notes + 1] = "not on Wi-Fi (wired?)" end
if router and router.got > 0 then
  score = score + 25 * (router.got / PROBES) * latency(router.avg, {{5, 1}, {20, 0.85}, {50, 0.6}, {1e9, 0.35}})
elseif router and net.got > 0 then
  score = score + 20 notes[#notes + 1] = "router ignores ping"
end
if ip then score = score + latency(dnsMs, {{50, 20}, {200, 15}, {1e9, 10}}) end
if net.got > 0 then
  score = score + 30 * (net.got / PROBES) * latency(net.avg, {{30, 1}, {60, 0.85}, {120, 0.65}, {250, 0.45}, {1e9, 0.25}})
end
score = math.floor(score + 0.5)

local grade = score >= 90 and "ON FIRE" or score >= 75 and "HOT" or score >= 55 and "WARM"
              or score >= 35 and "COOL" or score >= 15 and "COLD" or "ICE COLD"
pager.led(score >= 55 and "green" or score >= 35 and "amber" or "red")

local n = 28
local lit = math.floor(score * n / 100 + 0.5)
local bar = "[" .. string.rep("@", lit) .. string.rep("#", n - lit) .. "]"
screen(string.format("%s %3d  %s", bar, score, grade))
local summary = string.format("%d/100  %s", score, grade)
if #notes > 0 then summary = summary .. "  (" .. table.concat(notes, ", ") .. ")" end
pager.log("Result:   " .. summary)
pager.prompt(string.format("%s\n\nInternet %s: %s", summary, host,
  net.got > 0 and string.format("%d of %d replies, %d ms", net.got, PROBES, net.avg) or (net.err or "no reply")))
pager.led_off()
)LUA"},
        {1, "alerts/handshake_captured/flash_and_ring.lua",
         "-- Title: Handshake Siren\n"
         "-- Description: Flashes the USR LED red and plays the urgent tone\n"
         "for i = 1, 4 do LED(\"red\") pager.sleep(150) LED(\"off\") pager.sleep(150) end\n"
         "RINGTONE(\"urgent\")\n"},
    };
    for (const File& f : kFiles) {
        if (f.set <= installed) continue;
        fs::path p = root / Utf8ToPath(f.path);
        if (!fs::exists(p, ec)) WriteFileText(p, f.text);
    }
    WriteFileText(marker, Fmt("Sample payloads were installed. Delete this file to get missing samples back.\r\nset=%d\r\n", kSampleSet));
}

} // namespace wp
