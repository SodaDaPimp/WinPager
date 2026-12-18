// WIDS inside WinPager: runs the rules in wids.cpp on every Wi-Fi scan, on frames from a
// monitor-mode capture and on saved capture files. Keeps the list for ALERTS > WIDS, writes
// loot\wids\wids.json (one JSON event per line, for Wazuh / Splunk / Elastic), optionally the
// Windows event log, and raises pager alerts. It only listens: nothing here transmits.
#include "app.h"
#include "oui.h"
#include <algorithm>
#include <cstdio>

namespace wp {

namespace {

std::mutex gEngMx; // the engine (never held together with another lock)
WidsEngine gEng;
std::atomic<uint64_t> gNextRefresh{0};
std::atomic<uint64_t> gTrustGen{1}, gTrustGenUsed{0};
std::atomic<bool> gFileCancel{false};
std::atomic<bool> gFirstScanDone{false};
std::mutex gLogMx; // the log file and the event log handle
HANDLE gEventSource = nullptr;

const char* kTrustedHeader =
    "# WinPager WIDS - trusted access points: your own networks.\r\n"
    "# One per line: the BSSID, then the network name (SSID), for example\r\n"
    "#   a0:40:a0:5c:21:7d  HOME-NETWORK\r\n"
    "# A BSSID ending in * trusts every address that starts that way (one router, several bands):\r\n"
    "#   a0:40:a0:5c:21:*  HOME-NETWORK\r\n"
    "# freq= locks an access point to its frequencies in MHz (anywhere else = WRONG CHANNEL alert).\r\n"
    "# Leave it out for routers that pick their channel by themselves:\r\n"
    "#   a0:40:a0:5c:21:7d  freq=2437  HOME-NETWORK\r\n"
    "# A trusted name sent by an address that is NOT listed here = ROGUE AP alert (an evil twin).\r\n"
    "# The pager adds networks for you: ALERTS > TRUSTED > ADD A NETWORK FROM THE LAST SCAN.\r\n"
    "# Lines starting with # are notes.\r\n";

int64_t NowMs() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (int64_t)((t - 116444736000000000ULL) / 10000);
}

std::string VendorOf(const uint8_t* m) {
    Vendor v = OuiDb::I().Find(m);
    return v.longName.empty() ? v.shortName : v.longName;
}

WidsOptions OptionsFrom(const Config& c, const std::vector<WidsTrust>& trusted) {
    WidsOptions o;
    o.scanRules = c.widsOn && c.widsScans;
    o.frameRules = c.widsOn && c.widsFrames;
    o.deauthCount = c.widsDeauthCount;
    o.deauthWindowSec = c.widsDeauthSec;
    o.rssiJumpDb = c.widsRssiJump;
    o.pmfAudit = c.widsPmf;
    o.weakAps = c.widsWeak;
    o.strictAllowlist = c.widsStrict;
    o.probes = c.widsProbes;
    o.trusted = trusted;
    return o;
}

// Settings and the trusted list reach the engine at most once a second (or at once when
// the list changes), so a busy capture doesn't copy them for every frame.
void MaybeRefresh() {
    App& g = G();
    uint64_t now = TickMs();
    if (now < gNextRefresh.load() && gTrustGen.load() == gTrustGenUsed.load()) return;
    gNextRefresh = now + 1000;
    Config cfg = g.Cfg();
    std::vector<WidsTrust> trusted;
    uint64_t gen;
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        trusted = g.wids.trusted;
        gen = gTrustGen.load();
    }
    WidsEngine::Stats st;
    {
        std::lock_guard<std::mutex> lk(gEngMx);
        gEng.Configure(OptionsFrom(cfg, trusted));
        st = gEng.GetStats();
    }
    gTrustGenUsed = gen;
    std::lock_guard<std::mutex> lk(g.widsMx);
    g.wids.stats = st;
}

// wids.json grows to 5 MB, then becomes wids.json.1 (.1 -> .2 ... up to .5)
bool AppendLog(const std::string& lines, std::string& err) {
    std::lock_guard<std::mutex> lk(gLogMx);
    fs::path f = WidsLogFile();
    std::error_code ec;
    fs::create_directories(f.parent_path(), ec);
    uint64_t size = fs::exists(f, ec) ? fs::file_size(f, ec) : 0;
    if (!ec && size > 5ull * 1024 * 1024) {
        std::wstring base = f.wstring();
        fs::remove(base + L".5", ec);
        for (int i = 4; i >= 1; i--) fs::rename(base + L"." + std::to_wstring(i), base + L"." + std::to_wstring(i + 1), ec);
        fs::rename(f, base + L".1", ec);
    }
    if (AppendFileText(f, lines)) return true;
    err = "could not write " + RelToApp(f);
    return false;
}

void ToEventLog(const WidsEvent& e, const std::string& json) {
    std::lock_guard<std::mutex> lk(gLogMx);
    if (!gEventSource) gEventSource = RegisterEventSourceW(nullptr, L"WinPager");
    if (!gEventSource) return;
    WORD type = e.sev >= WidsSev::High ? EVENTLOG_ERROR_TYPE : e.sev >= WidsSev::Medium ? EVENTLOG_WARNING_TYPE
                                                                                          : EVENTLOG_INFORMATION_TYPE;
    std::wstring w = Widen(json);
    LPCWSTR s[1] = {w.c_str()};
    ReportEventW(gEventSource, type, 0, 1001, nullptr, 1, 0, s, nullptr);
}

AlertRec ToAlert(const WidsEvent& e) {
    AlertRec a;
    bool flood = e.type == "deauth_flood" || e.type == "disassoc_flood";
    a.event = flood ? "deauth_flood_detected" : "wids_alert";
    a.title = e.title;
    a.summary = e.summary;
    a.detail = WidsDetailText(e);
    a.vars = {{"wids_type", e.type}, {"severity", WidsSevName(e.sev)}, {"source", e.source}};
    if (e.channel) a.vars.push_back({"channel", std::to_string(e.channel)});
    if (e.hasRssi) a.vars.push_back({"rssi", std::to_string(e.rssi)});
    if (flood) { // the names the old deauth alert used, so existing alert payloads keep working
        a.vars.push_back({"source_mac", e.Get("src_mac")});
        a.vars.push_back({"destination_mac", e.Get("dst_mac")});
        a.vars.push_back({"ap_mac", e.Get("bssid")});
    }
    for (const WidsField& f : e.fields) a.vars.push_back({f.key, f.value});
    return a;
}

bool AirspaceFinding(const WidsEvent& e) { return e.type == "weak_ap_security" || e.type == "unknown_bssid_detected"; }

// live: found just now (log, event log, pager alerts); otherwise from a capture file (only
// the list: those times are the file's own, and the file gets its own report).
// settling: the first scan / first seconds of a capture - open and unknown APs found then
// are everyday surroundings, so they are listed and logged without popping up.
void Publish(const std::vector<WidsEvent>& evs, bool live, bool settling) {
    if (evs.empty()) return;
    App& g = G();
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        for (const WidsEvent& e : evs) g.wids.events.push_front(e);
        while (g.wids.events.size() > 500) g.wids.events.pop_back();
        g.wids.unread += (int)evs.size();
        g.wids.gen++;
    }
    if (!live) return;
    Config cfg = g.Cfg();
    std::string lines, err;
    for (const WidsEvent& e : evs) {
        std::string j = WidsJson(e, "winpager", "windows", e.source == "capture" ? "monitor capture" : "wifi scan");
        lines += j + "\n";
        if (cfg.widsEventLog && !g.demo && !g.uitest) ToEventLog(e, j);
        g.Log(std::string("WIDS ") + WidsSevTag(e.sev) + " " + e.title + ": " + e.summary);
    }
    bool wrote = false;
    if (cfg.widsLog) wrote = AppendLog(lines, err);
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        if (wrote) g.wids.logged += evs.size();
        g.wids.logError = cfg.widsLog ? err : std::string();
    }
    for (const WidsEvent& e : evs) {
        if (settling && AirspaceFinding(e)) continue;
        bool flood = e.type == "deauth_flood" || e.type == "disassoc_flood";
        if (flood || (e.sev > WidsSev::Info && (int)e.sev >= cfg.widsAlertMin)) RaiseAlert(ToAlert(e));
    }
}

std::string NameOf(const fs::path& p) { return PathToUtf8(p.filename()); }

void FileWorker(fs::path file, bool sample) {
    App& g = G();
    std::string name = NameOf(file);
    Config cfg = g.Cfg();
    std::vector<WidsTrust> trusted;
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        trusted = g.wids.trusted;
    }
    WidsOptions o = OptionsFrom(cfg, sample ? WidsSampleTrusted() : trusted);
    o.scanRules = o.frameRules = true; // asked for by hand: checked even with WIDS switched off
    std::error_code ec;
    uint64_t total = fs::file_size(file, ec);
    if (ec) total = 0;
    WidsFileResult res;
    FILE* fp = _wfopen(file.c_str(), L"rb");
    if (!fp) {
        res.error = "could not open the file";
    } else {
        PcapReader r([fp](uint8_t* d, size_t n) { return fread(d, 1, n, fp); });
        res = WidsCheckFile(r, o, VendorOf, sample ? "sample" : "pcap", [&](uint64_t off) {
            std::lock_guard<std::mutex> lk(g.widsMx);
            g.wids.busyPct = total ? (int)std::min<uint64_t>(99, off * 100 / total) : 0;
            g.wids.gen++;
            return !gFileCancel.load() && !g.quitting.load();
        });
        fclose(fp);
    }
    std::string summary = WidsFileSummary(res, name);
    fs::path report;
    if (!res.events.empty()) {
        std::string stem = PathToUtf8(file.stem());
        for (char& c : stem)
            if (c == ' ' || c == '\\' || c == '/' || c == ':') c = '_';
        report = WidsDir() / "reports" / Utf8ToPath(stem + "_" + NowStamp() + ".json");
        std::string text;
        for (const WidsEvent& e : res.events) text += WidsJson(e, "winpager", "windows", "file " + name) + "\n";
        fs::create_directories(report.parent_path(), ec);
        if (WriteFileText(report, text)) summary += "\nReport: " + RelToApp(report);
        else report.clear();
    }
    Publish(res.events, false, false);
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        g.wids.busy = false;
        g.wids.busyName.clear();
        g.wids.busyPct = 0;
        g.wids.lastReport = report.empty() ? std::string() : RelToApp(report);
        g.wids.lastSummary = summary;
        g.wids.gen++;
    }
    g.Log("WIDS file check: " + name + Fmt(" - %zu findings", res.events.size()) +
          (res.error.empty() ? "" : " (" + res.error + ")"));
    if (g.quitting) return;
    auto d = std::make_shared<Dialog>();
    d->kind = DlgKind::Message;
    d->title = sample ? "WIDS SAMPLE" : "PCAP CHECKED";
    d->text = summary + (res.events.empty() ? "" : "\nThe findings are in the WIDS list.");
    PushDialog(d);
    PlaySfx(res.events.empty() ? Sfx::ScanDone : Sfx::PayloadDone);
}

bool StartFile(const fs::path& file, bool sample, std::string& msg) {
    App& g = G();
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        if (g.wids.busy) {
            msg = "already checking " + g.wids.busyName;
            return false;
        }
        g.wids.busy = true;
        g.wids.busyName = NameOf(file);
        g.wids.busyPct = 0;
        g.wids.gen++;
    }
    gFileCancel = false;
    g.Spawn([file, sample] { FileWorker(file, sample); });
    msg = "checking " + NameOf(file);
    return true;
}

// Rewrites wids_trusted.txt line by line: notes and other lines stay as they are.
bool EditTrustedFile(const WidsTrust& old, const WidsTrust* now, std::string& msg) {
    fs::path f = WidsTrustedFile();
    std::string text = ReadFileText(f, 1 << 20), out;
    int hits = 0;
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        std::string line = text.substr(start, nl == std::string::npos ? std::string::npos : nl - start + 1);
        WidsTrust x;
        if (ParseTrustLine(line, x) && SameTrust(x, old)) {
            if (now && hits == 0) out += TrustLine(*now) + "\r\n";
            hits++;
        } else {
            out += line;
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    if (!hits) {
        msg = "not in wids_trusted.txt any more";
        return false;
    }
    if (!WriteFileText(f, out)) {
        msg = "could not write wids_trusted.txt";
        return false;
    }
    return true;
}

} // namespace

fs::path WidsDir() { return LootDir() / "wids"; }
fs::path WidsTrustedFile() { return AppPath("wids_trusted.txt"); }
fs::path WidsLogFile() { return WidsDir() / (G().demo ? "demo_wids.json" : "wids.json"); }

void WidsReloadTrusted() {
    App& g = G();
    std::vector<WidsTrust> list;
    std::vector<std::string> probs;
    if (g.demo) {
        list = WidsSampleTrusted(); // made-up networks; the real file is never touched
    } else {
        fs::path f = WidsTrustedFile();
        std::error_code ec;
        if (!fs::exists(f, ec)) WriteFileText(f, kTrustedHeader);
        list = ParseTrustText(ReadFileText(f, 1 << 20), &probs);
    }
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        g.wids.trusted = list;
        g.wids.trustProblems = probs;
        g.wids.gen++;
    }
    gTrustGen++;
    if (!probs.empty()) g.Log(Fmt("WIDS: %zu lines of wids_trusted.txt could not be read", probs.size()));
}

void WidsStart() {
    {
        std::lock_guard<std::mutex> lk(gEngMx);
        gEng.SetVendorLookup(VendorOf);
    }
    WidsReloadTrusted();
}

void WidsOnScan(const std::vector<ApInfo>& aps) {
    MaybeRefresh();
    std::vector<WidsScanAp> in;
    in.reserve(aps.size());
    for (const ApInfo& a : aps) {
        WidsScanAp s;
        s.hidden = a.hidden;
        s.ssid = a.hidden ? std::string() : a.ssid;
        memcpy(s.bssid, a.bssid, 6);
        s.freq = a.freqMHz;
        s.rssi = a.rssi;
        s.security = a.security;
        s.pmf = a.pmf;
        in.push_back(s);
    }
    std::vector<WidsEvent> evs;
    WidsEngine::Stats st;
    {
        std::lock_guard<std::mutex> lk(gEngMx);
        gEng.OnScan(in, NowMs(), "scan", evs);
        st = gEng.GetStats();
    }
    {
        std::lock_guard<std::mutex> lk(G().widsMx);
        G().wids.stats = st;
        G().wids.gen++;
    }
    bool settling = !gFirstScanDone.exchange(true);
    Publish(evs, true, settling);
}

void WidsOnFrame(const Dot11Frame& f, int64_t tMs, bool truncated, bool settling) {
    MaybeRefresh();
    std::vector<WidsEvent> evs;
    {
        std::lock_guard<std::mutex> lk(gEngMx);
        gEng.OnFrame(f, tMs, "capture", evs, truncated);
    }
    Publish(evs, true, settling);
}

bool WidsCheckCaptureFile(const fs::path& file, std::string& msg) { return StartFile(file, false, msg); }

bool WidsCheckSample(std::string& msg) {
    std::vector<uint8_t> bytes = MakePcap(127, WidsSamplePackets());
    fs::path pcap = WidsDir() / "wids_sample.pcap", trusted = WidsDir() / "wids_sample_trusted.txt";
    std::error_code ec;
    fs::create_directories(WidsDir(), ec);
    std::string list = "# The trusted list the built-in WIDS sample is checked with (made-up networks).\r\n";
    for (const WidsTrust& t : WidsSampleTrusted()) list += TrustLine(t) + "\r\n";
    if (!WriteFileText(pcap, std::string(bytes.begin(), bytes.end())) || !WriteFileText(trusted, list)) {
        msg = "could not write " + RelToApp(pcap);
        return false;
    }
    return StartFile(pcap, true, msg);
}

void WidsCancelFile() { gFileCancel = true; }

void WidsClearEvents() {
    App& g = G();
    std::lock_guard<std::mutex> lk(g.widsMx);
    g.wids.events.clear();
    g.wids.unread = 0;
    g.wids.gen++;
}

bool WidsAddTrusted(const std::vector<WidsTrust>& add, std::string& msg) {
    App& g = G();
    std::vector<WidsTrust> have;
    {
        std::lock_guard<std::mutex> lk(g.widsMx);
        have = g.wids.trusted;
    }
    std::vector<WidsTrust> fresh;
    for (const WidsTrust& t : add) {
        bool dup = false;
        for (const WidsTrust& h : have) dup |= SameTrust(h, t);
        for (const WidsTrust& h : fresh) dup |= SameTrust(h, t);
        if (!dup) fresh.push_back(t);
    }
    if (fresh.empty()) {
        msg = "already trusted";
        return true;
    }
    if (g.demo) {
        std::lock_guard<std::mutex> lk(g.widsMx);
        for (const WidsTrust& t : fresh) g.wids.trusted.push_back(t);
        g.wids.gen++;
        gTrustGen++;
    } else {
        fs::path f = WidsTrustedFile();
        std::string text = ReadFileText(f, 1 << 20);
        if (text.empty()) text = kTrustedHeader;
        if (text.back() != '\n') text += "\r\n";
        for (const WidsTrust& t : fresh) text += TrustLine(t) + "\r\n";
        if (!WriteFileText(f, text)) {
            msg = "could not write wids_trusted.txt";
            return false;
        }
        WidsReloadTrusted();
    }
    msg = Fmt("%zu address%s trusted", fresh.size(), fresh.size() == 1 ? "" : "es");
    return true;
}

bool WidsReplaceTrusted(const WidsTrust& old, const WidsTrust* now, std::string& msg) {
    App& g = G();
    if (g.demo) {
        std::lock_guard<std::mutex> lk(g.widsMx);
        auto& v = g.wids.trusted;
        auto it = std::find_if(v.begin(), v.end(), [&](const WidsTrust& x) { return SameTrust(x, old); });
        if (it == v.end()) {
            msg = "not trusted any more";
            return false;
        }
        if (now) *it = *now;
        else v.erase(it);
        g.wids.gen++;
        gTrustGen++;
    } else {
        bool ok = EditTrustedFile(old, now, msg);
        WidsReloadTrusted();
        if (!ok) return false;
    }
    msg = now ? "trusted line changed" : "removed from the trusted list";
    return true;
}

std::vector<fs::path> WidsCaptureFiles() {
    std::vector<std::pair<fs::file_time_type, fs::path>> found;
    for (const fs::path& dir : {WidsDir() / "import", LootDir() / "captures", WidsDir()}) {
        std::error_code ec;
        for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
            std::error_code ec2;
            if (!it->is_regular_file(ec2)) continue;
            std::string n = PathToUtf8(it->path().filename());
            if (!EndsWithI(n, ".pcap") && !EndsWithI(n, ".pcapng") && !EndsWithI(n, ".cap")) continue;
            found.push_back({it->last_write_time(ec2), it->path()});
        }
    }
    std::stable_sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    std::vector<fs::path> out;
    for (auto& f : found) {
        if (out.size() >= 200) break;
        out.push_back(f.second);
    }
    return out;
}

} // namespace wp
