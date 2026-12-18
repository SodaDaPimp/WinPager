// Alerts: events from Recon and Capture. Each one is logged, can pop up on the
// screen with the alert ringtone, and runs every payload in payloads\alerts\<event>.
#include "app.h"
#include <algorithm>

namespace wp {

fs::path AlertPayloadDir() { return PayloadDir() / "alerts"; }
fs::path WatchlistFile() { return AppPath("watchlist.txt"); }

static bool EventEnabled(const Config& c, std::string& event) {
    if (event == "open_ap") {
        if (c.alertOpenAp) return true;
        if (!c.alertNewAp) return false;
        event = "new_ap"; // still a new network, just without the "open" flag
        return true;
    }
    if (event == "new_ap") return c.alertNewAp;
    if (event == "watchlist_seen") return c.alertWatch;
    if (event == "client_probe") return c.alertProbe;
    if (event == "handshake_captured") return c.alertHandshake;
    if (event == "deauth_flood_detected") return c.alertDeauth;
    if (event == "wids_alert") return c.alertWids;
    return true;
}

static bool HasLua(const fs::path& dir) {
    std::error_code ec;
    for (auto& e : fs::directory_iterator(dir, ec)) {
        std::string f = PathToUtf8(e.path().filename());
        if (e.is_regular_file() && EndsWithI(f, ".lua")) return true;
    }
    return false;
}

// payloads\alerts\<event>\*.lua, and payloads\alerts\*.lua which run for every event
static bool HasAlertPayloads(const std::string& event) {
    return HasLua(AlertPayloadDir() / Utf8ToPath(event)) || HasLua(AlertPayloadDir());
}

const std::vector<std::string>& AlertEvents() {
    static const std::vector<std::string> kEvents = {"new_ap", "open_ap", "watchlist_seen", "client_probe",
                                                     "handshake_captured", "deauth_flood_detected", "wids_alert"};
    return kEvents;
}

AlertRec MakeTestAlert(const std::string& event) {
    AlertRec a;
    a.t = UnixNow();
    a.event = event;
    std::string ssid = "WinPager-Test", bssid = "02:57:50:00:00:01", sec = event == "open_ap" ? "OPEN" : "WPA2";
    a.title = "TEST " + ToUpper(event);
    a.summary = Fmt("%s  ch6  -50dBm  %s  (test)", ssid.c_str(), sec.c_str());
    a.detail = Fmt("This is a made-up %s alert for trying payloads.\nSSID: %s\nBSSID: %s\nChannel: 6\nSignal: -50 dBm\nSecurity: %s",
                   event.c_str(), ssid.c_str(), bssid.c_str(), sec.c_str());
    a.vars = {{"alert", event}, {"ssid", ssid}, {"bssid", bssid}, {"vendor", "Test"}, {"channel", "6"},
              {"rssi", "-50"}, {"security", sec}, {"test", "1"}};
    if (event == "client_probe" || event == "deauth_flood_detected" || event == "handshake_captured")
        a.vars.push_back({"mac", "02:57:50:00:00:02"});
    if (event == "deauth_flood_detected")
        for (auto kv : std::vector<std::pair<std::string, std::string>>{{"wids_type", "deauth_flood"}, {"severity", "high"},
                                                                       {"source_mac", "02:57:50:00:00:03"},
                                                                       {"destination_mac", "02:57:50:00:00:02"},
                                                                       {"ap_mac", bssid}, {"frame_count", "10"}})
            a.vars.push_back(kv);
    if (event == "wids_alert") {
        a.title = "TEST ROGUE AP";
        a.summary = Fmt("'%s' from unknown 02:57:50:00:00:09 (OPEN)  (test)", ssid.c_str());
        a.detail = "This is a made-up WIDS alert for trying payloads.\nSSID: " + ssid + "\nRogue BSSID: 02:57:50:00:00:09";
        for (auto kv : std::vector<std::pair<std::string, std::string>>{{"wids_type", "unauthorized_ap_bssid"},
                                                                       {"severity", "critical"}, {"source", "scan"},
                                                                       {"rogue_bssid", "02:57:50:00:00:09"},
                                                                       {"mac_type", "randomized"},
                                                                       {"security_mode", "OPEN"}})
            a.vars.push_back(kv);
    }
    return a;
}

// UI thread: show or update the full-screen alert.
static void ShowAlertPopup(const AlertRec& a, const Config& cfg) {
    App& g = G();
    if (cfg.alertPopup) {
        std::lock_guard<std::mutex> lk(g.dlgMx);
        std::shared_ptr<Dialog> existing;
        for (auto& d : g.dialogs)
            if (d->kind == DlgKind::FullAlert) existing = d;
        if (existing) {
            existing->sel++; // number of extra alerts folded into this popup
            existing->title = a.title;
            existing->text = a.summary + Fmt("\n\n(+%d more - see ALERTS)", existing->sel);
        } else {
            auto d = std::make_shared<Dialog>();
            d->kind = DlgKind::FullAlert;
            d->title = a.title;
            d->text = a.summary;
            d->sel = 0;
            d->yes = "VIEW";
            d->no = "DISMISS";
            g.dialogs.push_back(d);
        }
    }
    static uint64_t lastTone = 0;
    uint64_t now = TickMs();
    if (now - lastTone > 2500) {
        lastTone = now;
        std::vector<Note> tune;
        if (!LoadTune(cfg.alertTone, tune, nullptr)) LoadTune("alert:d=16,o=6,b=180:c,e,g,c7", tune, nullptr);
        if (cfg.alertSound) PlayNotes(tune, false);
        if (cfg.vibrateOn) Vibrate(tune);
        if (InTray()) TrayNotify(a.title, a.summary); // the pager is hidden: show it as a Windows notification
    }
}

void RaiseAlert(AlertRec a) {
    App& g = G();
    Config cfg = g.Cfg();
    if (!EventEnabled(cfg, a.event)) return;
    a.t = UnixNow();
    a.vars.insert(a.vars.begin(), {"alert", a.event});
    bool runPayloads = cfg.alertPayloads && HasAlertPayloads(a.event);
    {
        std::lock_guard<std::mutex> lk(g.alertMx);
        g.alerts.push_front(a);
        while (g.alerts.size() > 300) g.alerts.pop_back();
        g.alertsUnread++;
        if (runPayloads && g.alertJobs.size() < 50) g.alertJobs.push_back(a);
    }
    if (runPayloads) g.alertCv.notify_all();
    g.Log("ALERT " + a.title + ": " + a.summary);
    AppendFileText(LootDir() / "alerts" / "alerts.log",
                   DateTimeText(a.t) + "  " + a.event + "  " + a.summary + "\r\n");
    g.Post([a, cfg] { ShowAlertPopup(a, cfg); });
}

static void AlertWorker() {
    App& g = G();
    while (!g.quitting) {
        AlertRec job;
        {
            std::unique_lock<std::mutex> lk(g.alertMx);
            g.alertCv.wait(lk, [&] { return g.quitting || !g.alertJobs.empty(); });
            if (g.quitting) break;
            job = g.alertJobs.front();
            g.alertJobs.pop_front();
        }
        RunAlertPayloads(job);
    }
}

void StartAlertWorker() { G().alertThread = std::thread(AlertWorker); }

void LoadWatchlist() {
    App& g = G();
    fs::path f = WatchlistFile();
    std::error_code ec;
    if (!fs::exists(f, ec))
        WriteFileText(f, "# WinPager watchlist: one SSID or BSSID per line.\r\n"
                         "# An alert pops up when one of these comes into range.\r\n");
    std::vector<std::string> w;
    for (const std::string& raw : Split(ReadFileText(f, 1 << 20), '\n')) {
        std::string t = Trim(raw);
        if (t.empty() || t[0] == '#') continue;
        w.push_back(ToLower(t));
    }
    std::lock_guard<std::mutex> lk(g.watchMx);
    g.watch = w;
}

bool IsWatched(const std::string& ssid, const std::string& bssid) {
    App& g = G();
    std::string s = ToLower(ssid), b = ToLower(bssid);
    std::lock_guard<std::mutex> lk(g.watchMx);
    for (const std::string& w : g.watch)
        if (w == s || w == b) return true;
    return false;
}

bool ToggleWatch(const std::string& key) {
    App& g = G();
    std::string k = ToLower(Trim(key));
    bool nowWatched;
    std::vector<std::string> copy;
    {
        std::lock_guard<std::mutex> lk(g.watchMx);
        auto it = std::find(g.watch.begin(), g.watch.end(), k);
        nowWatched = it == g.watch.end();
        if (nowWatched) g.watch.push_back(k);
        else g.watch.erase(it);
        copy = g.watch;
    }
    // Rewrite the file but keep the user's comment lines.
    std::string out;
    for (const std::string& raw : Split(ReadFileText(WatchlistFile(), 1 << 20), '\n')) {
        std::string t = Trim(raw);
        if (!t.empty() && t[0] == '#') out += t + "\r\n";
    }
    for (const std::string& w : copy) out += w + "\r\n";
    WriteFileText(WatchlistFile(), out);
    return nowWatched;
}

} // namespace wp
