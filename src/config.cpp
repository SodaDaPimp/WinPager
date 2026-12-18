#include "config.h"
#include <algorithm>
#include <sstream>

namespace wp {

namespace {
// One list of every setting; the visitor decides whether to read or write it.
template <class C, class V>
void VisitFields(C& c, V&& v) {
    v.B("alwaysOnTop", c.alwaysOnTop);
    v.B("clock24h", c.clock24h);
    v.B("vibrateOn", c.vibrateOn);
    v.I("screenTimeoutMin", c.screenTimeoutMin, 0, 60);
    v.B("minimizeToTray", c.minimizeToTray);
    v.I("winX", c.winX, INT_MIN, INT_MAX);
    v.I("winY", c.winY, INT_MIN, INT_MAX);
    v.I("theme", c.theme, 0, 2);
    v.I("lcdScale", c.lcdScale, 0, 3);
    v.I("brightness", c.brightness, 20, 100);
    v.B("scanlines", c.scanlines);
    v.B("statsOverlay", c.statsOverlay);
    v.B("statusRam", c.statusRam);
    v.B("globalHotkey", c.globalHotkey);
    v.B("soundOn", c.soundOn);
    v.I("volume", c.volume, 0, 100);
    v.B("keyClicks", c.keyClicks);
    v.S("alertTone", c.alertTone);
    v.I("reconInterval", c.reconInterval, 0, 3600);
    v.B("backgroundRecon", c.backgroundRecon);
    v.I("reconSort", c.reconSort, 0, 3);
    v.B("alertNewAp", c.alertNewAp);
    v.B("alertOpenAp", c.alertOpenAp);
    v.B("alertWatch", c.alertWatch);
    v.B("alertProbe", c.alertProbe);
    v.B("alertHandshake", c.alertHandshake);
    v.B("alertDeauth", c.alertDeauth);
    v.B("alertPopup", c.alertPopup);
    v.B("alertSound", c.alertSound);
    v.B("alertPayloads", c.alertPayloads);
    v.B("alertWids", c.alertWids);
    v.B("widsOn", c.widsOn);
    v.B("widsScans", c.widsScans);
    v.B("widsFrames", c.widsFrames);
    v.I("widsDeauthCount", c.widsDeauthCount, 2, 500);
    v.I("widsDeauthSec", c.widsDeauthSec, 1, 60);
    v.I("widsRssiJump", c.widsRssiJump, 10, 60);
    v.B("widsPmf", c.widsPmf);
    v.B("widsWeak", c.widsWeak);
    v.B("widsStrict", c.widsStrict);
    v.I("widsProbes", c.widsProbes, 0, 2);
    v.I("widsAlertMin", c.widsAlertMin, 1, 4);
    v.B("widsLog", c.widsLog);
    v.B("widsEventLog", c.widsEventLog);
    v.I("widsHop", c.widsHop, 0, 2);
    v.S("pinSalt", c.pinSalt);
    v.S("pinHash", c.pinHash);
    v.B("captureRfmon", c.captureRfmon);
    v.S("captureAdapter", c.captureAdapter);
    v.B("devMode", c.devMode);
}

struct Writer {
    std::ostringstream& o;
    void B(const char* k, const bool& v) { o << k << "=" << (v ? 1 : 0) << "\n"; }
    void I(const char* k, const int& v, int, int) { o << k << "=" << v << "\n"; }
    void S(const char* k, const std::string& v) { o << k << "=" << v << "\n"; }
};

struct Reader {
    const std::string& key;
    const std::string& val;
    void B(const char* k, bool& v) {
        if (key != k) return;
        try { v = std::stoi(val) != 0; } catch (...) {}
    }
    void I(const char* k, int& v, int lo, int hi) {
        if (key != k) return;
        try { v = (int)std::clamp<long long>(std::stoll(val), lo, hi); } catch (...) {}
    }
    void S(const char* k, std::string& v) {
        if (key == k) v = val;
    }
};
} // namespace

std::string ConfigToText(const Config& c) {
    std::ostringstream o;
    o << "# WinPager settings. Delete a line to put it back to its default.\n";
    o << "# Forgot your PIN? Close WinPager, then delete the pinSalt and pinHash lines.\n";
    VisitFields(c, Writer{o});
    return o.str();
}

void ConfigFromText(Config& c, const std::string& text) {
    for (const std::string& raw : Split(text, '\n')) {
        std::string line = Trim(raw);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = Trim(line.substr(0, eq)), val = Trim(line.substr(eq + 1));
        VisitFields(c, Reader{key, val});
    }
}

bool LoadConfig(Config& c, const fs::path& file) {
    std::error_code ec;
    if (!fs::exists(file, ec)) return false;
    ConfigFromText(c, ReadFileText(file, 1 << 20));
    return true;
}

bool SaveConfig(const Config& c, const fs::path& file) { return WriteFileText(file, ConfigToText(c)); }

} // namespace wp
