// WIDS rules, NDJSON, capture-file reading and the built-in sample (see wids.h).
// No Windows APIs here: the Linux sensor compiles this same file.
#include "wids.h"
#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>

namespace wp {

namespace {

std::string F(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) return {};
    if ((size_t)n < sizeof(buf)) return std::string(buf, (size_t)n);
    std::string big((size_t)n + 1, '\0');
    va_start(ap, fmt);
    vsnprintf(&big[0], big.size(), fmt, ap);
    va_end(ap);
    big.resize((size_t)n);
    return big;
}

bool IsWs(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

std::string TrimWs(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && IsWs(s[a])) a++;
    while (b > a && IsWs(s[b - 1])) b--;
    return s.substr(a, b - a);
}

bool IsHex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

uint16_t Le16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
uint32_t Le32(const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
uint32_t Be32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3]; }

const char* const kBroadcast = "ff:ff:ff:ff:ff:ff";

} // namespace

// ------------------------------------------------------------------ basics
const char* WidsSevName(WidsSev s) {
    switch (s) {
    case WidsSev::Low: return "low";
    case WidsSev::Medium: return "medium";
    case WidsSev::High: return "high";
    case WidsSev::Critical: return "critical";
    default: return "info";
    }
}

const char* WidsSevTag(WidsSev s) {
    switch (s) {
    case WidsSev::Low: return "LOW";
    case WidsSev::Medium: return "MED";
    case WidsSev::High: return "HIGH";
    case WidsSev::Critical: return "CRIT";
    default: return "INFO";
    }
}

void WidsEvent::Str(const std::string& k, const std::string& v) { fields.push_back({k, v, 's'}); }

void WidsEvent::Num(const std::string& k, double v, int decimals) {
    if (!std::isfinite(v)) v = 0;
    fields.push_back({k, F("%.*f", std::clamp(decimals, 0, 6), v), 'n'});
}

void WidsEvent::Bool(const std::string& k, bool v) { fields.push_back({k, v ? "true" : "false", 'b'}); }

void WidsEvent::Raw(const std::string& k, const std::string& json) { fields.push_back({k, json, 'r'}); }

std::string WidsEvent::Get(const std::string& k) const {
    for (const WidsField& f : fields)
        if (f.key == k) return f.value;
    return {};
}

std::string WidsMac(const uint8_t* m) {
    return F("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

bool IsRandomMac(const uint8_t* m) { return (m[0] & 0x02) != 0; }

const char* BandName(int freq) {
    switch (FreqToBand(freq)) {
    case 2: return "2.4GHz";
    case 5: return "5GHz";
    case 6: return "6GHz";
    default: return "unknown";
    }
}

const char* DeauthReasonText(int code) {
    switch (code) {
    case 1: return "unspecified";
    case 2: return "previous authentication no longer valid";
    case 3: return "station is leaving (deauthenticated)";
    case 4: return "inactivity";
    case 5: return "AP cannot handle more stations";
    case 6: return "class 2 frame from a non-authenticated station";
    case 7: return "class 3 frame from a non-associated station";
    case 8: return "station is leaving (disassociated)";
    case 9: return "station not authenticated";
    case 10: return "power capability not acceptable";
    case 11: return "supported channels not acceptable";
    case 13: return "invalid element";
    case 14: return "MIC failure";
    case 15: return "4-way handshake timeout";
    case 16: return "group key handshake timeout";
    case 17: return "element differs from the handshake";
    case 23: return "802.1X authentication failed";
    case 34: return "too many lost frames";
    default: return code ? "other" : "unknown (protected frame)";
    }
}

// ------------------------------------------------------------ trusted list
bool ParseTrustLine(const std::string& raw, WidsTrust& out, std::string* why) {
    if (why) why->clear();
    std::string s = raw;
    if (s.size() >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) s = s.substr(3); // Notepad's BOM
    s = TrimWs(s);
    if (s.empty() || s[0] == '#') return false;
    size_t sp = 0;
    while (sp < s.size() && !IsWs(s[sp])) sp++;
    std::string tok = s.substr(0, sp), ssid = TrimWs(s.substr(sp));
    std::vector<int> freqs;
    if (ssid.compare(0, 5, "freq=") == 0) { // freq=2437,5180 before the name
        size_t e = 0;
        while (e < ssid.size() && !IsWs(ssid[e])) e++;
        std::string list = ssid.substr(5, e - 5);
        ssid = TrimWs(ssid.substr(e));
        size_t a = 0;
        while (a <= list.size()) {
            size_t c = list.find(',', a);
            std::string one = list.substr(a, c == std::string::npos ? std::string::npos : c - a);
            char* end = nullptr;
            long v = strtol(one.c_str(), &end, 10);
            if (one.empty() || !end || *end || FreqToBand((int)v) == 0) {
                if (why) *why = "'" + one + "' is not a Wi-Fi frequency in MHz (freq=2437,5180)";
                return false;
            }
            if (std::find(freqs.begin(), freqs.end(), (int)v) == freqs.end()) freqs.push_back((int)v);
            if (c == std::string::npos) break;
            a = c + 1;
        }
    }
    for (char& c : tok) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c == '-') c = ':';
    }
    bool wild = !tok.empty() && tok.back() == '*';
    if (wild) tok.pop_back();
    // xx:xx:xx:xx:xx:xx, or (wildcard) at least the first three bytes of it
    bool ok = wild ? (tok.size() >= 8 && tok.size() <= 17) : tok.size() == 17;
    for (size_t i = 0; ok && i < tok.size(); i++) ok = (i % 3 == 2) ? tok[i] == ':' : IsHex(tok[i]);
    if (!ok) {
        if (why) *why = "'" + tok + (wild ? "*" : "") + "' is not a BSSID (aa:bb:cc:dd:ee:ff or aa:bb:cc:*)";
        return false;
    }
    if (ssid.empty()) {
        if (why) *why = "no network name (SSID) after " + tok;
        return false;
    }
    out.bssid = tok;
    out.wildcard = wild;
    out.ssid = ssid;
    out.freqs = freqs;
    return true;
}

bool SameTrust(const WidsTrust& a, const WidsTrust& b) {
    return a.bssid == b.bssid && a.wildcard == b.wildcard && a.ssid == b.ssid;
}

int ChannelToFreq(int ch, int band) {
    if (band == 2) return ch == 14 ? 2484 : (ch >= 1 && ch <= 13) ? 2407 + 5 * ch : 0;
    if (band == 5) return (ch >= 1 && ch <= 196) ? 5000 + 5 * ch : 0;
    if (band == 6) return ch == 2 ? 5935 : (ch >= 1 && ch <= 233) ? 5950 + 5 * ch : 0;
    return 0;
}

std::vector<WidsTrust> ParseTrustText(const std::string& text, std::vector<std::string>* problems) {
    std::vector<WidsTrust> out;
    size_t start = 0;
    int lineNo = 0;
    while (start <= text.size()) {
        size_t nl = text.find('\n', start);
        std::string line = text.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        lineNo++;
        WidsTrust t;
        std::string why;
        if (ParseTrustLine(line, t, &why)) {
            bool dup = false;
            for (const WidsTrust& x : out) dup |= SameTrust(x, t);
            if (!dup) out.push_back(t);
        } else if (!why.empty() && problems) {
            problems->push_back(F("line %d: %s", lineNo, why.c_str()));
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return out;
}

std::string TrustLine(const WidsTrust& t) {
    std::string s = t.bssid + (t.wildcard ? "*" : "") + "  ";
    if (!t.freqs.empty()) {
        s += "freq=";
        for (size_t i = 0; i < t.freqs.size(); i++) s += (i ? "," : "") + std::to_string(t.freqs[i]);
        s += "  ";
    }
    return s + t.ssid;
}

// ------------------------------------------------------------------ engine
void WidsEngine::Configure(const WidsOptions& o) {
    bool same = o.trusted.size() == opt_.trusted.size() && o.strictAllowlist == opt_.strictAllowlist;
    for (size_t i = 0; same && i < o.trusted.size(); i++)
        same = SameTrust(o.trusted[i], opt_.trusted[i]) && o.trusted[i].freqs == opt_.trusted[i].freqs;
    opt_ = o;
    opt_.deauthCount = std::max(2, opt_.deauthCount);
    opt_.deauthWindowSec = std::max(1, opt_.deauthWindowSec);
    if (!(opt_.rssiAlpha > 0 && opt_.rssiAlpha <= 1)) opt_.rssiAlpha = 0.08;
    opt_.rssiJumpDb = std::max(3.0, opt_.rssiJumpDb);
    opt_.rssiWarmFrames = std::max(2, opt_.rssiWarmFrames);
    opt_.rssiWarmScans = std::max(2, opt_.rssiWarmScans);
    opt_.rssiStrikes = std::max(1, opt_.rssiStrikes);
    opt_.rssiStrikeWindowSec = std::max(1, opt_.rssiStrikeWindowSec);
    opt_.rssiMoveFrames = std::max(opt_.rssiStrikes + 1, opt_.rssiMoveFrames);
    opt_.rssiMoveScans = std::max(opt_.rssiStrikes + 1, opt_.rssiMoveScans);
    opt_.probes = std::clamp(opt_.probes, 0, 2);
    opt_.probeCooldownSec = std::max(1, opt_.probeCooldownSec);
    trustedSsids_.clear();
    for (const WidsTrust& t : opt_.trusted) trustedSsids_.insert(t.ssid);
    if (!same) {
        reportedRogue_.clear();
        reportedPmf_.clear();
        reportedSecurity_.clear();
        reportedUnknown_.clear();
        reportedChannel_.clear();
        firstSecurity_.clear();
    }
}

void WidsEngine::Reset() {
    reportedRogue_.clear();
    reportedPmf_.clear();
    reportedSecurity_.clear();
    reportedUnknown_.clear();
    reportedWeak_.clear();
    reportedChannel_.clear();
    firstSecurity_.clear();
    rssi_.clear();
    bursts_.clear();
    probeSeen_.clear();
    lastPrune_ = 0;
    stats_ = Stats();
}

static bool Covers(const WidsTrust& t, const std::string& bssid) {
    return t.wildcard ? bssid.compare(0, t.bssid.size(), t.bssid) == 0 : bssid == t.bssid;
}

const WidsTrust* WidsEngine::Match(const std::string& ssid, const std::string& bssid) const {
    const WidsTrust* wild = nullptr;
    for (const WidsTrust& t : opt_.trusted) {
        if (t.ssid != ssid || !Covers(t, bssid)) continue;
        if (!t.wildcard) return &t;
        if (!wild || t.bssid.size() > wild->bssid.size()) wild = &t; // the longest prefix
    }
    return wild;
}

bool WidsEngine::BssidListed(const std::string& bssid) const {
    for (const WidsTrust& t : opt_.trusted)
        if (Covers(t, bssid)) return true;
    return false;
}

int WidsEngine::TrustOf(const std::string& ssid, const std::string& bssid) const {
    if (!trustedSsids_.count(ssid)) return 0;
    return Match(ssid, bssid) ? 1 : 2;
}

std::string WidsEngine::Vendor(const uint8_t* m) const {
    if (IsRandomMac(m)) return "randomized MAC";
    std::string v = vendor_ ? vendor_(m) : std::string();
    return v.empty() ? "unknown" : v;
}

WidsEvent& WidsEngine::Add(std::vector<WidsEvent>& out, int64_t t, WidsSev sev, const char* type, const char* title,
                           const std::string& source, const Rf& rf) {
    out.emplace_back();
    WidsEvent& e = out.back();
    e.tMs = t;
    e.sev = sev;
    e.type = type;
    e.title = title;
    e.source = source;
    e.freq = rf.freq;
    e.channel = rf.channel ? rf.channel : FreqToChannel(rf.freq);
    e.hasRssi = rf.hasRssi;
    e.rssi = rf.rssi;
    stats_.events++;
    return e;
}

void WidsEngine::Prune(int64_t t) {
    if (t < lastPrune_ - 60000) lastPrune_ = t; // a file whose clock goes backwards
    if (t - lastPrune_ < 30000) return;
    lastPrune_ = t;
    int64_t win = (int64_t)opt_.deauthWindowSec * 1000;
    for (auto it = bursts_.begin(); it != bursts_.end();) {
        bool stale = it->second.hits.empty() || t - it->second.hits.back().first > std::max<int64_t>(win, 60000);
        it = stale ? bursts_.erase(it) : std::next(it);
    }
    for (auto it = probeSeen_.begin(); it != probeSeen_.end();)
        it = t - it->second > (int64_t)opt_.probeCooldownSec * 1000 ? probeSeen_.erase(it) : std::next(it);
    for (auto it = rssi_.begin(); it != rssi_.end();)
        it = t - it->second.last > 3600000 ? rssi_.erase(it) : std::next(it);
    // Hard limits, so a flood of made-up addresses can't eat the memory of a long run.
    if (bursts_.size() > 20000) bursts_.clear();
    if (probeSeen_.size() > 20000) probeSeen_.clear();
    if (rssi_.size() > 5000) rssi_.clear();
    if (reportedRogue_.size() > 20000) reportedRogue_.clear();
    if (reportedUnknown_.size() > 20000) reportedUnknown_.clear();
    if (reportedWeak_.size() > 20000) reportedWeak_.clear();
    if (reportedChannel_.size() > 20000) reportedChannel_.clear();
}

void WidsEngine::ApSeen(const std::string& source, int64_t t, const std::string& ssid, const uint8_t* bssidBytes,
                        const Rf& rf, int apFreq, const std::string& security, int pmf, const char* seenIn,
                        bool fromScan, std::vector<WidsEvent>& out) {
    std::string bssid = WidsMac(bssidBytes);
    std::string shown = ssid.empty() ? "<hidden>" : "'" + ssid + "'";
    bool beaconLike = fromScan || strcmp(seenIn, "beacon") == 0; // probe responses answer one device
    // Weak security nearby, any access point (trusted or not): once per address and kind
    if (opt_.weakAps && beaconLike && !security.empty()) {
        const char* weak = security == "OPEN" ? "open" : security == "WEP" ? "wep"
                         : (security == "WPA" || security == "WPA-ENT") ? "wpa1" : nullptr;
        if (weak && reportedWeak_.insert(bssid + "|" + security).second) {
            bool bad = security == "OPEN" || security == "WEP";
            WidsEvent& e = Add(out, t, bad ? WidsSev::High : WidsSev::Medium, "weak_ap_security",
                               security == "OPEN" ? "OPEN AP" : security == "WEP" ? "WEP AP" : "WPA1 AP", source, rf);
            e.summary = shown + " " + bssid + (security == "OPEN" ? ": no encryption" : security == "WEP" ? ": WEP, broken in minutes"
                                                                                       : ": WPA1/TKIP, outdated");
            e.Str("ssid", ssid);
            e.Str("bssid", bssid);
            e.Str("security_mode", security);
            e.Str("weakness", weak);
            e.Str("vendor", Vendor(bssidBytes));
            e.Str("seen_in", seenIn);
        }
    }
    int trust = ssid.empty() ? 0 : TrustOf(ssid, bssid);
    // Strict allowlist: every address not on the list (a rogue copy of a trusted name has its own rule)
    if (opt_.strictAllowlist && beaconLike && trust != 2 && !BssidListed(bssid) &&
        reportedUnknown_.insert(bssid).second) {
        WidsEvent& e = Add(out, t, WidsSev::High, "unknown_bssid_detected", "UNKNOWN AP", source, rf);
        e.summary = shown + " from " + bssid + ": not on the trusted list" + (security.empty() ? "" : " (" + security + ")");
        e.Str("ssid", ssid);
        e.Str("rogue_bssid", bssid);
        e.Str("vendor", Vendor(bssidBytes));
        e.Str("mac_type", IsRandomMac(bssidBytes) ? "randomized" : "static_oui");
        if (!security.empty()) e.Str("security_mode", security);
        e.Str("seen_in", seenIn);
    }
    if (trust == 0) return;
    if (trust == 2) {
        if (!reportedRogue_.insert(ssid + "|" + bssid).second) return;
        WidsEvent& e = Add(out, t, WidsSev::Critical, "unauthorized_ap_bssid", "ROGUE AP", source, rf);
        e.summary = "'" + ssid + "' from unknown " + bssid + (security.empty() ? "" : " (" + security + ")");
        e.Str("ssid", ssid);
        e.Str("rogue_bssid", bssid);
        e.Str("vendor", Vendor(bssidBytes));
        e.Str("mac_type", IsRandomMac(bssidBytes) ? "randomized" : "static_oui");
        if (!security.empty()) e.Str("security_mode", security);
        e.Str("seen_in", seenIn);
        return;
    }
    // A trusted address on a frequency its line doesn't allow
    const WidsTrust* line = Match(ssid, bssid);
    if (line && !line->freqs.empty() && apFreq > 0 && beaconLike &&
        std::find(line->freqs.begin(), line->freqs.end(), apFreq) == line->freqs.end() &&
        reportedChannel_.insert(bssid + "|" + std::to_string(apFreq)).second) {
        Rf at = rf;
        at.freq = apFreq;
        at.channel = FreqToChannel(apFreq);
        WidsEvent& e = Add(out, t, WidsSev::High, "ap_channel_mismatch", "WRONG CHANNEL", source, at);
        std::string allowed;
        std::string json = "[";
        for (size_t i = 0; i < line->freqs.size(); i++) {
            allowed += (i ? ", " : "") + std::to_string(line->freqs[i]);
            json += (i ? "," : "") + std::to_string(line->freqs[i]);
        }
        json += "]";
        e.summary = F("'%s' %s on %d MHz (ch %d), allowed %s MHz", ssid.c_str(), bssid.c_str(), apFreq,
                      FreqToChannel(apFreq), allowed.c_str());
        e.Str("ssid", ssid);
        e.Str("bssid", bssid);
        e.Num("observed_freq_mhz", apFreq);
        e.Raw("expected_freqs_mhz", json);
        e.Str("seen_in", seenIn);
    }
    if (opt_.pmfAudit && pmf >= 0 && pmf < 3 && reportedPmf_.insert(bssid).second) {
        static const char* kType[3] = {"rsn_missing_audit", "pmf_disabled_audit", "pmf_optional_audit"};
        static const char* kTitle[3] = {"NO WPA2/WPA3", "PMF OFF", "PMF OPTIONAL"};
        static const char* kStatus[3] = {"no_rsn", "disabled", "optional"};
        static const WidsSev kSev[3] = {WidsSev::High, WidsSev::Medium, WidsSev::Low};
        WidsEvent& e = Add(out, t, kSev[pmf], kType[pmf], kTitle[pmf], source, rf);
        e.summary = pmf == 0 ? "trusted '" + ssid + "' " + bssid + " has no WPA2/WPA3 (" + security + ")"
                  : pmf == 1 ? "trusted '" + ssid + "' " + bssid + ": 802.11w PMF off, deauth can be spoofed"
                             : "trusted '" + ssid + "' " + bssid + ": 802.11w PMF only optional (MFPC=1 MFPR=0)";
        e.Str("ssid", ssid);
        e.Str("bssid", bssid);
        e.Str("pmf_status", kStatus[pmf]);
        if (!security.empty()) e.Str("security_mode", security);
    }
    if (!security.empty()) {
        auto it = firstSecurity_.find(bssid);
        if (it == firstSecurity_.end()) {
            firstSecurity_[bssid] = security;
        } else if (it->second != security && reportedSecurity_.insert(bssid + "|" + security).second) {
            WidsEvent& e = Add(out, t, WidsSev::High, "security_mismatch", "SECURITY CHANGED", source, rf);
            e.summary = "'" + ssid + "' " + bssid + " was " + it->second + ", now " + security;
            e.Str("ssid", ssid);
            e.Str("bssid", bssid);
            e.Str("expected_security", it->second);
            e.Str("seen_security", security);
            e.Str("seen_in", seenIn);
        }
    }
    if (beaconLike && rf.hasRssi && rf.freq) CheckRssi(source, t, ssid, bssid, rf, fromScan, out);
}

void WidsEngine::CheckRssi(const std::string& source, int64_t t, const std::string& ssid, const std::string& bssid,
                           const Rf& rf, bool fromScan, std::vector<WidsEvent>& out) {
    // Radiotap dBm and Windows' scan RSSI are measured differently: separate baselines.
    Baseline& b = rssi_[bssid + "@" + std::to_string(rf.freq) + (fromScan ? "#scan" : "")];
    b.last = t;
    double r = rf.rssi;
    if (b.n == 0) {
        b.ema = r;
        b.n = 1;
        b.lastNormal = t;
        return;
    }
    int warm = fromScan ? opt_.rssiWarmScans : opt_.rssiWarmFrames;
    int64_t window = fromScan ? 600000 : (int64_t)opt_.rssiStrikeWindowSec * 1000;
    int64_t gap = fromScan ? 120000 : 20000; // between two alerts for the same AP
    int moveAfter = fromScan ? opt_.rssiMoveScans : opt_.rssiMoveFrames;
    double delta = std::fabs(r - b.ema);
    if (b.n < warm || delta < opt_.rssiJumpDb) {
        b.run = 0;
        b.runSum = 0;
        b.ema = opt_.rssiAlpha * r + (1.0 - opt_.rssiAlpha) * b.ema; // only normal readings move the baseline
        b.n++;
        b.lastNormal = t;
        return;
    }
    b.strikes.push_back(t);
    while (!b.strikes.empty() && t - b.strikes.front() > window) b.strikes.pop_front();
    b.run++;
    b.runSum += r;
    // Two transmitters with one address take turns: the usual level comes back between the
    // jumps. A level that just changes once (you walked off, a door closed) is not that.
    bool interleaved = b.lastNormal > b.strikes.front();
    if ((int)b.strikes.size() >= opt_.rssiStrikes && interleaved && t - b.lastAlert > gap) {
        b.lastAlert = t;
        WidsEvent& e = Add(out, t, WidsSev::Critical, "rssi_spoof_anomaly", "SPOOFED AP?", source, rf);
        e.summary = F("'%s' %s at %d dBm, usually %.0f dBm (%zu jumps): a second transmitter?", ssid.c_str(),
                      bssid.c_str(), rf.rssi, b.ema, b.strikes.size());
        e.Str("ssid", ssid);
        e.Str("bssid", bssid);
        e.Num("observed_dbm", r);
        e.Num("baseline_ema_dbm", std::round(b.ema * 10) / 10, 1);
        e.Num("delta_db", std::round(delta * 10) / 10, 1);
        e.Num("strikes", (double)b.strikes.size());
        e.Num("window_sec", (double)(window / 1000));
        b.strikes.clear();
    }
    if (b.run >= moveAfter) { // the new level lasted: you or the AP moved, so follow it
        double level = b.runSum / b.run;
        WidsEvent& e = Add(out, t, WidsSev::Info, "rssi_baseline_moved", "BASELINE MOVED", source, rf);
        e.summary = F("'%s' %s steady at %.0f dBm (was %.0f): baseline moved", ssid.c_str(), bssid.c_str(), level, b.ema);
        e.Str("ssid", ssid);
        e.Str("bssid", bssid);
        e.Num("old_baseline_dbm", std::round(b.ema * 10) / 10, 1);
        e.Num("new_baseline_dbm", std::round(level * 10) / 10, 1);
        b.ema = level;
        b.run = 0;
        b.runSum = 0;
        b.strikes.clear();
        b.lastNormal = t;
    }
}

void WidsEngine::Probe(const Dot11Frame& f, int64_t t, const std::string& source, const Rf& rf,
                       std::vector<WidsEvent>& out) {
    if (opt_.probes == 0 || !f.hasAddr2) return;
    if (!f.ie.hasSsid || f.ie.ssidHidden || f.ie.ssid.empty()) return; // "any network" probes say nothing
    const std::string& ssid = f.ie.ssid;
    bool trusted = trustedSsids_.count(ssid) > 0;
    if (opt_.probes == 1 && !trusted) return;
    std::string client = WidsMac(f.addr2);
    std::string key = client + "|" + ssid;
    auto it = probeSeen_.find(key);
    if (it != probeSeen_.end() && t - it->second >= 0 && t - it->second < (int64_t)opt_.probeCooldownSec * 1000) return;
    probeSeen_[key] = t;
    bool rnd = IsRandomMac(f.addr2);
    WidsSev sev = trusted && !rnd ? WidsSev::High : (trusted || !rnd) ? WidsSev::Medium : WidsSev::Info;
    WidsEvent& e = Add(out, t, sev, trusted ? "trusted_ssid_probe_leak" : "client_probe_request",
                       trusted ? "PROBE LEAK" : "CLIENT PROBE", source, rf);
    std::string vendor = Vendor(f.addr2);
    e.summary = client + " (" + vendor + ") asks for " + (trusted ? "trusted '" : "'") + ssid + "'";
    e.Str("client_mac", client);
    e.Str("mac_type", rnd ? "randomized" : "static_oui");
    e.Str("vendor", vendor);
    e.Str("probed_ssid", ssid);
    e.Bool("is_trusted_ssid", trusted);
}

void WidsEngine::Deauth(const Dot11Frame& f, int64_t t, const std::string& source, const Rf& rf,
                        std::vector<WidsEvent>& out) {
    bool dis = f.kind == FrameKind::Disassoc;
    if (dis) stats_.disassocs++;
    else stats_.deauths++;
    if (f.isProtected) { // 802.11w: protected deauths can't be forged; only unprotected ones count
        stats_.protectedDrops++;
        return;
    }
    std::string src = WidsMac(f.addr2), dst = WidsMac(f.addr1), bssid = WidsMac(f.addr3);
    int64_t win = (int64_t)opt_.deauthWindowSec * 1000;
    std::string kind = dis ? "D|" : "A|";
    auto hit = [&](const std::string& key, bool many) {
        Burst& b = bursts_[key];
        b.hits.push_back({t, dst});
        b.receivers[dst]++;
        while (!b.hits.empty() && (t - b.hits.front().first > win || t < b.hits.front().first)) {
            auto r = b.receivers.find(b.hits.front().second);
            if (r != b.receivers.end() && --r->second <= 0) b.receivers.erase(r);
            b.hits.pop_front();
        }
        if ((int)b.hits.size() < (many ? opt_.deauthCount * 2 : opt_.deauthCount)) return;
        if (t - b.lastAlert >= 0 && t - b.lastAlert < std::max<int64_t>(win, 60000)) return; // once a minute while it lasts
        size_t rx = b.receivers.size();
        if (many && rx < 3) return; // one receiver: the per-pair rule covers it
        b.lastAlert = t;
        WidsEvent& e = Add(out, t, WidsSev::High, dis ? "disassoc_flood" : "deauth_flood",
                           dis ? "DISASSOC FLOOD" : "DEAUTH FLOOD", source, rf);
        std::string to = many ? F("%zu devices", rx) : dst == kBroadcast ? "everyone (broadcast)" : dst;
        e.summary = F("%zu %s frames in %ds  %s -> %s  reason %u", b.hits.size(), dis ? "disassoc" : "deauth",
                      opt_.deauthWindowSec, src.c_str(), to.c_str(), (unsigned)f.reason);
        e.Str("src_mac", src);
        e.Str("dst_mac", many ? "multiple" : dst);
        e.Str("bssid", bssid);
        e.Str("vendor", Vendor(f.addr2));
        e.Num("frame_count", (double)b.hits.size());
        e.Num("window_sec", opt_.deauthWindowSec);
        e.Num("receivers", (double)rx);
        e.Num("reason_code", f.reason);
        e.Str("reason_text", DeauthReasonText(f.reason));
        e.Bool("broadcast", !many && dst == kBroadcast);
    };
    hit(kind + src + ">" + dst, false);
    hit(kind + src + ">*", true);
}

void WidsEngine::OnFrame(const Dot11Frame& f, int64_t t, const std::string& source, std::vector<WidsEvent>& out,
                         bool truncated) {
    if (!opt_.frameRules) return;
    if (f.badFcs) { // failed checksum: the addresses or SSID may be garbage
        stats_.badFcs++;
        return;
    }
    stats_.frames++;
    Prune(t);
    Rf rf;
    rf.freq = f.freq;
    rf.channel = f.channel;
    rf.hasRssi = f.hasSignal;
    rf.rssi = f.dbm;
    switch (f.kind) {
    case FrameKind::Beacon:
    case FrameKind::ProbeResp: {
        bool beacon = f.kind == FrameKind::Beacon;
        if (beacon) stats_.beacons++;
        else stats_.probeResps++;
        if (!f.hasAddr3) break;
        std::string ssid = f.ie.hasSsid && !f.ie.ssidHidden ? f.ie.ssid : std::string();
        std::string security = truncated ? std::string() : SecurityLabel(f.privacyBit, f.ie);
        int pmf = truncated ? -1 : PmfLevel(f.ie);
        // On 2.4 GHz a beacon can be heard a channel or two away: trust its own DS channel there.
        int apFreq = f.freq;
        if (FreqToBand(f.freq) == 2 && f.ie.dsChannel > 0) apFreq = ChannelToFreq(f.ie.dsChannel, 2);
        ApSeen(source, t, ssid, f.addr3, rf, apFreq, security, pmf, beacon ? "beacon" : "probe_response", false, out);
        break;
    }
    case FrameKind::ProbeReq:
        stats_.probeReqs++;
        Probe(f, t, source, rf, out);
        break;
    case FrameKind::Deauth:
    case FrameKind::Disassoc:
        if (f.hasAddr3) Deauth(f, t, source, rf, out);
        break;
    default: break;
    }
}

void WidsEngine::OnScan(const std::vector<WidsScanAp>& aps, int64_t t, const std::string& source,
                        std::vector<WidsEvent>& out) {
    if (!opt_.scanRules) return;
    stats_.scans++;
    Prune(t);
    for (const WidsScanAp& a : aps) {
        stats_.scanAps++;
        Rf rf;
        rf.freq = a.freq;
        rf.channel = FreqToChannel(a.freq);
        rf.hasRssi = a.rssi < 0;
        rf.rssi = a.rssi;
        ApSeen(source, t, a.hidden ? std::string() : a.ssid, a.bssid, rf, a.freq, a.security, a.pmf, "scan", true, out);
    }
}

// ------------------------------------------------------------------ output
std::string Iso8601Utc(int64_t ms) {
    int64_t s = ms >= 0 ? ms / 1000 : -((-ms + 999) / 1000);
    int msr = (int)(ms - s * 1000);
    int64_t days = s >= 0 ? s / 86400 : -((-s + 86399) / 86400);
    int64_t sod = s - days * 86400;
    // days since 1970-01-01 -> civil date (Howard Hinnant's algorithm)
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int d = (int)(doy - (153 * mp + 2) / 5 + 1);
    int m = (int)(mp < 10 ? mp + 3 : mp - 9);
    if (m <= 2) y++;
    return F("%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", (int)y, m, d, (int)(sod / 3600), (int)(sod / 60 % 60), (int)(sod % 60), msr);
}

std::string JsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    size_t i = 0;
    while (i < s.size()) {
        uint8_t c = (uint8_t)s[i];
        if (c == '"') { o += "\\\""; i++; continue; }
        if (c == '\\') { o += "\\\\"; i++; continue; }
        if (c == '\n') { o += "\\n"; i++; continue; }
        if (c == '\r') { o += "\\r"; i++; continue; }
        if (c == '\t') { o += "\\t"; i++; continue; }
        if (c < 0x20 || c == 0x7F) { o += F("\\u%04x", c); i++; continue; }
        if (c < 0x80) { o.push_back((char)c); i++; continue; }
        // keep valid UTF-8, replace stray bytes so the line stays valid JSON
        int len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        bool ok = len > 0 && i + len <= s.size();
        for (int k = 1; ok && k < len; k++) ok = ((uint8_t)s[i + k] & 0xC0) == 0x80;
        if (ok) { o.append(s, i, (size_t)len); i += (size_t)len; }
        else { o += "?"; i++; }
    }
    return o;
}

std::string WidsJson(const WidsEvent& e, const std::string& sensor, const std::string& hostOs, const std::string& iface) {
    std::string j = "{\"@timestamp\":\"" + Iso8601Utc(e.tMs) + "\"";
    j += ",\"sensor\":\"" + JsonEscape(sensor) + "\"";
    j += ",\"host_os\":\"" + JsonEscape(hostOs) + "\"";
    j += ",\"source\":\"" + JsonEscape(e.source) + "\"";
    if (!iface.empty()) j += ",\"interface\":\"" + JsonEscape(iface) + "\"";
    j += std::string(",\"severity\":\"") + WidsSevName(e.sev) + "\"";
    j += ",\"event_type\":\"" + JsonEscape(e.type) + "\"";
    j += std::string(",\"rf\":{\"band\":\"") + BandName(e.freq) + "\",\"freq_mhz\":" + std::to_string(e.freq);
    if (e.channel) j += ",\"channel\":" + std::to_string(e.channel);
    if (e.hasRssi) j += ",\"rssi_dbm\":" + std::to_string(e.rssi);
    j += "}";
    for (const WidsField& f : e.fields) {
        j += ",\"" + JsonEscape(f.key) + "\":";
        j += f.kind == 's' ? "\"" + JsonEscape(f.value) + "\"" : f.value; // n, b, r: already JSON
    }
    j += ",\"message\":\"" + JsonEscape(e.title + ": " + e.summary) + "\"}";
    return j;
}

std::string WidsDetailText(const WidsEvent& e) {
    std::string s = F("%s  (%s)\n", e.summary.c_str(), e.type.c_str());
    s += std::string("Severity: ") + WidsSevName(e.sev) + "   Seen by: " + e.source + "\n";
    if (e.freq) s += F("Channel: %d  (%s, %d MHz)\n", e.channel, BandName(e.freq), e.freq);
    else if (e.channel) s += F("Channel: %d\n", e.channel);
    if (e.hasRssi) s += F("Signal: %d dBm\n", e.rssi);
    for (const WidsField& f : e.fields) s += f.key + ": " + f.value + "\n";
    if (!s.empty() && s.back() == '\n') s.pop_back();
    return s;
}

// --------------------------------------------------------- capture files
size_t PcapReader::ReadSome(void* dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        size_t r = read_(static_cast<uint8_t*>(dst) + got, n - got);
        if (r == 0) break;
        got += r;
    }
    off_ += got;
    return got;
}

bool PcapReader::Read(void* dst, size_t n) { return ReadSome(dst, n) == n; }

bool PcapReader::Skip(uint64_t n) {
    uint8_t tmp[4096];
    while (n) {
        size_t k = (size_t)std::min<uint64_t>(n, sizeof(tmp));
        if (!Read(tmp, k)) return false;
        n -= k;
    }
    return true;
}

uint32_t PcapReader::U32(const uint8_t* p) const { return swap_ ? Be32(p) : Le32(p); }
uint16_t PcapReader::U16(const uint8_t* p) const { return swap_ ? (uint16_t)((p[0] << 8) | p[1]) : Le16(p); }

bool PcapReader::Begin(std::string& err) {
    err.clear();
    uint8_t h[24];
    if (!Read(h, 4)) {
        err = "the file is empty";
        return false;
    }
    uint32_t magic = Le32(h);
    if (magic == 0x0A0D0D0A) { // pcapng Section Header Block
        ng_ = true;
        uint8_t b[8];
        if (!Read(b, 8)) { err = "the pcapng header is cut short"; return false; }
        uint32_t bom = Le32(b + 4);
        if (bom == 0x1A2B3C4D) swap_ = false;
        else if (bom == 0x4D3C2B1A) swap_ = true;
        else { err = "not a pcapng file (bad byte-order magic)"; return false; }
        uint32_t len = U32(b);
        if (len < 28 || len % 4 || len > (1u << 24)) { err = "damaged pcapng header"; return false; }
        if (!Skip(len - 12)) { err = "the pcapng header is cut short"; return false; }
        return true;
    }
    switch (magic) {
    case 0xA1B2C3D4: swap_ = false; nano_ = false; break;
    case 0xD4C3B2A1: swap_ = true; nano_ = false; break;
    case 0xA1B23C4D: swap_ = false; nano_ = true; break;
    case 0x4D3CB2A1: swap_ = true; nano_ = true; break;
    default: err = "not a pcap or pcapng capture file"; return false;
    }
    if (!Read(h + 4, 20)) { err = "the pcap header is cut short"; return false; }
    dlt_ = (int)(U32(h + 20) & 0xFFFF); // the upper bits may carry FCS details
    return true;
}

bool PcapReader::Next(PcapPacket& p, std::string& err) {
    err.clear();
    const uint32_t kMaxPacket = 1u << 22;
    if (!ng_) {
        uint8_t r[16];
        if (ReadSome(r, 16) < 16) return false; // the end (a capture stopped mid-write ends here too)
        uint32_t sec = U32(r), frac = U32(r + 4), incl = U32(r + 8), orig = U32(r + 12);
        if (incl > kMaxPacket) { err = "damaged packet record"; return false; }
        p.data.resize(incl);
        if (incl && !Read(p.data.data(), incl)) return false;
        p.dlt = dlt_;
        p.origLen = orig;
        p.tUs = (int64_t)sec * 1000000 + (nano_ ? frac / 1000 : frac);
        return true;
    }
    for (;;) {
        uint8_t bh[8];
        if (ReadSome(bh, 8) < 8) return false;
        uint32_t type = U32(bh);
        if (type == 0x0A0D0D0A) { // another section: it says its own byte order
            uint8_t bom[4];
            if (!Read(bom, 4)) return false;
            uint32_t b = Le32(bom);
            if (b == 0x1A2B3C4D) swap_ = false;
            else if (b == 0x4D3C2B1A) swap_ = true;
            else { err = "damaged pcapng section"; return false; }
            uint32_t len = U32(bh + 4);
            if (len < 28 || len % 4 || len > (1u << 24) || !Skip(len - 12)) { err = "damaged pcapng section"; return false; }
            ifaces_.clear();
            continue;
        }
        uint32_t len = U32(bh + 4);
        if (len < 12 || len % 4 || len > kMaxPacket + 64) { err = "damaged pcapng block"; return false; }
        buf_.resize(len - 8);
        if (!Read(buf_.data(), len - 8)) return false;
        const uint8_t* b = buf_.data();
        size_t bl = len - 12;
        if (type == 1) { // Interface Description Block
            if (bl < 8) { err = "damaged interface block"; return false; }
            Iface ifc;
            ifc.dlt = U16(b);
            ifc.snap = U32(b + 4);
            for (size_t o = 8; o + 4 <= bl;) {
                uint16_t code = U16(b + o), ol = U16(b + o + 2);
                if (code == 0 || o + 4 + ol > bl) break;
                if (code == 9 && ol >= 1) { // if_tsresol
                    uint8_t v = b[o + 4];
                    int64_t units = 1;
                    if (v & 0x80) units = (int64_t)1 << std::min(62, (int)(v & 0x7F));
                    else for (int i = 0; i < std::min(18, (int)v); i++) units *= 10;
                    ifc.unitsPerSec = std::max<int64_t>(1, units);
                }
                o += 4 + ((ol + 3u) & ~3u);
            }
            ifaces_.push_back(ifc);
            if (dlt_ < 0) dlt_ = ifc.dlt;
            continue;
        }
        if (type == 6 || type == 2) { // Enhanced Packet Block / old Packet Block
            if (bl < 20) { err = "damaged packet block"; return false; }
            uint32_t id = type == 6 ? U32(b) : U16(b);
            uint64_t ts = ((uint64_t)U32(b + 4) << 32) | U32(b + 8);
            uint32_t cap = U32(b + 12), orig = U32(b + 16);
            if (20 + (size_t)cap > bl) { err = "damaged packet block"; return false; }
            if (id >= ifaces_.size()) { err = "packet for an interface the file never described"; return false; }
            const Iface& ifc = ifaces_[id];
            uint64_t u = (uint64_t)ifc.unitsPerSec;
            if (u == 1000000) p.tUs = (int64_t)ts;
            else if (u <= 1000000000000ULL) p.tUs = (int64_t)(ts / u * 1000000 + (ts % u) * 1000000 / u);
            else p.tUs = (int64_t)((long double)ts * 1000000.0L / (long double)u);
            p.data.assign(b + 20, b + 20 + cap);
            p.dlt = ifc.dlt;
            p.origLen = orig;
            return true;
        }
        if (type == 3) { // Simple Packet Block: interface 0, no time
            if (bl < 4 || ifaces_.empty()) { err = "damaged simple packet block"; return false; }
            uint32_t orig = U32(b);
            size_t cap = std::min<size_t>(orig, bl - 4);
            if (ifaces_[0].snap) cap = std::min<size_t>(cap, ifaces_[0].snap);
            p.data.assign(b + 4, b + 4 + cap);
            p.dlt = ifaces_[0].dlt;
            p.origLen = orig;
            p.tUs = 0;
            return true;
        }
        // name resolution, statistics, decryption secrets...: not needed
    }
}

std::vector<uint8_t> MakePcap(int dlt, const std::vector<PcapPacket>& pkts) {
    std::vector<uint8_t> out;
    auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; i++) out.push_back((uint8_t)(v >> (8 * i))); };
    auto u16 = [&](uint16_t v) { out.push_back((uint8_t)v); out.push_back((uint8_t)(v >> 8)); };
    u32(0xA1B2C3D4);
    u16(2);
    u16(4);
    u32(0);
    u32(0);
    u32(262144);
    u32((uint32_t)dlt);
    for (const PcapPacket& p : pkts) {
        u32((uint32_t)(p.tUs / 1000000));
        u32((uint32_t)(p.tUs % 1000000));
        u32((uint32_t)p.data.size());
        u32(p.origLen ? p.origLen : (uint32_t)p.data.size());
        out.insert(out.end(), p.data.begin(), p.data.end());
    }
    return out;
}

int Dot11Dlt(int dlt, const uint8_t* d, size_t n, size_t& skip) {
    skip = 0;
    switch (dlt) {
    case 105:
    case 127: return dlt;
    case 119: { // Prism: msgcode, msglen (host order, normally 144)
        if (n < 8) return -1;
        uint32_t l = Le32(d + 4);
        if (l < 8 || l > n) l = 144;
        if (l > n) return -1;
        skip = l;
        return 105;
    }
    case 163: { // AVS: version, length (big-endian)
        if (n < 8) return -1;
        uint32_t l = Be32(d + 4);
        if (l < 8 || l > n) return -1;
        skip = l;
        return 105;
    }
    case 192: { // PPI: version, flags, length, link type of what follows (little-endian)
        if (n < 8) return -1;
        uint16_t l = Le16(d + 2);
        uint32_t inner = Le32(d + 4);
        if (l < 8 || l > n || (inner != 105 && inner != 127)) return -1;
        skip = l;
        return (int)inner;
    }
    default: return -1;
    }
}

WidsFileResult WidsCheckFile(PcapReader& r, const WidsOptions& o, const WidsEngine::VendorFn& vendor,
                             const std::string& source, const std::function<bool(uint64_t)>& progress) {
    WidsFileResult res;
    std::string err;
    if (!r.Begin(err)) {
        res.error = err;
        return res;
    }
    WidsEngine eng;
    eng.Configure(o);
    eng.SetVendorLookup(vendor);
    PcapPacket p;
    bool stopped = false;
    while (r.Next(p, err)) {
        res.packets++;
        if (res.dlt < 0) res.dlt = p.dlt;
        int64_t ms = p.tUs / 1000;
        if (res.packets == 1 || ms < res.firstMs) res.firstMs = ms;
        res.lastMs = std::max(res.lastMs, ms);
        size_t skip = 0;
        int d = Dot11Dlt(p.dlt, p.data.data(), p.data.size(), skip);
        Dot11Frame f;
        if (d >= 0 && ParseDot11(d, p.data.data() + skip, p.data.size() - skip, f)) {
            res.wifiFrames++;
            eng.OnFrame(f, ms, source, res.events, p.data.size() < p.origLen);
        } else {
            res.otherFrames++;
        }
        if (progress && res.packets % 512 == 0 && !progress(r.Offset())) {
            stopped = true;
            break;
        }
    }
    if (stopped) res.error = "stopped";
    else if (!err.empty()) res.error = res.packets ? F("damaged after %llu packets: %s", (unsigned long long)res.packets, err.c_str()) : err;
    res.stats = eng.GetStats();
    return res;
}

std::string WidsFileSummary(const WidsFileResult& r, const std::string& name) {
    std::string s = name + "\n";
    if (r.packets == 0) return s + (r.error.empty() ? "It has no packets." : "Could not read it: " + r.error);
    double secs = (double)(r.lastMs - r.firstMs) / 1000.0;
    s += F("%llu packets, %llu Wi-Fi frames, %.0f s\n", (unsigned long long)r.packets, (unsigned long long)r.wifiFrames, secs);
    if (r.wifiFrames == 0) {
        if (r.dlt == 1) s += "This is an Ethernet capture (a PC's own traffic). WIDS needs\nWi-Fi frames from monitor mode (link type 105 or 127).";
        else s += F("No Wi-Fi frames (link type %d). WIDS needs a monitor-mode capture.", r.dlt);
        return s;
    }
    int n[5] = {0, 0, 0, 0, 0};
    for (const WidsEvent& e : r.events) n[(int)e.sev]++;
    if (r.events.empty()) s += "Nothing suspicious found.";
    else s += F("%d CRITICAL  %d HIGH  %d MEDIUM  %d LOW  %d INFO", n[4], n[3], n[2], n[1], n[0]);
    if (r.stats.protectedDrops || r.stats.badFcs)
        s += F("\nSkipped %llu PMF-protected deauths, %llu bad-checksum frames", (unsigned long long)r.stats.protectedDrops,
               (unsigned long long)r.stats.badFcs);
    if (!r.error.empty()) s += "\nNote: " + r.error;
    return s;
}

// ------------------------------------------------------ the built-in sample
namespace {
using Bytes = std::vector<uint8_t>;

struct Mac {
    uint8_t b[6];
};
Mac M(const char* s) {
    Mac m{};
    unsigned v[6] = {0, 0, 0, 0, 0, 0};
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == 6)
        for (int i = 0; i < 6; i++) m.b[i] = (uint8_t)v[i];
    return m;
}

// Radiotap: flags, channel, dBm signal (15 bytes)
Bytes Radio(int freq, int dbm, uint8_t flags = 0) {
    uint16_t chf = freq < 3000 ? 0x00A0 : 0x0140; // 2 GHz CCK/OFDM or 5 GHz OFDM
    return Bytes{0, 0, 15, 0, 0x2A, 0, 0, 0, flags, 0, (uint8_t)freq, (uint8_t)(freq >> 8), (uint8_t)chf,
                 (uint8_t)(chf >> 8), (uint8_t)(int8_t)dbm};
}

void Hdr(Bytes& b, uint8_t fc0, uint8_t fc1, const Mac& a1, const Mac& a2, const Mac& a3, int seq) {
    b.push_back(fc0);
    b.push_back(fc1);
    b.push_back(0x3A);
    b.push_back(0x01);
    b.insert(b.end(), a1.b, a1.b + 6);
    b.insert(b.end(), a2.b, a2.b + 6);
    b.insert(b.end(), a3.b, a3.b + 6);
    b.push_back((uint8_t)((seq & 0x0F) << 4));
    b.push_back((uint8_t)((seq >> 4) & 0xFF));
}

void Ie(Bytes& b, int id, const Bytes& body) {
    b.push_back((uint8_t)id);
    b.push_back((uint8_t)body.size());
    b.insert(b.end(), body.begin(), body.end());
}

Bytes Rsn(std::initializer_list<int> akms, uint16_t caps) {
    Bytes r = {1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, (uint8_t)akms.size(), 0};
    for (int a : akms) { r.push_back(0x00); r.push_back(0x0F); r.push_back(0xAC); r.push_back((uint8_t)a); }
    r.push_back((uint8_t)caps);
    r.push_back((uint8_t)(caps >> 8));
    return r;
}

enum class Sec { Open, Wep, Wpa1, Rsn };

// Beacon (or probe response to `to`): ssid, channel, security (RSN element for Sec::Rsn).
Bytes ApFrame(bool beacon, const Mac& bssid, const Mac& to, const char* ssid, int freq, int dbm, const Bytes& rsn, int seq,
              uint8_t rtFlags = 0, Sec sec = Sec::Rsn) {
    if (sec == Sec::Rsn && rsn.empty()) sec = Sec::Open;
    Bytes b = Radio(freq, dbm, rtFlags);
    Hdr(b, beacon ? 0x80 : 0x50, 0, to, bssid, bssid, seq);
    for (int i = 0; i < 8; i++) b.push_back((uint8_t)(seq * 7 + i));      // timestamp
    b.push_back(0x64);                                                     // beacon interval 100 TU
    b.push_back(0x00);
    b.push_back((uint8_t)(0x01 | (sec == Sec::Open ? 0 : 0x10)));         // ESS (+ privacy)
    b.push_back(0x04);
    Ie(b, 0, Bytes(ssid, ssid + strlen(ssid)));
    Ie(b, 1, Bytes{0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24});
    Ie(b, 3, Bytes{(uint8_t)FreqToChannel(freq)});
    if (sec == Sec::Rsn) Ie(b, 48, rsn);
    if (sec == Sec::Wpa1) // Microsoft WPA element: TKIP, PSK
        Ie(b, 221, Bytes{0x00, 0x50, 0xF2, 0x01, 0x01, 0x00, 0x00, 0x50, 0xF2, 0x02, 0x01, 0x00, 0x00, 0x50, 0xF2, 0x02,
                         0x01, 0x00, 0x00, 0x50, 0xF2, 0x02});
    if (rtFlags & 0x10) for (int i = 0; i < 4; i++) b.push_back(0xEE);    // FCS
    return b;
}

Bytes ProbeReq(const Mac& client, const char* ssid, int freq, int dbm, int seq) {
    Mac bc = M("ff:ff:ff:ff:ff:ff");
    Bytes b = Radio(freq, dbm);
    Hdr(b, 0x40, 0, bc, client, bc, seq);
    Ie(b, 0, Bytes(ssid, ssid + strlen(ssid)));
    Ie(b, 1, Bytes{0x02, 0x04, 0x0B, 0x16});
    return b;
}

Bytes Kick(bool disassoc, bool prot, const Mac& from, const Mac& to, const Mac& bssid, int reason, int freq, int dbm, int seq) {
    Bytes b = Radio(freq, dbm);
    Hdr(b, disassoc ? 0xA0 : 0xC0, prot ? 0x40 : 0x00, to, from, bssid, seq);
    if (prot) for (int i = 0; i < 18; i++) b.push_back((uint8_t)(0x5A ^ (i * 29 + seq))); // CCMP header + data + MIC
    else { b.push_back((uint8_t)reason); b.push_back(0); }
    return b;
}
} // namespace

std::vector<WidsTrust> WidsSampleTrusted() {
    std::vector<WidsTrust> t(3);
    t[0] = {"a0:40:a0:5c:21:7d", false, "HOME-NETWORK", {2437}};
    t[1] = {"a0:40:a0:5c:21:7e", false, "HOME-NETWORK-5G", {5180}};
    t[2] = {"b4:fb:e4:62:a8:1", true, "OfficeNet", {5745}};
    return t;
}

std::vector<PcapPacket> WidsSamplePackets() {
    const int64_t t0 = 1796126400000LL; // 2026-12-01 12:00:00 UTC
    std::vector<std::pair<int64_t, Bytes>> fr;
    const Mac home = M("a0:40:a0:5c:21:7d"), office = M("b4:fb:e4:62:a8:10"), coffee = M("00:18:0a:7b:33:c1"),
              twin = M("da:a1:19:4e:22:90"), karma = M("02:13:37:c0:ff:ee"), pc = M("8c:ec:4b:5a:10:23"),
              phone = M("5a:22:c3:10:9b:01"), tablet = M("6e:01:a4:77:52:3c"), sky = M("24:a4:3c:9e:10:42"),
              junk = M("13:37:00:00:00:01"), printer = M("00:1b:a9:3c:7e:51"), cam = M("28:57:be:0a:6c:19"),
              bc = M("ff:ff:ff:ff:ff:ff");
    const Bytes homeRsn = Rsn({2, 8}, 0x0080);   // WPA2/WPA3, PMF optional
    const Bytes officeRsn = Rsn({1}, 0x0000);    // WPA2-Enterprise, PMF off
    const int wob[8] = {0, -1, 1, -2, 2, 0, -1, 1};
    int seq = 100;
    // 0-6.4 s: the real HOME-NETWORK beacons ten times a second; OfficeNet and a cafe nearby
    for (int i = 0; i <= 64; i++) {
        fr.push_back({i * 100, ApFrame(true, home, bc, "HOME-NETWORK", 2437, -46 + wob[i % 8], homeRsn, seq++)});
        if (i % 8 == 3) fr.push_back({i * 100 + 30, ApFrame(true, office, bc, "OfficeNet", 5745, -69 + wob[i % 8], officeRsn, seq++)});
        if (i % 8 == 5) fr.push_back({i * 100 + 60, ApFrame(true, coffee, bc, "CoffeeHouse Guest", 2462, -63, Bytes(), seq++)});
        // an old printer still on WEP, and a camera on WPA1 (TKIP)
        if (i % 8 == 1) fr.push_back({i * 100 + 30, ApFrame(true, printer, bc, "OldPrinter", 2412, -71, Bytes(), seq++, 0, Sec::Wep)});
        if (i % 8 == 7) fr.push_back({i * 100 + 70, ApFrame(true, cam, bc, "Legacy-Cam", 2462, -77, Bytes(), seq++, 0, Sec::Wpa1)});
    }
    // 5.5 s: OfficeNet's address turns up on 5260 MHz, but its trusted line allows 5745 only
    for (int i = 0; i < 3; i++) fr.push_back({5500 + i * 100, ApFrame(true, office, bc, "OfficeNet", 5260, -70, officeRsn, seq++)});
    fr.push_back({1250, ProbeReq(tablet, "CoffeeHouse Guest", 2462, -58, seq++)}); // untrusted name
    fr.push_back({1300, ProbeReq(phone, "", 2437, -52, seq++)});                   // "any network": says nothing
    // 4.0 s: an evil twin - the same name, open, from another (made-up) address
    for (int i = 0; i < 5; i++) fr.push_back({4005 + i * 100, ApFrame(true, twin, bc, "HOME-NETWORK", 2437, -38, Bytes(), seq++)});
    // 4.45 s: a KARMA-style probe response for the 5 GHz home network
    fr.push_back({4450, ApFrame(false, karma, pc, "HOME-NETWORK-5G", 2437, -40, Bytes(), seq++)});
    // 4.55 s: someone copies HOME-NETWORK's own address, open and much louder, between the real beacons
    for (int i = 0; i < 4; i++) fr.push_back({4550 + i * 200, ApFrame(true, home, bc, "HOME-NETWORK", 2437, -15, Bytes(), seq++)});
    // 6.5 s: 40 deauths "from" the router to the PC
    for (int i = 0; i < 40; i++) fr.push_back({6500 + i * 25, Kick(false, false, home, pc, home, 7, 2437, -15, seq++)});
    // 7.6 s: disassociations sprayed at 12 devices, two each
    for (int i = 0; i < 24; i++) {
        Mac v = M("02:00:5e:10:00:01");
        v.b[5] = (uint8_t)(1 + i % 12);
        fr.push_back({7600 + i * 12, Kick(true, false, home, v, home, 8, 2437, -15, seq++)});
    }
    // 8.0 s: a WPA3 network kicks a device with protected (PMF) deauths: real, so not counted
    Mac dev = M("02:00:5e:10:00:0d");
    for (int i = 0; i < 20; i++) fr.push_back({8000 + i * 25, Kick(false, true, sky, dev, sky, 0, 6135, -57, seq++)});
    // 8.6 s: devices ask for the home networks by name
    fr.push_back({8600, ProbeReq(pc, "HOME-NETWORK", 2437, -44, seq++)});
    fr.push_back({8650, ProbeReq(pc, "HOME-NETWORK", 2437, -44, seq++)}); // again: already reported
    fr.push_back({8700, ProbeReq(phone, "HOME-NETWORK-5G", 2437, -52, seq++)});
    // 8.8 s: a damaged beacon (bad checksum) with a garbage address: skipped
    fr.push_back({8800, ApFrame(true, junk, bc, "HOME-NETWORK", 2437, -70, Bytes(), seq++, 0x50)});
    fr.push_back({9000, ProbeReq(tablet, "CoffeeHouse Guest", 2462, -58, seq++)});
    std::stable_sort(fr.begin(), fr.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<PcapPacket> out;
    for (auto& [ms, bytes] : fr) {
        PcapPacket p;
        p.dlt = 127;
        p.tUs = (t0 + ms) * 1000;
        p.origLen = (uint32_t)bytes.size();
        p.data = std::move(bytes);
        out.push_back(std::move(p));
    }
    return out;
}

} // namespace wp
