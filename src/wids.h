// WIDS: passive wireless intrusion detection (it only listens; it never transmits).
// This file and wids.cpp use no Windows APIs, so WinPager, test_core and the Linux
// sensor (tools/wids/linux) all run the same rules.
//
// Rules (event_type in the NDJSON log):
//   unauthorized_ap_bssid    a trusted SSID sent by a BSSID that is not on the trusted list
//                            (beacons, probe responses - KARMA/MANA answer every probe - and scans)
//   unknown_bssid_detected   strict allowlist mode: any access point whose BSSID is not on the
//                            trusted list, whatever its name (hidden ones too)
//   weak_ap_security         an access point nearby is OPEN, WEP or WPA1 (no WPA2/WPA3)
//   ap_channel_mismatch      a trusted BSSID on a frequency its trusted line doesn't allow
//   security_mismatch        a trusted BSSID now advertises different security (e.g. WPA2 -> OPEN)
//   rssi_spoof_anomaly       a trusted BSSID's signal jumps far from its baseline again and again
//                            (a second transmitter copying its MAC address: an evil twin)
//   rssi_baseline_moved      the jump lasted, so the baseline moved with it (you or the AP moved)
//   pmf_disabled_audit / pmf_optional_audit / rsn_missing_audit
//                            802.11w Protected Management Frames off / optional / no WPA2-3 at all
//   deauth_flood / disassoc_flood
//                            many unprotected deauth/disassoc frames from one sender
//   trusted_ssid_probe_leak / client_probe_request
//                            a device asks for a network by name (its saved-network list leaks)
#pragma once
#include "wifi_parse.h"
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace wp {

enum class WidsSev { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };
const char* WidsSevName(WidsSev s); // NDJSON "severity": info low medium high critical
const char* WidsSevTag(WidsSev s);  // pager list: INFO LOW MED HIGH CRIT

struct WidsField {
    std::string key, value;
    char kind = 's'; // 's' text, 'n' number (value is JSON-ready), 'b' true / false, 'r' raw JSON (an array)
};

struct WidsEvent {
    int64_t tMs = 0;          // unix time in milliseconds (the packet's own time for pcap files)
    WidsSev sev = WidsSev::Info;
    std::string type;         // NDJSON event_type, e.g. unauthorized_ap_bssid
    std::string title;        // pager title, e.g. ROGUE AP
    std::string summary;      // one line for people
    std::string source;       // scan, capture, pcap, sample
    int freq = 0;             // MHz, 0 = unknown
    int channel = 0;          // 0 = unknown
    bool hasRssi = false;
    int rssi = 0;
    std::vector<WidsField> fields;
    void Str(const std::string& k, const std::string& v);
    void Num(const std::string& k, double v, int decimals = 0);
    void Bool(const std::string& k, bool v);
    void Raw(const std::string& k, const std::string& json);
    std::string Get(const std::string& k) const; // "" when missing
};

// Trusted access points, one per line: "aa:bb:cc:dd:ee:ff  SSID". A BSSID ending in *
// ("aa:bb:cc:dd:ee:*") trusts every BSSID that starts that way (an AP with one MAC per band).
// "freq=2437,5180" between the BSSID and the SSID locks it to those frequencies (MHz):
// heard anywhere else = ap_channel_mismatch. Leave it out for routers on automatic channel.
struct WidsTrust {
    std::string bssid;     // lower case with colons; the part before * when wildcard
    bool wildcard = false;
    std::string ssid;
    std::vector<int> freqs; // allowed MHz; empty = any
};
// false for blank lines, # comments and bad lines (why says what is wrong; empty for blanks/comments)
bool ParseTrustLine(const std::string& line, WidsTrust& out, std::string* why = nullptr);
std::vector<WidsTrust> ParseTrustText(const std::string& text, std::vector<std::string>* problems = nullptr);
std::string TrustLine(const WidsTrust& t); // back to "aa:bb:cc:dd:ee:ff  [freq=...  ]SSID"
bool SameTrust(const WidsTrust& a, const WidsTrust& b); // same address(es) and name (freqs aside)
int ChannelToFreq(int channel, int band); // band 2, 5 or 6 (GHz); 0 if not a channel there
std::string WidsMac(const uint8_t* m);     // "aa:bb:cc:dd:ee:ff"
bool IsRandomMac(const uint8_t* m);        // locally administered bit (0x02): a randomized / made-up address

struct WidsOptions {
    bool scanRules = true;        // check Wi-Fi scan results (WinPager)
    bool frameRules = true;       // check captured 802.11 frames
    int deauthCount = 10;         // deauth/disassoc frames from one sender to one receiver ...
    int deauthWindowSec = 5;      // ... within this many seconds = a flood
    double rssiAlpha = 0.08;      // baseline smoothing (small = slow, ignores fading)
    double rssiJumpDb = 22;       // a reading this far from the baseline is a strike
    int rssiWarmFrames = 25;      // beacons heard before judging (frames)
    int rssiWarmScans = 8;        // scans before judging (Windows scans)
    int rssiStrikes = 3;          // strikes inside the window = alert
    int rssiStrikeWindowSec = 10; // frames; scans use 10 minutes
    int rssiMoveFrames = 30;      // strikes in a row (no normal reading between) = the AP / you moved:
    int rssiMoveScans = 6;        //   adopt the new level instead of alerting forever
    bool pmfAudit = true;
    bool weakAps = true;          // report OPEN / WEP / WPA1 access points nearby
    bool strictAllowlist = false; // report every BSSID that is not on the trusted list
    int probes = 1;               // client probes: 0 ignore, 1 trusted SSIDs only, 2 every named probe
    int probeCooldownSec = 300;   // the same device + SSID is reported once per this many seconds
    std::vector<WidsTrust> trusted;
};

// One access point from a Wi-Fi scan (WinPager fills it from the Windows scan list).
struct WidsScanAp {
    std::string ssid;
    bool hidden = false;
    uint8_t bssid[6]{};
    int freq = 0, rssi = 0;
    std::string security; // SecurityLabel()
    int pmf = -1;         // PmfLevel(), -1 = not known
};

class WidsEngine {
public:
    using VendorFn = std::function<std::string(const uint8_t*)>;
    struct Stats {
        uint64_t frames = 0, beacons = 0, probeReqs = 0, probeResps = 0, deauths = 0, disassocs = 0;
        uint64_t protectedDrops = 0; // PMF-protected deauth/disassoc: can't be forged, not counted
        uint64_t badFcs = 0;         // frames that failed their checksum: skipped
        uint64_t scans = 0, scanAps = 0, events = 0;
    };

    // New options keep what was learned (baselines); a changed trusted list also forgets
    // which rogue / PMF findings were already reported, so they are reported again.
    void Configure(const WidsOptions& o);
    const WidsOptions& Options() const { return opt_; }
    void SetVendorLookup(VendorFn fn) { vendor_ = std::move(fn); }
    void Reset();

    // truncated: the capture kept only the start of the frame (snap length), so its
    // security fields may be missing and are not judged.
    void OnFrame(const Dot11Frame& f, int64_t tMs, const std::string& source, std::vector<WidsEvent>& out,
                 bool truncated = false);
    void OnScan(const std::vector<WidsScanAp>& aps, int64_t tMs, const std::string& source, std::vector<WidsEvent>& out);

    // 0 = SSID not trusted, 1 = trusted SSID from a trusted BSSID, 2 = trusted SSID from an unknown BSSID
    int TrustOf(const std::string& ssid, const std::string& bssidLower) const;
    // The trusted line for this name and address (an exact BSSID before a wildcard), or nullptr.
    const WidsTrust* Match(const std::string& ssid, const std::string& bssidLower) const;
    bool BssidListed(const std::string& bssidLower) const; // on the list under any name
    bool IsTrustedSsid(const std::string& ssid) const { return trustedSsids_.count(ssid) > 0; }
    const Stats& GetStats() const { return stats_; }

private:
    struct Rf {
        int freq = 0, channel = 0;
        bool hasRssi = false;
        int rssi = 0;
    };
    struct Baseline {
        double ema = 0;
        int n = 0;
        std::deque<int64_t> strikes; // times of recent strikes
        int run = 0;                 // strikes in a row
        double runSum = 0;
        int64_t lastAlert = INT64_MIN / 2, lastNormal = INT64_MIN / 2, last = 0;
    };
    struct Burst {
        std::deque<std::pair<int64_t, std::string>> hits; // time, receiver
        std::map<std::string, int> receivers;              // receiver -> hits in the window
        int64_t lastAlert = INT64_MIN / 2;
    };
    // apFreq: the frequency the AP says it is on (2.4 GHz beacons can be heard a channel away)
    void ApSeen(const std::string& source, int64_t t, const std::string& ssid, const uint8_t* bssid, const Rf& rf,
                int apFreq, const std::string& security, int pmf, const char* seenIn, bool fromScan,
                std::vector<WidsEvent>& out);
    void CheckRssi(const std::string& source, int64_t t, const std::string& ssid, const std::string& bssid,
                   const Rf& rf, bool fromScan, std::vector<WidsEvent>& out);
    void Probe(const Dot11Frame& f, int64_t t, const std::string& source, const Rf& rf, std::vector<WidsEvent>& out);
    void Deauth(const Dot11Frame& f, int64_t t, const std::string& source, const Rf& rf, std::vector<WidsEvent>& out);
    void Prune(int64_t t);
    std::string Vendor(const uint8_t* m) const;
    WidsEvent& Add(std::vector<WidsEvent>& out, int64_t t, WidsSev sev, const char* type, const char* title,
                   const std::string& source, const Rf& rf);

    WidsOptions opt_;
    VendorFn vendor_;
    std::set<std::string> trustedSsids_;
    std::set<std::string> reportedRogue_, reportedPmf_, reportedSecurity_, reportedUnknown_, reportedWeak_,
        reportedChannel_;
    std::map<std::string, std::string> firstSecurity_; // trusted BSSID -> security first seen
    std::map<std::string, Baseline> rssi_;             // bssid@freq(#scan)
    std::map<std::string, Burst> bursts_;              // D|src>dst and D|src>*
    std::map<std::string, int64_t> probeSeen_;         // client|ssid -> last report
    int64_t lastPrune_ = 0;
    Stats stats_;
};

std::string Iso8601Utc(int64_t ms);   // 2026-12-18T16:50:12.418Z
std::string JsonEscape(const std::string& s);
const char* BandName(int freqMHz);    // "2.4GHz" "5GHz" "6GHz" "unknown"
const char* DeauthReasonText(int code);
// One NDJSON line (no newline). sensor/hostOs/iface describe who saw it.
std::string WidsJson(const WidsEvent& e, const std::string& sensor, const std::string& hostOs, const std::string& iface);
// Several lines for the pager's detail box.
std::string WidsDetailText(const WidsEvent& e);

// ---- reading capture files: classic pcap (any byte order, micro or nanoseconds) and pcapng
struct PcapPacket {
    int dlt = -1;          // link type
    int64_t tUs = 0;       // unix time in microseconds
    uint32_t origLen = 0;
    std::vector<uint8_t> data;
};

class PcapReader {
public:
    using ReadFn = std::function<size_t(uint8_t*, size_t)>; // fills up to n bytes, returns how many (0 = end)
    explicit PcapReader(ReadFn fn) : read_(std::move(fn)) {}
    bool Begin(std::string& err);                // reads and checks the file header
    bool Next(PcapPacket& p, std::string& err);  // false at the end (err empty) or when damaged (err set)
    bool IsPcapng() const { return ng_; }
    uint64_t Offset() const { return off_; }

private:
    bool Read(void* dst, size_t n);
    bool Skip(uint64_t n);
    size_t ReadSome(void* dst, size_t n);
    uint32_t U32(const uint8_t* p) const;
    uint16_t U16(const uint8_t* p) const;
    ReadFn read_;
    uint64_t off_ = 0;
    bool ng_ = false, swap_ = false, nano_ = false;
    int dlt_ = -1;
    struct Iface { int dlt = -1; uint32_t snap = 0; int64_t unitsPerSec = 1000000; };
    std::vector<Iface> ifaces_;
    std::vector<uint8_t> buf_;
};

// Classic pcap file bytes (microsecond times) - the built-in sample and tests.
std::vector<uint8_t> MakePcap(int dlt, const std::vector<PcapPacket>& pkts);

// Prism (119), AVS (163) and PPI (192) captures carry raw 802.11 after their own header:
// returns the link type ParseDot11 understands (105 or 127) and how many bytes to skip, or -1.
int Dot11Dlt(int dlt, const uint8_t* d, size_t n, size_t& skip);

struct WidsFileResult {
    std::string error;
    int dlt = -1;                 // first link type in the file
    uint64_t packets = 0, wifiFrames = 0, otherFrames = 0;
    int64_t firstMs = 0, lastMs = 0;
    std::vector<WidsEvent> events;
    WidsEngine::Stats stats;
};
// Runs every packet of a capture file through a fresh engine. progress(bytes so far)
// may return false to stop early.
WidsFileResult WidsCheckFile(PcapReader& r, const WidsOptions& o, const WidsEngine::VendorFn& vendor,
                             const std::string& source, const std::function<bool(uint64_t)>& progress = nullptr);
std::string WidsFileSummary(const WidsFileResult& r, const std::string& name); // a few lines for people

// The built-in sample: made-up 802.11 frames (radiotap, link type 127) that set off every
// rule above, with made-up addresses only. Use WidsSampleTrusted() as its trusted list.
std::vector<PcapPacket> WidsSamplePackets();
std::vector<WidsTrust> WidsSampleTrusted();

} // namespace wp
