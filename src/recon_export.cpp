// Recon exports (see recon_export.h). Pure text work, unit tested in test_core.
#include "recon_export.h"
#include "common.h"
#include <algorithm>
#include <cstring>
#include <ctime>

namespace wp {

std::string CsvField(const std::string& s) {
    bool quote = s.find_first_of(",\"\r\n") != std::string::npos ||
                 (!s.empty() && (s.front() == ' ' || s.back() == ' '));
    if (!quote) return s;
    std::string r = "\"";
    for (char c : s) {
        if (c == '"') r += "\"\"";
        else r += c;
    }
    return r + "\"";
}

std::string CsvText(const std::string& s) {
    if (!s.empty() && strchr("=+-@\t\r", s[0])) return CsvField("'" + s);
    return CsvField(s);
}

std::string JsonString(const std::string& s) {
    std::string r = "\"";
    for (unsigned char c : s) {
        switch (c) {
        case '"': r += "\\\""; break;
        case '\\': r += "\\\\"; break;
        case '\b': r += "\\b"; break;
        case '\f': r += "\\f"; break;
        case '\n': r += "\\n"; break;
        case '\r': r += "\\r"; break;
        case '\t': r += "\\t"; break;
        default:
            if (c < 0x20 || c == 0x7F) r += Fmt("\\u%04x", c);
            else r += (char)c;
        }
    }
    return r + "\"";
}

std::string IsoTime(int64_t t) {
    if (t <= 0) return "";
    std::time_t tt = (std::time_t)t;
    std::tm tm{};
    localtime_s(&tm, &tt);
    char b[32];
    strftime(b, sizeof(b), "%Y-%m-%dT%H:%M:%S", &tm);
    return b;
}

std::string OuiPrefix(const std::string& bssid) { return bssid.size() >= 8 ? ToUpper(bssid.substr(0, 8)) : bssid; }

std::string BandText(int band) {
    return band == 2 ? "2.4" : band == 5 ? "5" : band == 6 ? "6" : "?";
}

namespace {

std::string JsonNumOrNull(int v) { return v < 0 ? "null" : std::to_string(v); }

// One AP as a JSON object; `pad` goes before every line after the first.
std::string ApJson(const ApInfo& a, const std::string& pad) {
    std::string p = pad + "  ";
    std::string r = "{\n";
    auto field = [&](const char* k, const std::string& v, bool last = false) {
        r += p + "\"" + k + "\": " + v + (last ? "\n" : ",\n");
    };
    field("bssid", JsonString(a.bssidStr));
    field("ssid", JsonString(a.ssid));
    field("hidden", a.hidden ? "true" : "false");
    field("oui", JsonString(OuiPrefix(a.bssidStr)));
    field("vendor", JsonString(a.vendor));
    field("vendor_long", JsonString(a.vendorLong));
    field("channel", std::to_string(a.channel));
    field("band_ghz", BandText(a.band) == "?" ? "null" : BandText(a.band));
    field("freq_mhz", std::to_string(a.freqMHz));
    field("rssi_dbm", std::to_string(a.rssi));
    field("quality", std::to_string(a.quality));
    field("security", JsonString(a.security));
    field("akm", JsonString(a.akm));
    field("phy", JsonString(a.phy));
    field("beacon_ms", std::to_string(a.beaconMs));
    field("stations", JsonNumOrNull(a.stations));
    field("utilization_pct", JsonNumOrNull(a.utilPct));
    field("country", JsonString(a.country));
    field("connected", a.connected ? "true" : "false");
    field("first_seen", JsonString(IsoTime(a.firstSeen)));
    field("last_seen", JsonString(IsoTime(a.lastSeen)));
    field("times_seen", std::to_string(a.timesSeen), true);
    return r + pad + "}";
}

} // namespace

std::string ReconCsv(const std::vector<ApInfo>& aps) {
    std::string csv = "bssid,ssid,hidden,oui,vendor,channel,band_ghz,freq_mhz,rssi_dbm,quality,security,akm,phy,"
                      "connected,first_seen,last_seen,times_seen\r\n";
    for (const ApInfo& a : aps) {
        csv += CsvText(a.bssidStr) + "," + CsvText(a.ssid) + "," + (a.hidden ? "1" : "0") + "," +
               CsvText(OuiPrefix(a.bssidStr)) + "," + CsvText(a.vendor) + "," + std::to_string(a.channel) + "," +
               BandText(a.band) + "," + std::to_string(a.freqMHz) + "," + std::to_string(a.rssi) + "," +
               std::to_string(a.quality) + "," + CsvText(a.security) + "," + CsvText(a.akm) + "," + CsvText(a.phy) +
               "," + (a.connected ? "1" : "0") + "," + IsoTime(a.firstSeen) + "," + IsoTime(a.lastSeen) + "," +
               std::to_string(a.timesSeen) + "\r\n";
    }
    return csv;
}

std::string ReconJson(const std::vector<ApInfo>& aps, int64_t when, const std::string& adapter,
                      const std::string& generator) {
    std::string r = "{\n";
    r += "  \"generator\": " + JsonString(generator) + ",\n";
    r += "  \"time\": " + JsonString(IsoTime(when)) + ",\n";
    r += "  \"unix_time\": " + std::to_string(when) + ",\n";
    r += "  \"adapter\": " + JsonString(adapter) + ",\n";
    r += "  \"count\": " + std::to_string(aps.size()) + ",\n";
    r += "  \"access_points\": [";
    for (size_t i = 0; i < aps.size(); i++) r += std::string(i ? ",\n    " : "\n    ") + ApJson(aps[i], "    ");
    r += aps.empty() ? "]\n" : "\n  ]\n";
    return r + "}\n";
}

std::string ApSnapshotCsv(const ApInfo& a, const std::vector<RssiSample>& history) {
    std::string csv = "time,unix_time,bssid,ssid,channel,rssi_dbm,quality\r\n";
    for (const RssiSample& s : history)
        csv += IsoTime(s.t) + "," + std::to_string(s.t) + "," + CsvText(a.bssidStr) + "," + CsvText(a.ssid) + "," +
               std::to_string(a.channel) + "," + std::to_string(s.rssi) + "," + std::to_string(s.quality) + "\r\n";
    return csv;
}

std::string ApSnapshotJson(const ApInfo& a, const std::vector<RssiSample>& history, int64_t when,
                           const std::string& generator) {
    int lo = 0, hi = 0;
    long long sum = 0;
    for (size_t i = 0; i < history.size(); i++) {
        int v = history[i].rssi;
        if (i == 0 || v < lo) lo = v;
        if (i == 0 || v > hi) hi = v;
        sum += v;
    }
    std::string r = "{\n";
    r += "  \"generator\": " + JsonString(generator) + ",\n";
    r += "  \"time\": " + JsonString(IsoTime(when)) + ",\n";
    r += "  \"access_point\": " + ApJson(a, "  ") + ",\n";
    r += "  \"rssi_summary\": {\"samples\": " + std::to_string(history.size());
    if (!history.empty())
        r += ", \"min_dbm\": " + std::to_string(lo) + ", \"max_dbm\": " + std::to_string(hi) +
             Fmt(", \"avg_dbm\": %.1f", (double)sum / (double)history.size());
    r += "},\n";
    r += "  \"rssi_history\": [";
    for (size_t i = 0; i < history.size(); i++) {
        const RssiSample& s = history[i];
        r += std::string(i ? ",\n    " : "\n    ") + "{\"time\": " + JsonString(IsoTime(s.t)) +
             ", \"unix_time\": " + std::to_string(s.t) + ", \"rssi_dbm\": " + std::to_string(s.rssi) +
             ", \"quality\": " + std::to_string(s.quality) + "}";
    }
    r += history.empty() ? "]\n" : "\n  ]\n";
    return r + "}\n";
}

} // namespace wp
