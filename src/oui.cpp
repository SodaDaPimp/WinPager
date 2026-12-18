#include "oui.h"
#include <wininet.h>
#include <cctype>
#include <fstream>
#include <mutex>

namespace wp {

fs::path OuiFile() { return AppPath("assets\\oui.txt"); }

bool ParseManufLine(const std::string& line, std::string& hex, std::string& shortName, std::string& longName) {
    hex.clear();
    shortName.clear();
    longName.clear();
    if (line.empty() || line[0] == '#') return false;
    size_t i = 0;
    std::string digits;
    while (i < line.size() && line[i] != '\t' && line[i] != ' ' && line[i] != '/') {
        char c = line[i++];
        if (std::isxdigit((unsigned char)c)) digits.push_back((char)std::toupper((unsigned char)c));
        else if (c != ':' && c != '-' && c != '.') return false;
    }
    int bits = 24;
    if (i < line.size() && line[i] == '/') {
        i++;
        bits = atoi(line.c_str() + i);
        while (i < line.size() && std::isdigit((unsigned char)line[i])) i++;
    }
    if (bits != 24 && bits != 28 && bits != 36) return false;
    size_t need = (size_t)bits / 4;
    if (digits.size() < need) return false;
    hex = digits.substr(0, need);
    // IEEE oui.txt lines look like "00-00-0C   (hex)\t\tCisco Systems, Inc"
    std::string rest = line.substr(i);
    size_t hexTag = rest.find("(hex)");
    if (hexTag != std::string::npos) rest = rest.substr(hexTag + 5);
    std::vector<std::string> cols;
    for (const std::string& part : Split(rest, '\t')) {
        std::string t = Trim(part);
        if (!t.empty()) cols.push_back(t);
    }
    if (cols.empty()) return false;
    if (hexTag != std::string::npos) {
        longName = cols[0];
        shortName = cols[0];
    } else {
        shortName = cols[0];
        longName = cols.size() > 1 ? cols[1] : cols[0];
    }
    if (shortName.size() > 12) {
        // Keep it short for the screen: first word of the long name.
        std::string w = shortName.substr(0, shortName.find_first_of(" ,"));
        shortName = w.empty() ? shortName.substr(0, 12) : w.substr(0, 12);
    }
    return true;
}

OuiDb& OuiDb::I() {
    static OuiDb db;
    return db;
}

OuiDb::OuiDb() {
    // Small fallback table used until assets/oui.txt is loaded (or if it is missing).
    static const char* kBuiltIn[][2] = {
        {"0017F2", "Apple"},     {"28CFE9", "Apple"},     {"3C22FB", "Apple"},     {"A483E7", "Apple"},
        {"F01898", "Apple"},     {"D8BB2C", "Apple"},     {"240AC4", "Espressif"}, {"30AEA4", "Espressif"},
        {"84CCA8", "Espressif"}, {"A4CF12", "Espressif"}, {"7C9EBD", "Espressif"}, {"00156D", "Ubiquiti"},
        {"0418D6", "Ubiquiti"},  {"18E829", "Ubiquiti"},  {"245A4C", "Ubiquiti"},  {"7483C2", "Ubiquiti"},
        {"F09FC2", "Ubiquiti"},  {"3C970E", "Intel"},     {"8086F2", "Intel"},     {"A4C3F0", "Intel"},
        {"F8633F", "Intel"},     {"001A11", "Google"},    {"3C5AB4", "Google"},    {"F4F5D8", "Google"},
        {"000C29", "VMware"},    {"005056", "VMware"},    {"B827EB", "RaspberryPi"}, {"DCA632", "RaspberryPi"},
        {"E45F01", "RaspberryPi"}, {"28C68E", "Netgear"}, {"A040A0", "Netgear"},   {"14CC20", "TP-Link"},
        {"50C7BF", "TP-Link"},   {"B0BE76", "TP-Link"},   {"001B54", "Cisco"},     {"C8F9F9", "Cisco"},
        {"0012FB", "Samsung"},   {"3423BA", "Samsung"},   {"8C71F8", "Samsung"},   {"000E58", "Sonos"},
        {"5CAAFD", "Sonos"},     {"B8E937", "Sonos"},
    };
    for (auto& e : kBuiltIn) map24_[e[0]] = Vendor{e[1], e[1]};
}

bool OuiDb::Load(const fs::path& file) {
    struct Busy {
        std::atomic<bool>& b;
        explicit Busy(std::atomic<bool>& x) : b(x) { b = true; }
        ~Busy() { b = false; }
    } busy(loading_);
    std::ifstream f(file, std::ios::binary);
    if (!f) return false;
    std::unordered_map<std::string, Vendor> m24, m28, m36;
    m24.reserve(60000);
    std::string line, hex, s, l;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!ParseManufLine(line, hex, s, l)) continue;
        Vendor v{s, l};
        if (hex.size() == 6) m24[hex] = std::move(v);
        else if (hex.size() == 7) m28[hex] = std::move(v);
        else m36[hex] = std::move(v);
    }
    if (m24.size() < 100) return false; // not a vendor file
    std::unique_lock<std::shared_mutex> lk(mx_);
    map24_.swap(m24);
    map28_.swap(m28);
    map36_.swap(m36);
    return true;
}

Vendor OuiDb::Find(const uint8_t m[6]) const {
    if (m[0] & 0x02) return {"Random", "Locally administered (randomized/private) address"};
    char hex[13];
    snprintf(hex, sizeof(hex), "%02X%02X%02X%02X%02X%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    std::shared_lock<std::shared_mutex> lk(mx_);
    if (!map36_.empty()) {
        auto it = map36_.find(std::string(hex, 9));
        if (it != map36_.end()) return it->second;
    }
    if (!map28_.empty()) {
        auto it = map28_.find(std::string(hex, 7));
        if (it != map28_.end()) return it->second;
    }
    auto it = map24_.find(std::string(hex, 6));
    if (it != map24_.end()) return it->second;
    return {"Unknown", "Unknown vendor"};
}

std::string OuiDb::Short(const uint8_t mac[6]) const { return Find(mac).shortName; }

std::string OuiDb::Short(const std::string& mac) const {
    uint8_t m[6];
    if (!ParseMac(mac, m)) return "Unknown";
    return Short(m);
}

size_t OuiDb::Count() const {
    std::shared_lock<std::shared_mutex> lk(mx_);
    return map24_.size() + map28_.size() + map36_.size();
}

bool DownloadOuiDatabase(std::string& msg, const std::atomic<bool>& cancel) {
    const wchar_t* kUrl = L"https://www.wireshark.org/download/automated/data/manuf";
    HINTERNET net = InternetOpenW(L"WinPager/1.0", INTERNET_OPEN_TYPE_PRECONFIG, nullptr, nullptr, 0);
    if (!net) {
        msg = "Internet not available";
        return false;
    }
    DWORD timeout = 15000;
    InternetSetOptionW(net, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
    InternetSetOptionW(net, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));
    HINTERNET url = InternetOpenUrlW(net, kUrl, nullptr, 0,
                                     INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    if (!url) {
        msg = "Download failed: " + WinErrorText(GetLastError());
        InternetCloseHandle(net);
        return false;
    }
    DWORD status = 0, len = sizeof(status);
    HttpQueryInfoW(url, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &len, nullptr);
    if (status != 200) {
        msg = Fmt("Server answered HTTP %lu", (unsigned long)status);
        InternetCloseHandle(url);
        InternetCloseHandle(net);
        return false;
    }
    fs::path tmp = OuiFile();
    tmp += L".download";
    std::error_code ec;
    fs::create_directories(tmp.parent_path(), ec);
    bool ok = true;
    uint64_t total = 0;
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        char buf[16384];
        DWORD got = 0;
        while (true) {
            if (cancel) { ok = false; msg = "Cancelled"; break; }
            if (!InternetReadFile(url, buf, sizeof(buf), &got)) { ok = false; msg = "Download interrupted"; break; }
            if (got == 0) break;
            out.write(buf, got);
            total += got;
            if (!out) { ok = false; msg = "Could not write assets\\oui.txt"; break; }
        }
    }
    InternetCloseHandle(url);
    InternetCloseHandle(net);
    if (ok && total < 100000) { ok = false; msg = "Download was too small to be the vendor list"; }
    if (ok) {
        // Check it parses before replacing the working copy.
        OuiDb& db = OuiDb::I();
        if (!db.Load(tmp)) { ok = false; msg = "Downloaded file was not a vendor list"; }
    }
    if (!ok) {
        fs::remove(tmp, ec);
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), OuiFile().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        msg = "Loaded, but could not replace assets\\oui.txt";
        return true;
    }
    msg = Fmt("Vendor list updated: %zu entries", OuiDb::I().Count());
    return true;
}

} // namespace wp
