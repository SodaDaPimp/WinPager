// Access-point record shared by recon, the UI, payloads and the exporters.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace wp {

struct ApInfo {
    std::string ssid;
    bool hidden = false;
    uint8_t bssid[6]{};
    std::string bssidStr;
    std::string vendor, vendorLong;
    int channel = 0, freqMHz = 0, band = 0;
    int rssi = 0, quality = 0;
    std::string security;
    std::string akm;     // "PSK+SAE"
    int pmf = -1;        // 802.11w PMF: 0 no WPA2/3 (RSN), 1 off, 2 optional, 3 required, -1 not known
    std::string phy;
    int beaconMs = 0;
    int stations = -1, utilPct = -1;
    std::string country;
    bool connected = false;
    int64_t firstSeen = 0, lastSeen = 0;
    int timesSeen = 0;
};

// One reading of an AP's signal, taken at every scan that saw it.
struct RssiSample {
    int64_t t = 0;     // unix time
    int rssi = 0;      // dBm
    int quality = 0;   // Windows link quality 0-100
};
constexpr size_t kRssiHistoryMax = 150;

} // namespace wp
