// Where this PC is, from the Windows location service (GPS receiver if there
// is one, otherwise Wi-Fi / IP based). Used by pager.get_gps() and Settings.
#pragma once
#include <atomic>
#include <cstdint>
#include <string>

namespace wp {

struct GpsFix {
    bool valid = false;
    double lat = 0, lon = 0;     // degrees (WGS 84)
    double accuracy = 0;         // metres, radius
    bool hasAlt = false;
    double alt = 0;              // metres
    double altAccuracy = -1;     // metres, -1 = unknown
    int64_t time = 0;            // unix seconds of the fix
    std::string source;          // "satellite", "wifi", "cellular", "ip", "unknown"
    std::string error;           // why there is no fix (valid == false)
};

// Asks Windows for a position. Waits up to timeoutMs; returns early when
// *cancel turns true or WinPager is closing. Safe to call from any thread.
GpsFix GetLocation(int timeoutMs, const std::atomic<bool>* cancel = nullptr);

// The last good fix GetLocation found (valid == false when none yet).
GpsFix LastLocation();

} // namespace wp
