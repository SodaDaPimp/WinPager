// MAC address vendor lookup from a Wireshark "manuf" file (assets/oui.txt).
#pragma once
#include "common.h"
#include <atomic>
#include <shared_mutex>
#include <unordered_map>

namespace wp {

struct Vendor {
    std::string shortName; // "Apple", "TpLink" - fits the screen
    std::string longName;  // full registry name
};

// Parses one manuf/oui.txt line into a hex prefix (6, 7 or 9 hex digits).
bool ParseManufLine(const std::string& line, std::string& hexPrefix, std::string& shortName, std::string& longName);

class OuiDb {
public:
    static OuiDb& I();
    bool Load(const fs::path& file);   // replaces the table; thread-safe
    Vendor Find(const uint8_t mac[6]) const;
    std::string Short(const uint8_t mac[6]) const;
    std::string Short(const std::string& mac) const;
    size_t Count() const;
    bool Loading() const { return loading_; }

private:
    OuiDb();
    mutable std::shared_mutex mx_;
    std::unordered_map<std::string, Vendor> map24_, map28_, map36_;
    std::atomic<bool> loading_{false};
};

fs::path OuiFile();
// Downloads the latest Wireshark manuf file to assets/oui.txt and reloads it.
// Blocking; run it on a worker thread. Returns false with a reason on failure.
bool DownloadOuiDatabase(std::string& message, const std::atomic<bool>& cancel);

} // namespace wp
