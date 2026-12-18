// Recon: Wi-Fi scanning through the Windows Native Wi-Fi API (wlanapi).
#include "app.h"
#include "oui.h"
#include "wifi_parse.h"
#include "demo.h"
#include <wlanapi.h>
#include <algorithm>
#include <set>

namespace wp {

namespace {

struct ScanWait {
    HANDLE event = nullptr;
    std::atomic<int> pending{0};
};

void WINAPI OnWlanNotify(PWLAN_NOTIFICATION_DATA data, PVOID ctx) {
    auto* w = static_cast<ScanWait*>(ctx);
    if (!data || !w || data->NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM) return;
    if (data->NotificationCode == wlan_notification_acm_scan_complete ||
        data->NotificationCode == wlan_notification_acm_scan_fail) {
        if (--w->pending <= 0) SetEvent(w->event);
    }
}

bool RadioIsOn(HANDLE h, const GUID& g) {
    DWORD size = 0;
    PVOID data = nullptr;
    WLAN_OPCODE_VALUE_TYPE vt;
    if (WlanQueryInterface(h, &g, wlan_intf_opcode_radio_state, nullptr, &size, &data, &vt) != ERROR_SUCCESS || !data)
        return true; // unknown: let the scan decide
    auto* rs = static_cast<PWLAN_RADIO_STATE>(data);
    bool on = false;
    for (DWORD i = 0; i < rs->dwNumberOfPhys && i < WLAN_MAX_PHY_INDEX; i++) {
        if (rs->PhyRadioState[i].dot11SoftwareRadioState == dot11_radio_state_on &&
            rs->PhyRadioState[i].dot11HardwareRadioState == dot11_radio_state_on)
            on = true;
    }
    WlanFreeMemory(data);
    return on;
}

bool ConnectedBssid(HANDLE h, const GUID& g, uint8_t out[6]) {
    DWORD size = 0;
    PVOID data = nullptr;
    WLAN_OPCODE_VALUE_TYPE vt;
    if (WlanQueryInterface(h, &g, wlan_intf_opcode_current_connection, nullptr, &size, &data, &vt) != ERROR_SUCCESS ||
        !data)
        return false;
    auto* ca = static_cast<PWLAN_CONNECTION_ATTRIBUTES>(data);
    bool ok = ca->isState == wlan_interface_state_connected;
    if (ok) memcpy(out, ca->wlanAssociationAttributes.dot11Bssid, 6);
    WlanFreeMemory(data);
    return ok;
}

std::string PhyFromType(int t, int band) {
    switch (t) {
    case 11: return "Wi-Fi 7";
    case 10: return band == 6 ? "Wi-Fi 6E" : "Wi-Fi 6";
    case 8: return "Wi-Fi 5";
    case 7: return "Wi-Fi 4";
    case 6: return "802.11g";
    case 5: return "802.11b";
    case 4: return "802.11a";
    default: return "802.11";
    }
}

void SortAps(std::vector<ApInfo>& aps, int mode) {
    std::stable_sort(aps.begin(), aps.end(), [mode](const ApInfo& a, const ApInfo& b) {
        if (a.connected != b.connected) return a.connected;
        switch (mode) {
        case 1: if (a.channel != b.channel) return a.channel < b.channel; break;
        case 2: {
            std::string x = ToLower(a.ssid), y = ToLower(b.ssid);
            if (a.hidden != b.hidden) return !a.hidden;
            if (x != y) return x < y;
            break;
        }
        case 3: if (a.security != b.security) return a.security < b.security; break;
        default: break;
        }
        return a.rssi > b.rssi;
    });
}

struct ScanResult {
    ReconProblem problem = ReconProblem::None;
    std::string problemText, adapter;
    std::vector<ApInfo> aps;
};

ScanResult DoScan(HANDLE h, ScanWait& wait) {
    ScanResult r;
    PWLAN_INTERFACE_INFO_LIST list = nullptr;
    DWORD rc = WlanEnumInterfaces(h, nullptr, &list);
    if (rc != ERROR_SUCCESS || !list || list->dwNumberOfItems == 0) {
        if (list) WlanFreeMemory(list);
        r.problem = ReconProblem::NoAdapter;
        r.problemText = "No Wi-Fi adapter found";
        return r;
    }
    std::vector<GUID> scanOn;
    bool anyRadio = false;
    for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
        const WLAN_INTERFACE_INFO& ii = list->InterfaceInfo[i];
        if (r.adapter.empty()) r.adapter = Narrow(ii.strInterfaceDescription);
        if (!RadioIsOn(h, ii.InterfaceGuid)) continue;
        anyRadio = true;
        scanOn.push_back(ii.InterfaceGuid);
    }
    WlanFreeMemory(list);
    if (!anyRadio) {
        r.problem = ReconProblem::RadioOff;
        r.problemText = "Wi-Fi radio is off";
        return r;
    }

    ResetEvent(wait.event);
    wait.pending = 0;
    int started = 0;
    for (const GUID& g : scanOn) {
        wait.pending++;
        DWORD sr = WlanScan(h, &g, nullptr, nullptr, nullptr);
        if (sr == ERROR_SUCCESS) started++;
        else wait.pending--;
        if (sr == ERROR_ACCESS_DENIED) {
            r.problem = ReconProblem::LocationOff;
            r.problemText = "Windows blocked the scan (Location is off)";
        }
    }
    if (started > 0) {
        // Windows takes 1-4 s; finish early when every adapter reports back.
        uint64_t until = TickMs() + 6000;
        while (TickMs() < until && !G().quitting) {
            if (WaitForSingleObject(wait.event, 100) == WAIT_OBJECT_0) break;
        }
    }

    int64_t now = UnixNow();
    for (const GUID& g : scanOn) {
        uint8_t conn[6]{};
        bool connected = ConnectedBssid(h, g, conn);
        PWLAN_BSS_LIST bss = nullptr;
        DWORD br = WlanGetNetworkBssList(h, &g, nullptr, dot11_BSS_type_any, FALSE, nullptr, &bss);
        if (br == ERROR_ACCESS_DENIED) {
            r.problem = ReconProblem::LocationOff;
            r.problemText = "Windows blocked the scan (Location is off)";
            continue;
        }
        if (br != ERROR_SUCCESS || !bss) {
            if (r.problem == ReconProblem::None) {
                r.problem = ReconProblem::Failed;
                r.problemText = "Scan failed: " + WinErrorText(br);
            }
            continue;
        }
        for (DWORD i = 0; i < bss->dwNumberOfItems; i++) {
            const WLAN_BSS_ENTRY& e = bss->wlanBssEntries[i];
            ApInfo ap;
            memcpy(ap.bssid, e.dot11Bssid, 6);
            ap.bssidStr = MacToString(ap.bssid);
            const uint8_t* ies = reinterpret_cast<const uint8_t*>(&e) + e.ulIeOffset;
            IeInfo ie = ParseIes(ies, e.ulIeSize);
            std::string ssid = SanitizeText(e.dot11Ssid.ucSSID, std::min<ULONG>(e.dot11Ssid.uSSIDLength, 32));
            bool zero = true;
            for (ULONG k = 0; k < e.dot11Ssid.uSSIDLength && k < 32; k++) if (e.dot11Ssid.ucSSID[k]) zero = false;
            ap.hidden = e.dot11Ssid.uSSIDLength == 0 || zero;
            ap.ssid = ap.hidden ? "<hidden>" : ssid;
            ap.freqMHz = (int)(e.ulChCenterFrequency / 1000);
            ap.band = FreqToBand(ap.freqMHz);
            ap.channel = FreqToChannel(ap.freqMHz);
            if (ap.channel == 0) ap.channel = ie.dsChannel;
            ap.rssi = (int)e.lRssi;
            ap.quality = (int)e.uLinkQuality;
            ap.security = SecurityLabel((e.usCapabilityInformation & 0x0010) != 0, ie);
            ap.akm = AkmLabel(ie);
            ap.pmf = e.ulIeSize ? PmfLevel(ie) : -1;
            ap.phy = (ie.ht || ie.vht || ie.he || ie.eht) ? PhyLabel(ie, ap.band) : PhyFromType((int)e.dot11BssPhyType, ap.band);
            ap.beaconMs = (int)(e.usBeaconPeriod * 1024 / 1000);
            if (ie.hasBssLoad) { ap.stations = ie.stationCount; ap.utilPct = ie.channelUtilPct; }
            ap.country = ie.country;
            Vendor v = OuiDb::I().Find(ap.bssid);
            ap.vendor = v.shortName;
            ap.vendorLong = v.longName;
            ap.connected = connected && memcmp(conn, ap.bssid, 6) == 0;
            ap.firstSeen = ap.lastSeen = now;
            ap.timesSeen = 1;
            // The same BSSID can be listed by two adapters; keep the stronger one.
            auto dup = std::find_if(r.aps.begin(), r.aps.end(), [&](const ApInfo& x) { return x.bssidStr == ap.bssidStr; });
            if (dup == r.aps.end()) r.aps.push_back(ap);
            else if (ap.rssi > dup->rssi) *dup = ap;
        }
        WlanFreeMemory(bss);
    }
    if (!r.aps.empty() && r.problem == ReconProblem::Failed) r.problem = ReconProblem::None;
    return r;
}

void ReconMain() {
    App& g = G();
    HANDLE h = nullptr;
    DWORD ver = 0;
    ScanWait wait;
    wait.event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    uint64_t nextAuto = 0, nextFast = 0;
    bool registered = false;
    int demoScans = 0;
    while (!g.quitting) {
        Config cfg = g.Cfg();
        bool manual = false;
        {
            std::unique_lock<std::mutex> lk(g.reconMx);
            // An open AP detail screen ("reconFast") rescans as soon as the last scan
            // is ~1 s old, whatever the auto-scan setting, to feed its live signal graph.
            auto isDue = [&] {
                if (g.reconFast) return TickMs() >= nextFast;
                // WIDS watching scans keeps them going in the background too.
                bool wanted = g.reconOnScreen || cfg.backgroundRecon || (cfg.widsOn && cfg.widsScans);
                return wanted && cfg.reconInterval > 0 && TickMs() >= nextAuto;
            };
            g.reconCv.wait_for(lk, std::chrono::milliseconds(400), [&] { return g.quitting || g.scanRequest || isDue(); });
            if (g.quitting) break;
            bool due = isDue();
            if (!g.scanRequest && !due) continue;
            manual = g.scanManual;
            g.scanRequest = g.scanManual = false;
            g.recon.scanning = true;
        }

        ScanResult res;
        if (g.demo) { // made-up networks (README pictures, a try-out without Wi-Fi)
            Sleep(250);
            res.adapter = "Intel(R) Wi-Fi 6E AX211 160MHz";
            res.aps = DemoAps(++demoScans, UnixNow());
        } else {
            if (!h) {
                DWORD rc = WlanOpenHandle(2, nullptr, &ver, &h);
                if (rc != ERROR_SUCCESS) {
                    h = nullptr;
                    std::lock_guard<std::mutex> lk(g.reconMx);
                    g.recon.problem = ReconProblem::NoService;
                    g.recon.problemText = "WLAN service (WlanSvc) is not running";
                    g.recon.scanning = false;
                    g.recon.gen++;
                    g.reconCv.notify_all();
                    nextAuto = nextFast = TickMs() + 5000;
                    continue;
                }
            }
            if (!registered) {
                registered = WlanRegisterNotification(h, WLAN_NOTIFICATION_SOURCE_ACM, TRUE, OnWlanNotify, &wait, nullptr,
                                                      nullptr) == ERROR_SUCCESS;
            }

            res = DoScan(h, wait);
        }
        std::vector<AlertRec> alerts;
        std::vector<ApInfo> widsAps; // a copy for WIDS, checked after the lock is let go
        bool widsScan = false;
        int count = 0;
        {
            std::lock_guard<std::mutex> lk(g.reconMx);
            ReconState& rs = g.recon;
            rs.scanning = false;
            rs.problem = res.problem;
            rs.problemText = res.problemText;
            if (!res.adapter.empty()) rs.adapter = res.adapter;
            bool gotData = !res.aps.empty() || res.problem == ReconProblem::None;
            if (gotData) {
                std::set<std::string> previous;
                for (const ApInfo& a : rs.aps) previous.insert(a.bssidStr);
                for (ApInfo& a : res.aps) {
                    auto it = rs.seen.find(a.bssidStr);
                    if (it != rs.seen.end()) {
                        a.firstSeen = it->second.firstSeen;
                        a.timesSeen = it->second.timesSeen + 1;
                    } else if (rs.baselineDone) {
                        AlertRec al;
                        bool open = a.security == "OPEN";
                        al.event = open ? "open_ap" : "new_ap";
                        al.title = open ? "OPEN NETWORK" : "NEW NETWORK";
                        al.summary = Fmt("%s  ch%d  %ddBm  %s", a.ssid.c_str(), a.channel, a.rssi, a.security.c_str());
                        al.detail = Fmt("SSID: %s\nBSSID: %s\nVendor: %s\nChannel: %d (%d GHz)\nSignal: %d dBm\nSecurity: %s",
                                        a.ssid.c_str(), a.bssidStr.c_str(), a.vendorLong.c_str(), a.channel, a.band,
                                        a.rssi, a.security.c_str());
                        al.vars = {{"ssid", a.ssid}, {"bssid", a.bssidStr}, {"vendor", a.vendor},
                                   {"channel", std::to_string(a.channel)}, {"rssi", std::to_string(a.rssi)},
                                   {"security", a.security}};
                        alerts.push_back(al);
                    }
                    if (IsWatched(a.ssid, a.bssidStr) && !previous.count(a.bssidStr)) {
                        AlertRec al;
                        al.event = "watchlist_seen";
                        al.title = "WATCHLIST";
                        al.summary = Fmt("%s (%s) is in range", a.ssid.c_str(), a.bssidStr.c_str());
                        al.detail = Fmt("A watched network appeared.\nSSID: %s\nBSSID: %s\nChannel: %d\nSignal: %d dBm",
                                        a.ssid.c_str(), a.bssidStr.c_str(), a.channel, a.rssi);
                        al.vars = {{"ssid", a.ssid}, {"bssid", a.bssidStr}, {"channel", std::to_string(a.channel)},
                                   {"rssi", std::to_string(a.rssi)}};
                        alerts.push_back(al);
                    }
                    rs.seen[a.bssidStr] = a;
                    std::deque<RssiSample>& hist = rs.history[a.bssidStr];
                    hist.push_back({a.lastSeen ? a.lastSeen : UnixNow(), a.rssi, a.quality});
                    while (hist.size() > kRssiHistoryMax) hist.pop_front();
                }
                SortAps(res.aps, cfg.reconSort);
                widsScan = true;
                if (cfg.widsOn && cfg.widsScans) widsAps = res.aps;
                rs.aps = std::move(res.aps);
                rs.baselineDone = true;
            }
            rs.lastScan = UnixNow();
            rs.scans++;
            rs.gen++;
            count = (int)rs.aps.size();
        }
        g.reconCv.notify_all();
        for (auto& a : alerts) RaiseAlert(a);
        if (widsScan && cfg.widsOn && cfg.widsScans) WidsOnScan(widsAps);
        if (manual) {
            if (res.problem == ReconProblem::None) {
                PlaySfx(Sfx::ScanDone);
                g.SetStatus(Fmt("SCAN DONE: %d APs", count));
            } else {
                PlaySfx(Sfx::Error);
                g.SetStatus(ToUpper(res.problemText));
            }
        }
        nextAuto = TickMs() + (uint64_t)std::max(5, cfg.reconInterval) * 1000;
        nextFast = TickMs() + (res.problem == ReconProblem::None ? 800 : 5000);
    }
    if (h) {
        if (registered) WlanRegisterNotification(h, WLAN_NOTIFICATION_SOURCE_NONE, TRUE, nullptr, nullptr, nullptr, nullptr);
        WlanCloseHandle(h, nullptr);
    }
    CloseHandle(wait.event);
}

} // namespace

void StartReconWorker() { G().reconThread = std::thread(ReconMain); }

void RequestScan(bool manual) {
    App& g = G();
    {
        std::lock_guard<std::mutex> lk(g.reconMx);
        g.scanRequest = true;
        if (manual) g.scanManual = true;
    }
    g.reconCv.notify_all();
}

bool WaitForScan(uint64_t afterGen, int timeoutMs, const std::atomic<bool>* cancel) {
    App& g = G();
    uint64_t until = TickMs() + (uint64_t)timeoutMs;
    std::unique_lock<std::mutex> lk(g.reconMx);
    while (g.recon.gen <= afterGen) {
        if (g.quitting || (cancel && cancel->load()) || TickMs() >= until) return false;
        g.reconCv.wait_for(lk, std::chrono::milliseconds(100));
    }
    return true;
}

bool TurnRadioOn(std::string& msg) {
    HANDLE h = nullptr;
    DWORD ver = 0;
    if (WlanOpenHandle(2, nullptr, &ver, &h) != ERROR_SUCCESS) {
        msg = "WLAN service is not running";
        return false;
    }
    PWLAN_INTERFACE_INFO_LIST list = nullptr;
    bool ok = false;
    DWORD lastErr = 0;
    if (WlanEnumInterfaces(h, nullptr, &list) == ERROR_SUCCESS && list) {
        for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
            const GUID& gd = list->InterfaceInfo[i].InterfaceGuid;
            DWORD size = 0;
            PVOID data = nullptr;
            WLAN_OPCODE_VALUE_TYPE vt;
            DWORD phys = 1;
            if (WlanQueryInterface(h, &gd, wlan_intf_opcode_radio_state, nullptr, &size, &data, &vt) == ERROR_SUCCESS && data) {
                phys = std::max<DWORD>(1, static_cast<PWLAN_RADIO_STATE>(data)->dwNumberOfPhys);
                WlanFreeMemory(data);
            }
            for (DWORD p = 0; p < phys; p++) {
                WLAN_PHY_RADIO_STATE st{};
                st.dwPhyIndex = p;
                st.dot11SoftwareRadioState = dot11_radio_state_on;
                st.dot11HardwareRadioState = dot11_radio_state_on;
                DWORD rc = WlanSetInterface(h, &gd, wlan_intf_opcode_radio_state, sizeof(st), &st, nullptr);
                if (rc == ERROR_SUCCESS) ok = true;
                else lastErr = rc;
            }
        }
        WlanFreeMemory(list);
    }
    WlanCloseHandle(h, nullptr);
    msg = ok ? "Wi-Fi radio turned on" : "Windows refused: " + WinErrorText(lastErr);
    if (ok) RequestScan(true);
    return ok;
}

} // namespace wp
