#pragma once
#include "common.h"
#include <climits>

namespace wp {

struct Config {
    // General
    bool alwaysOnTop = false;
    bool clock24h = true;
    bool vibrateOn = true;          // shake the pager window
    int screenTimeoutMin = 0;       // 0 = never
    bool minimizeToTray = true;     // "_" hides the pager to the notification area
    int winX = INT_MIN, winY = INT_MIN;
    // Display
    int theme = 0;                  // 0 Matrix Green, 1 Amber Phosphor, 2 Cyberpunk Cyan
    int lcdScale = 0;               // 0 = auto, 1..3
    int brightness = 100;           // 20..100
    bool scanlines = true;
    bool statsOverlay = false;      // "stats for nerds"
    bool statusRam = true;          // RAM use in the status bar
    bool globalHotkey = true;       // Ctrl+Shift+P shows/hides the pager from anywhere
    // Sound
    bool soundOn = true;
    int volume = 50;                // 0..100
    bool keyClicks = true;
    std::string alertTone = "alert";
    // Recon
    int reconInterval = 30;         // seconds between automatic scans, 0 = manual only
    bool backgroundRecon = false;   // keep scanning when Recon isn't on screen
    int reconSort = 0;              // 0 signal, 1 channel, 2 name, 3 security
    // Alerts
    bool alertNewAp = true;
    bool alertOpenAp = true;
    bool alertWatch = true;
    bool alertProbe = false;
    bool alertHandshake = true;
    bool alertDeauth = true;
    bool alertPopup = true;
    bool alertSound = true;
    bool alertPayloads = true;
    bool alertWids = true;          // WIDS findings at or above widsAlertMin
    // WIDS: wireless intrusion detection (it only listens; it never transmits)
    bool widsOn = true;
    bool widsScans = true;          // check every Wi-Fi scan; scans keep running in the background
    bool widsFrames = true;         // check captured 802.11 frames (monitor-mode capture)
    int widsDeauthCount = 10;       // deauth/disassoc frames from one sender ...
    int widsDeauthSec = 5;          // ... within this many seconds = a flood
    int widsRssiJump = 22;          // dB away from an access point's usual signal = a strike
    bool widsPmf = true;            // report trusted APs whose 802.11w PMF is off or only optional
    bool widsWeak = true;           // report OPEN / WEP / WPA1 access points nearby
    bool widsStrict = false;        // strict allowlist: report every BSSID not on the trusted list
    int widsProbes = 1;             // devices asking for networks: 0 off, 1 trusted names, 2 every name
    int widsAlertMin = 3;           // pager alert from this severity: 1 low, 2 medium, 3 high, 4 critical
    bool widsLog = true;            // loot\wids\wids.json: one JSON event per line (Wazuh, Splunk, Elastic)
    bool widsEventLog = false;      // also the Windows Application event log (source WinPager)
    int widsHop = 0;                // monitor capture: hop channels 0 off, 1 2.4 GHz (1 6 11), 2 2.4 + 5 GHz
    // Lock
    std::string pinSalt, pinHash;
    // Capture
    bool captureRfmon = true;
    std::string captureAdapter;
    // Developer
    bool devMode = false;
};

bool LoadConfig(Config& c, const fs::path& file);
bool SaveConfig(const Config& c, const fs::path& file);
std::string ConfigToText(const Config& c);
void ConfigFromText(Config& c, const std::string& text);

} // namespace wp
