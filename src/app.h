// WinPager shared state. Worker threads (recon, capture, payloads, alerts)
// only touch their own block under its mutex and hand UI work to Post().
// Rule: never hold two of these mutexes at the same time.
#pragma once
#include "common.h"
#include "audio.h"
#include "config.h"
#include "recon_types.h"
#include "wids.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <mutex>
#include <thread>

namespace wp {

// ------------------------------------------------------------------ recon
enum class ReconProblem { None, NoService, NoAdapter, RadioOff, LocationOff, Failed };

struct ReconState {
    std::vector<ApInfo> aps;               // the latest scan
    std::map<std::string, ApInfo> seen;    // every AP seen this session, by BSSID
    std::map<std::string, std::deque<RssiSample>> history; // signal per BSSID, oldest first
    uint64_t gen = 0;                      // bumps after every scan attempt
    int64_t lastScan = 0;
    bool scanning = false;
    bool baselineDone = false;
    ReconProblem problem = ReconProblem::None;
    std::string problemText;
    std::string adapter;
    int scans = 0;
};

// ---------------------------------------------------------------- capture
struct FrameRec {
    int64_t t = 0;
    std::string kind, src, vendor, ssid, info;
    int channel = 0;
    bool hasDbm = false;
    int dbm = 0;
};

struct ClientRec {
    std::string mac, vendor;
    std::vector<std::string> ssids;
    int64_t first = 0, last = 0;
    uint64_t probes = 0;
    int dbm = 0;
};

struct CapDevice {
    std::string name, desc, guid;
    bool wireless = false, loopback = false, up = false;
    int monitor = -1; // Wi-Fi only: 1 = its driver can do monitor mode, 0 = it can't, -1 = unknown / not Wi-Fi
    int conn = 0;     // 0 unknown, 1 connected, 2 not connected, 3 not applicable (from Npcap)
    bool online = false; // Windows says it is up with a default gateway (virtual WAN Miniports never are)
};

struct CaptureState {
    bool npcap = false;
    std::string npcapVersion, npcapError;
    std::vector<CapDevice> devices;
    bool running = false;
    std::string error, note;
    fs::path file;
    uint64_t fileBytes = 0;
    int dlt = -1;
    bool rfmon = false;
    std::string devDesc;
    int64_t started = 0, stopped = 0;
    uint64_t packets = 0, bytes = 0;
    uint64_t mgmt = 0, ctrl = 0, data = 0, beacons = 0, probes = 0, deauths = 0, eapol = 0, handshakes = 0;
    uint64_t badFcs = 0; // frames the driver marked as damaged (skipped)
    uint64_t arp = 0, ipv4 = 0, ipv6 = 0, tcp = 0, udp = 0, icmp = 0, dns = 0;
    double rate = 0;
    std::deque<FrameRec> recent;              // newest first
    std::map<std::string, ClientRec> clients; // probing devices, by MAC
    std::map<std::string, std::string> beaconAps;
};

// ----------------------------------------------------------------- alerts
struct AlertRec {
    int64_t t = 0;
    std::string event;   // new_ap, open_ap, watchlist_seen, client_probe, handshake_captured, deauth_flood_detected
    std::string title;   // "NEW NETWORK"
    std::string summary; // one line
    std::string detail;  // several lines
    std::vector<std::pair<std::string, std::string>> vars;
};

// --------------------------------------------------------------- payloads
struct PayloadInfo {
    fs::path path;
    std::string file, title, desc, author, version, category, kind; // kind: lua ps1 bat
    std::string tier = "user"; // user, recon (run against one AP) or alerts (run by alerts)
    std::string event;         // alerts tier: the event folder it sits in, "" = every event
};

struct RunState {
    bool active = false, running = false, failed = false, stopped = false;
    PayloadInfo info;
    std::vector<std::string> lines;
    fs::path loot;
    std::string note;          // "TARGET: MyWiFi" or "TEST: OPEN_AP"
    std::string canvas;        // pager.draw(): shown instead of the log while not empty
    std::deque<std::string> keys; // presses waiting for pager.get_key()
    uint64_t keyPollAt = 0;    // TickMs() of the payload's last get_key(); buttons go to it while recent
    bool fillOn = false;       // pager.fill(): the screen is one solid colour (0xRRGGBB)
    uint32_t fillRgb = 0;
    int64_t started = 0, ended = 0;
    int exitCode = 0;
    uint64_t gen = 0;
};

// ------------------------------------------------------------------- WIDS
struct WidsState {
    std::deque<WidsEvent> events;           // newest first, at most 500
    int unread = 0;
    std::vector<WidsTrust> trusted;         // wids_trusted.txt (made-up networks in --demo)
    std::vector<std::string> trustProblems; // its lines that could not be read
    WidsEngine::Stats stats;
    uint64_t logged = 0;                    // lines written to wids.json this run
    std::string logError;
    bool busy = false;                      // a capture file is being checked
    std::string busyName;
    int busyPct = 0;
    std::string lastReport, lastSummary;
    uint64_t gen = 0;                       // bumps on every change
};

// ---------------------------------------------------------------- dialogs
enum class DlgKind { Message, Confirm, Prompt, Picker, FullAlert };

struct DialogWait {
    std::mutex m;
    std::condition_variable cv;
    bool done = false, ok = false, abandoned = false;
    int sel = -1;
    std::string input;
};

struct Dialog {
    DlgKind kind = DlgKind::Message;
    std::string title, text;
    std::vector<std::string> items;
    std::string input;
    int sel = 0, scroll = 0;
    std::string yes = "OK", no = "BACK";
    std::function<void(bool ok, int sel, const std::string& input)> onDone; // runs on the UI thread
    std::shared_ptr<DialogWait> wait;                                       // set when a worker waits
};

// -------------------------------------------------------------------- app
struct App {
    Config cfg;              // written on the UI thread only, under cfgMx
    std::mutex cfgMx;
    bool cfgDirty = false;
    Config Cfg();            // copy, any thread

    std::atomic<bool> quitting{false};
    bool headless = false;   // --selftest: no window, dialogs answer themselves
    bool uitest = false;     // --uitest: hidden window; nothing outside WinPager is opened
    bool demo = false;       // --demo: made-up networks, adapters, traffic and location; settings not saved
    HWND hwnd = nullptr;
    bool elevated = false;
    uint64_t startTick = 0;

    // UI-thread work queue
    std::mutex uiMx;
    std::vector<std::function<void()>> uiQueue;
    void Post(std::function<void()> fn);
    void RunPosted();

    // status toast + debug log
    std::mutex statusMx;
    std::string status;
    uint64_t statusUntil = 0;
    void SetStatus(const std::string& s, int ms = 3500);
    std::string Status();
    std::mutex logMx;
    std::deque<std::string> log;
    void Log(const std::string& s);
    std::vector<std::string> LogLines();

    // recon
    std::mutex reconMx;
    std::condition_variable reconCv;
    ReconState recon;
    bool scanRequest = false, scanManual = false;
    std::atomic<bool> reconOnScreen{false};
    std::atomic<bool> reconFast{false};    // AP detail open: rescan every couple of seconds

    // capture
    std::mutex capMx;
    CaptureState cap;
    std::atomic<bool> capStop{false};

    // payload runner
    std::mutex runMx;
    RunState run;
    std::atomic<bool> runCancel{false};

    // alerts
    std::mutex alertMx;
    std::condition_variable alertCv;
    std::deque<AlertRec> alerts;   // newest first
    int alertsUnread = 0;
    std::deque<AlertRec> alertJobs;

    // dialogs shown on the LCD (front = visible)
    std::mutex dlgMx;
    std::deque<std::shared_ptr<Dialog>> dialogs;

    // LEDs, vibration, spinner
    std::atomic<bool> usrLedOn{false};
    std::atomic<uint32_t> usrLedRgb{0};
    std::mutex fxMx;
    std::vector<Note> vibNotes;
    uint64_t vibStart = 0;
    bool spinOn = false;
    std::string spinText;

    std::atomic<bool> ouiBusy{false};
    std::atomic<bool> gpsBusy{false};   // Settings > RECON > Check location

    // WIDS (wids_live.cpp)
    std::mutex widsMx;
    WidsState wids;

    // watchlist (SSIDs or BSSIDs, lower-case)
    std::mutex watchMx;
    std::vector<std::string> watch;

    // threads joined at exit
    std::thread reconThread, alertThread, capThread, runThread;
    std::mutex thMx;
    std::vector<std::thread> misc;
    void Spawn(std::function<void()> fn);
    void JoinAll();
};

App& G();

// window (main.cpp): "_" hides to the tray or minimizes, as set in Settings
void MinimizeWindow();
void RestoreWindow();
bool InTray();
void ToggleWindow();      // Ctrl+Shift+P: hide when in front, otherwise bring it back
void ApplyGlobalHotkey(); // (un)registers Ctrl+Shift+P to match the setting; UI thread only
int GlobalHotkeyState();  // 1 ready, 0 off, -1 another program already uses it
void TrayNotify(const std::string& title, const std::string& text); // balloon, only while in the tray

// recon (wlan.cpp)
void StartReconWorker();
void RequestScan(bool manual);
bool WaitForScan(uint64_t afterGen, int timeoutMs, const std::atomic<bool>* cancel);
bool TurnRadioOn(std::string& message);

// capture (capture.cpp)
bool LoadNpcap();
void RefreshCaptureDevices();
bool StartCapture(const std::string& deviceName, bool rfmon, std::string& error);
std::set<std::string> OnlineAdapterGuids();
void StopCapture();
bool ResetAdapterToManaged(const std::string& deviceName, std::string& message);

// alerts (alerts.cpp)
void StartAlertWorker();
void RaiseAlert(AlertRec a);
fs::path AlertPayloadDir();
const std::vector<std::string>& AlertEvents();       // new_ap, open_ap, ...
AlertRec MakeTestAlert(const std::string& event);   // for trying alert payloads

// WIDS (wids_live.cpp): wireless intrusion detection; it only listens
void WidsStart();                                  // loads the trusted list
void WidsOnScan(const std::vector<ApInfo>& aps);   // recon worker, after each scan, no lock held
// capture worker, no lock held. settling: the capture just started (its first findings
// about the airspace - open / unknown APs - are listed and logged without a pager alert)
void WidsOnFrame(const Dot11Frame& f, int64_t tMs, bool truncated, bool settling);
bool WidsCheckCaptureFile(const fs::path& file, std::string& msg); // background; a dialog at the end
bool WidsCheckSample(std::string& msg);            // writes and checks loot\wids\wids_sample.pcap
void WidsCancelFile();
void WidsClearEvents();
fs::path WidsDir();                                // loot\wids
fs::path WidsTrustedFile();                        // wids_trusted.txt beside WinPager.exe
fs::path WidsLogFile();                            // loot\wids\wids.json (demo_wids.json in --demo)
void WidsReloadTrusted();
bool WidsAddTrusted(const std::vector<WidsTrust>& add, std::string& msg);
bool WidsReplaceTrusted(const WidsTrust& old, const WidsTrust* now, std::string& msg); // now == nullptr: remove
std::vector<fs::path> WidsCaptureFiles();          // .pcap / .pcapng / .cap, newest first

// payloads (payloads.cpp)
std::vector<PayloadInfo> ScanPayloads();        // payloads\user
std::vector<PayloadInfo> ScanReconPayloads();   // payloads\recon: run against one access point
std::vector<PayloadInfo> ScanAlertPayloads();   // payloads\alerts\*.lua (every event) and \<event>\*.lua
PayloadInfo ReadPayloadInfo(const fs::path& p, const std::string& category);
// target: a recon payload's access point (TARGET_* globals / env vars).
// testAlert: runs an alert payload on screen with a made-up alert (ALERT_EVENT ...).
bool StartPayload(const PayloadInfo& p, const ApInfo* target = nullptr, const AlertRec* testAlert = nullptr);
void StopPayload();
void WriteDefaultPayloads();
// --check-lua: compiles (never runs) each file; one "OK file" / "ERROR file: why" line
// each. Returns how many failed.
int CheckLuaFiles(const std::vector<fs::path>& files, std::string& report);
int RunAlertPayloads(const AlertRec& a);
void Vibrate(const std::vector<Note>& notes);
// Shows a dialog and blocks the calling worker until it is answered or cancelled.
std::shared_ptr<DialogWait> AskAndWait(const Dialog& d, const std::atomic<bool>* cancel);
void PushDialog(std::shared_ptr<Dialog> d); // any thread

// watchlist (alerts.cpp)
void LoadWatchlist();
bool IsWatched(const std::string& ssid, const std::string& bssid);
bool ToggleWatch(const std::string& key); // returns true if now watched
fs::path WatchlistFile();
// Opens a payload for editing (never runs it): the .lua editor Windows knows,
// the "edit" verb (.ps1/.bat/.cmd), else Notepad. `how` is a status line.
bool OpenInEditor(const fs::path& file, std::string& how);

// lock (lock.cpp)
bool MakePinHash(const std::string& pin, std::string& saltHex, std::string& hashHex);
bool CheckPin(const std::string& pin, const std::string& saltHex, const std::string& hashHex);

// sysinfo (sysinfo.cpp)
struct PowerInfo { bool hasBattery = false; int percent = -1; bool charging = false; bool onAc = true; };
PowerInfo GetPower();
struct ArpEntry { std::string ip, mac, vendor, type; };
std::vector<ArpEntry> GetArpTable();
struct LocalIp { std::string adapter, ip, gateway; bool wifi = false; };
std::vector<LocalIp> GetLocalIps();
// DNS lookup to an IPv4 address (dotted text, and the raw address in network order).
bool ResolveIPv4(const std::string& host, std::string& ip, uint32_t* addr, std::string& err);
// One ICMP echo. Returns the round trip in ms, or -1 with err ("timed out", ...).
int PingOnce(const std::string& host, int timeoutMs, std::string& ip, std::string& err);
struct ProcStats { double cpuSystem = 0, cpuProcess = 0; uint64_t workingSet = 0; uint64_t handles = 0; int threads = 0; int ramPct = 0; };
ProcStats SampleProcStats(); // call about once a second
std::string FindWireshark();
bool OpenInWireshark(const fs::path& file, std::string& message);
bool RelaunchAsAdmin(std::string& message);

fs::path LootDir();
fs::path PayloadDir();

} // namespace wp
