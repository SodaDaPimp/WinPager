// WinPager WIDS - Linux sensor.
//
// The same detection engine WinPager runs (src/wids.cpp + src/wifi_parse.cpp), driven by
// libpcap instead of Npcap, for a headless box with a monitor-mode Wi-Fi card. It only
// listens: it reads 802.11 management frames and writes one NDJSON finding per line, ready
// for Wazuh (see ../wazuh). It never transmits.
//
//   sudo ./winpager-wids -i wlan0mon -t trusted.txt -o /var/log/winpager-wids/wids.ndjson --hop
//   ./winpager-wids -r capture.pcapng -t trusted.txt      # check a saved capture
//   ./winpager-wids --selftest                            # run the built-in sample
//
// Build: ./build.sh   (needs g++, libpcap-dev). Install the service: see winpager-wids.service.
//
// SIGHUP reloads the trusted list; SIGINT/SIGTERM stop cleanly.
#include "../../../src/wids.h"
#include "../../../src/wifi_parse.h"
#include <pcap.h>

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <syslog.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace wp;

namespace {

std::atomic<bool> g_stop{false};
std::atomic<bool> g_reload{false};

void OnSignal(int sig) {
    if (sig == SIGHUP) g_reload = true;
    else g_stop = true;
}

std::string ReadFile(const std::string& path, bool& ok) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { ok = false; return {}; }
    ok = true;
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

std::vector<WidsTrust> LoadTrusted(const std::string& path) {
    if (path.empty()) return {};
    bool ok = false;
    std::string text = ReadFile(path, ok);
    if (!ok) { fprintf(stderr, "winpager-wids: cannot read trusted file %s\n", path.c_str()); return {}; }
    std::vector<std::string> problems;
    auto list = ParseTrustText(text, &problems);
    for (const std::string& p : problems) fprintf(stderr, "winpager-wids: trusted %s\n", p.c_str());
    return list;
}

// Append one finding, rotating the log at ~5 MB through .1 .. .5.
class Output {
public:
    explicit Output(std::string path) : path_(std::move(path)) {}
    void Write(const std::string& line) {
        if (path_.empty()) { fputs(line.c_str(), stdout); fputc('\n', stdout); fflush(stdout); return; }
        Rotate(line.size() + 1);
        std::ofstream f(path_, std::ios::app | std::ios::binary);
        if (f) { f << line << '\n'; written_ += line.size() + 1; }
    }

private:
    void Rotate(size_t more) {
        if (written_ == 0) { std::ifstream f(path_, std::ios::ate | std::ios::binary); if (f) written_ = (size_t)f.tellg(); }
        if (written_ + more < 5u * 1024 * 1024) return;
        for (int i = 4; i >= 1; i--) { std::string a = path_ + "." + std::to_string(i), b = path_ + "." + std::to_string(i + 1); rename(a.c_str(), b.c_str()); }
        rename(path_.c_str(), (path_ + ".1").c_str());
        written_ = 0;
    }
    std::string path_;
    size_t written_ = 0;
};

int SevPriority(WidsSev s) {
    switch (s) {
    case WidsSev::Critical: return LOG_CRIT;
    case WidsSev::High: return LOG_WARNING;
    case WidsSev::Medium: return LOG_NOTICE;
    default: return LOG_INFO;
    }
}

void Emit(Output& out, const WidsEvent& e, const std::string& iface) {
    std::string line = WidsJson(e, "winpager", "linux", iface);
    out.Write(line);
    if (e.sev >= WidsSev::High) syslog(SevPriority(e.sev), "%s: %s", e.title.c_str(), e.summary.c_str());
}

// Channel hopper: ask `iw` to park the card on each channel in turn. Honest and simple;
// no raw nl80211. Only runs on a live interface when --hop is given.
void HopThread(std::string iface, std::vector<int> chans) {
    size_t i = 0;
    while (!g_stop && !chans.empty()) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "iw dev %s set channel %d >/dev/null 2>&1", iface.c_str(), chans[i % chans.size()]);
        if (system(cmd) != 0) { /* a refused channel is skipped silently */ }
        i++;
        for (int t = 0; t < 25 && !g_stop; t++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

std::vector<int> ParseChannels(const std::string& csv) {
    std::vector<int> out;
    std::string n;
    for (size_t i = 0; i <= csv.size(); i++) {
        if (i == csv.size() || csv[i] == ',') { if (!n.empty()) { out.push_back(atoi(n.c_str())); n.clear(); } }
        else if (csv[i] >= '0' && csv[i] <= '9') n.push_back(csv[i]);
    }
    return out;
}

int RunSelftest() {
    std::vector<uint8_t> bytes = MakePcap(127, WidsSamplePackets());
    size_t pos = 0;
    PcapReader r([&](uint8_t* dst, size_t n) {
        size_t m = std::min(n, bytes.size() - pos);
        memcpy(dst, bytes.data() + pos, m);
        pos += m;
        return m;
    });
    WidsOptions o;
    o.trusted = WidsSampleTrusted();
    WidsFileResult res = WidsCheckFile(r, o, nullptr, "selftest");
    printf("%s", WidsFileSummary(res, "built-in sample").c_str());
    if (!res.error.empty()) { printf("ERROR: %s\n", res.error.c_str()); return 1; }
    printf("selftest: %zu findings (expected 16)\n", res.events.size());
    return res.events.size() == 16 ? 0 : 1;
}

int RunFile(const std::string& path, WidsOptions o, const std::string& outPath) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { fprintf(stderr, "winpager-wids: cannot open %s\n", path.c_str()); return 1; }
    PcapReader r([&](uint8_t* dst, size_t n) -> size_t { f.read((char*)dst, (std::streamsize)n); return (size_t)f.gcount(); });
    WidsFileResult res = WidsCheckFile(r, o, nullptr, path);
    if (!res.error.empty()) { fprintf(stderr, "winpager-wids: %s\n", res.error.c_str()); return 1; }
    Output out(outPath);
    for (const WidsEvent& e : res.events) Emit(out, e, path);
    fprintf(stderr, "%s", WidsFileSummary(res, path).c_str());
    return 0;
}

int RunLive(const std::string& iface, WidsOptions o, const std::string& outPath, const std::string& trustedPath,
            bool hop, const std::vector<int>& chans) {
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* p = pcap_create(iface.c_str(), errbuf);
    if (!p) { fprintf(stderr, "winpager-wids: %s\n", errbuf); return 1; }
    pcap_set_snaplen(p, 65535);
    pcap_set_promisc(p, 1);
    pcap_set_timeout(p, 200);
    pcap_set_rfmon(p, 1); // monitor mode; harmless if the card is already in it
    if (pcap_activate(p) != 0) {
        fprintf(stderr, "winpager-wids: activate %s failed: %s\n", iface.c_str(), pcap_geterr(p));
        fprintf(stderr, "  put the card in monitor mode first (e.g. airmon-ng start %s).\n", iface.c_str());
        pcap_close(p);
        return 1;
    }
    int dlt = pcap_datalink(p);
    if (dlt != 127 && dlt != 105 && dlt != 119 && dlt != 163 && dlt != 192) {
        fprintf(stderr, "winpager-wids: %s is link type %d, not 802.11 - need monitor mode.\n", iface.c_str(), dlt);
        pcap_close(p);
        return 1;
    }
    WidsEngine eng;
    eng.Configure(o);
    Output out(outPath);
    openlog("winpager-wids", LOG_PID, LOG_DAEMON);
    std::thread hopper;
    if (hop) hopper = std::thread(HopThread, iface, chans);

    fprintf(stderr, "winpager-wids: listening on %s (link %d)%s\n", iface.c_str(), dlt, hop ? ", hopping" : "");
    std::vector<WidsEvent> evs;
    while (!g_stop) {
        if (g_reload) {
            g_reload = false;
            o.trusted = LoadTrusted(trustedPath);
            eng.Configure(o);
            fprintf(stderr, "winpager-wids: reloaded %zu trusted networks\n", o.trusted.size());
        }
        struct pcap_pkthdr* h = nullptr;
        const u_char* data = nullptr;
        int rc = pcap_next_ex(p, &h, &data);
        if (rc == 0) continue;   // timeout
        if (rc < 0) break;       // error / end
        size_t skip = 0;
        int d2 = Dot11Dlt(dlt, data, h->caplen, skip);
        if (d2 < 0) { d2 = dlt; skip = 0; }
        Dot11Frame fr;
        if (!ParseDot11(d2, data + skip, h->caplen - skip, fr)) continue;
        int64_t tMs = (int64_t)h->ts.tv_sec * 1000 + h->ts.tv_usec / 1000;
        bool truncated = h->caplen < h->len;
        evs.clear();
        eng.OnFrame(fr, tMs, iface, evs, truncated);
        for (const WidsEvent& e : evs) Emit(out, e, iface);
    }
    if (hopper.joinable()) hopper.join();
    const WidsEngine::Stats& s = eng.GetStats();
    fprintf(stderr, "winpager-wids: stopped. %llu frames, %llu beacons, %llu events\n",
            (unsigned long long)s.frames, (unsigned long long)s.beacons, (unsigned long long)s.events);
    closelog();
    pcap_close(p);
    return 0;
}

void Usage() {
    fprintf(stderr,
            "WinPager WIDS (Linux). Passive 802.11 monitor; writes NDJSON findings.\n"
            "  -i IFACE     listen live on a monitor-mode interface (e.g. wlan0mon)\n"
            "  -r FILE      check a saved capture (.pcap / .pcapng) instead\n"
            "  -t FILE      trusted-network list (same format as WinPager)\n"
            "  -o FILE      write findings here (default: stdout)\n"
            "  --hop        hop channels with `iw` (live only)\n"
            "  --freqs LIST channels to hop, e.g. 1,6,11,36,40 (default 1,6,11)\n"
            "  --strict     flag every AP not on the trusted list\n"
            "  --no-weak    do not report OPEN/WEP/WPA1 APs\n"
            "  --probes N   client probes: 0 off, 1 trusted names, 2 all (default 1)\n"
            "  --selftest   run the built-in sample and exit\n");
}

} // namespace

int main(int argc, char** argv) {
    std::string iface, file, trusted, outPath, freqs;
    bool hop = false, selftest = false;
    WidsOptions o;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) { fprintf(stderr, "winpager-wids: %s needs a value\n", name); exit(2); }
            return argv[++i];
        };
        if (a == "-i") iface = next("-i");
        else if (a == "-r") file = next("-r");
        else if (a == "-t") trusted = next("-t");
        else if (a == "-o") outPath = next("-o");
        else if (a == "--freqs") freqs = next("--freqs");
        else if (a == "--hop") hop = true;
        else if (a == "--strict") o.strictAllowlist = true;
        else if (a == "--no-weak") o.weakAps = false;
        else if (a == "--probes") o.probes = atoi(next("--probes").c_str());
        else if (a == "--selftest") selftest = true;
        else if (a == "-h" || a == "--help") { Usage(); return 0; }
        else { fprintf(stderr, "winpager-wids: unknown option %s\n", a.c_str()); Usage(); return 2; }
    }
    if (selftest) return RunSelftest();
    o.trusted = LoadTrusted(trusted);

    signal(SIGINT, OnSignal);
    signal(SIGTERM, OnSignal);
    signal(SIGHUP, OnSignal);

    if (!file.empty()) return RunFile(file, o, outPath);
    if (!iface.empty()) {
        std::vector<int> chans = freqs.empty() ? std::vector<int>{1, 6, 11} : ParseChannels(freqs);
        return RunLive(iface, o, outPath, trusted, hop, chans);
    }
    Usage();
    return 2;
}
