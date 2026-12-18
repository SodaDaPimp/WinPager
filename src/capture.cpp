// Capture: Npcap loaded at run time (WinPager still starts without it),
// 802.11 / Ethernet decoding, alerts, and a .pcap file in loot\captures.
#include "app.h"
#include "oui.h"
#include "pcap_file.h"
#include "wifi_parse.h"
#include "demo.h"
#include <objbase.h>
#include <wlanapi.h>
#include <algorithm>
#include <map>
#include <set>

namespace wp {

namespace {

// --- the parts of the pcap API we use (ABI-stable since libpcap 1.0) ---
struct pcap;
struct pcap_addr;
struct pcap_if {
    pcap_if* next;
    char* name;
    char* description;
    pcap_addr* addresses;
    uint32_t flags;
};
struct pcap_timeval {
    long tv_sec;
    long tv_usec;
};
struct pcap_pkthdr {
    pcap_timeval ts;
    uint32_t caplen;
    uint32_t len;
};
constexpr uint32_t kIfLoopback = 0x1, kIfUp = 0x2, kIfWireless = 0x8, kIfConnShift = 4, kIfConnMask = 0x30;
constexpr int kErrbuf = 256;

struct NpcapApi {
    HMODULE dll = nullptr;
    int (*findalldevs)(pcap_if**, char*) = nullptr;
    void (*freealldevs)(pcap_if*) = nullptr;
    pcap* (*create)(const char*, char*) = nullptr;
    int (*set_snaplen)(pcap*, int) = nullptr;
    int (*set_promisc)(pcap*, int) = nullptr;
    int (*set_timeout)(pcap*, int) = nullptr;
    int (*set_rfmon)(pcap*, int) = nullptr;
    int (*can_set_rfmon)(pcap*) = nullptr;
    int (*set_immediate_mode)(pcap*, int) = nullptr;
    int (*activate)(pcap*) = nullptr;
    int (*datalink)(pcap*) = nullptr;
    int (*next_ex)(pcap*, pcap_pkthdr**, const unsigned char**) = nullptr;
    void (*close)(pcap*) = nullptr;
    char* (*geterr)(pcap*) = nullptr;
    const char* (*lib_version)() = nullptr;
    const char* (*statustostr)(int) = nullptr;
} api;

template <class T>
bool Bind(T& fn, const char* name, bool required = true) {
    fn = reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(api.dll, name)));
    return fn != nullptr || !required;
}

std::string NpcapDir() {
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    return Narrow(sys) + "\\Npcap";
}

std::string GuidFromNpf(const std::string& name) {
    size_t a = name.find('{'), b = name.find('}');
    if (a == std::string::npos || b == std::string::npos || b < a) return {};
    return name.substr(a + 1, b - a - 1);
}

std::string StatusText(int rc, pcap* p) {
    std::string s = api.statustostr ? api.statustostr(rc) : Fmt("error %d", rc);
    if (p && api.geterr && (rc == -1 || rc == -9)) {
        std::string e = api.geterr(p);
        if (!e.empty()) s += ": " + e;
    }
    return s;
}

// Wi-Fi interface GUIDs, so we can mark Npcap devices that are wireless.
std::set<std::string> WlanGuids() {
    std::set<std::string> out;
    HANDLE h = nullptr;
    DWORD ver = 0;
    if (WlanOpenHandle(2, nullptr, &ver, &h) != ERROR_SUCCESS) return out;
    PWLAN_INTERFACE_INFO_LIST list = nullptr;
    if (WlanEnumInterfaces(h, nullptr, &list) == ERROR_SUCCESS && list) {
        for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
            wchar_t buf[64];
            StringFromGUID2(list->InterfaceInfo[i].InterfaceGuid, buf, 64);
            out.insert(ToUpper(GuidFromNpf(Narrow(buf))));
        }
        WlanFreeMemory(list);
    }
    WlanCloseHandle(h, nullptr);
    return out;
}

// Runs Npcap's WlanHelper.exe with arguments; false if it could not start.
bool RunWlanHelper(const std::string& args, std::string& out, DWORD& code, int timeoutMs) {
    std::string exe = NpcapDir() + "\\WlanHelper.exe";
    std::wstring cmd = L"\"" + Widen(exe) + L"\" " + Widen(args);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return false;
    }
    out.clear();
    char tmp[512];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof(tmp), &got, nullptr) && got) out.append(tmp, got);
    WaitForSingleObject(pi.hProcess, (DWORD)timeoutMs);
    code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(rd);
    out = Trim(FromCodePage(out, CP_OEMCP));
    return true;
}

void HopNote(const std::string& s) {
    App& g = G();
    g.Log("WIDS hop: " + s);
    std::lock_guard<std::mutex> lk(g.capMx);
    g.cap.note = s;
}

// WIDS channel hopping during a monitor-mode capture: 250 ms on each channel.
// Windows picks a channel by its number (wlan_intf_opcode_channel_number), so 6 GHz can't
// be chosen: its channel numbers are the same as 2.4 / 5 GHz ones. If the driver refuses,
// Npcap's WlanHelper.exe is tried; a channel refused three times in a row is dropped.
void HopperMain(std::string guidText, int mode, std::atomic<bool>* stop) {
    App& g = G();
    GUID guid{};
    std::wstring w = Widen("{" + guidText + "}");
    if (guidText.empty() || CLSIDFromString(w.c_str(), &guid) != NOERROR) return HopNote("not a Wi-Fi adapter, no channel hopping");
    std::vector<ULONG> list = {1, 6, 11};
    if (mode >= 2) for (ULONG c : {36, 40, 44, 48, 149, 153, 157, 161, 165}) list.push_back(c);
    HANDLE h = nullptr;
    DWORD ver = 0;
    if (WlanOpenHandle(2, nullptr, &ver, &h) != ERROR_SUCCESS) h = nullptr;
    std::error_code ec;
    bool helper = fs::exists(Utf8ToPath(NpcapDir() + "\\WlanHelper.exe"), ec);
    bool useHelper = false;
    std::map<ULONG, int> fails;
    std::string lastErr;
    size_t i = 0;
    int good = 0;
    g.Log(Fmt("WIDS hop: %zu channels, 250 ms each", list.size()));
    while (!*stop && !g.quitting && !list.empty()) {
        ULONG ch = list[i % list.size()];
        bool ok = false;
        if (!useHelper && h) {
            DWORD rc = WlanSetInterface(h, &guid, wlan_intf_opcode_channel_number, sizeof(ch), &ch, nullptr);
            ok = rc == ERROR_SUCCESS;
            if (!ok) lastErr = WinErrorText(rc);
            if (!ok && good == 0 && i >= 2 && helper) useHelper = true; // never worked: try WlanHelper
        } else if (helper) {
            std::string out;
            DWORD code = 1;
            ok = RunWlanHelper(guidText + " channel " + std::to_string(ch), out, code, 3000) &&
                 (code == 0 || ToLower(out).find("success") != std::string::npos);
            if (!ok) lastErr = out.empty() ? Fmt("WlanHelper exit %lu", code) : out;
        }
        if (ok) {
            good++;
            fails[ch] = 0;
            i++;
        } else if (++fails[ch] >= 3) {
            list.erase(std::find(list.begin(), list.end(), ch));
        } else {
            i++;
        }
        for (int k = 0; k < 5 && !*stop && !g.quitting; k++) Sleep(50);
    }
    if (list.empty()) HopNote("channel hopping stopped: the adapter refused every channel (" + lastErr + ")");
    if (h) WlanCloseHandle(h, nullptr);
}

// ------------------------------------------------------------ live decode
struct Decoder {
    std::map<std::string, int> eapolPairs;     // "ap|client" -> bitmask of messages seen
    std::set<std::string> handshakeDone;
    std::map<std::string, uint64_t> lastProbe; // mac|ssid -> tick, to limit feed spam
    std::deque<uint64_t> deauthTimes;
    uint64_t lastDeauthAlert = 0;
    uint64_t rateTick = 0, ratePackets = 0;
};

void PushRecent(CaptureState& c, FrameRec r) {
    c.recent.push_front(std::move(r));
    while (c.recent.size() > 300) c.recent.pop_back();
}

// Returns false if it isn't an 802.11 frame we understand (or it failed its checksum).
// widsDeauth: WIDS checks deauth floods itself (per sender, PMF-aware), so the simple
// "30 in 10 s" rule here only runs while WIDS frame checks are off.
bool Decode80211(Decoder& dec, int dlt, const uint8_t* data, size_t len, std::vector<AlertRec>& alerts, Dot11Frame& f,
                 bool widsDeauth) {
    App& g = G();
    if (!ParseDot11(dlt, data, len, f)) return false;
    if (f.badFcs) { // the driver says the bytes are damaged: addresses and names may be garbage
        std::lock_guard<std::mutex> lk(g.capMx);
        g.cap.badFcs++;
        return false;
    }
    int64_t now = UnixNow();
    uint64_t tick = TickMs();
    std::lock_guard<std::mutex> lk(g.capMx);
    CaptureState& c = g.cap;
    if (f.type == 0) c.mgmt++;
    else if (f.type == 1) c.ctrl++;
    else if (f.type == 2) c.data++;
    FrameRec rec;
    rec.t = now;
    rec.kind = FrameKindName(f.kind);
    rec.channel = f.channel;
    rec.hasDbm = f.hasSignal;
    rec.dbm = f.dbm;
    if (f.hasAddr2) {
        rec.src = MacToString(f.addr2);
        rec.vendor = OuiDb::I().Short(f.addr2);
    }
    switch (f.kind) {
    case FrameKind::Beacon: {
        c.beacons++;
        std::string ssid = f.ie.ssidHidden ? "<hidden>" : f.ie.ssid;
        auto it = c.beaconAps.find(rec.src);
        if (it == c.beaconAps.end() || it->second != ssid) {
            c.beaconAps[rec.src] = ssid;
            rec.ssid = ssid;
            rec.info = SecurityLabel(f.privacyBit, f.ie);
            PushRecent(c, rec);
        }
        break;
    }
    case FrameKind::ProbeReq: {
        c.probes++;
        std::string ssid = f.ie.ssidHidden || !f.ie.hasSsid ? "<any>" : f.ie.ssid;
        std::string key = rec.src + "|" + ssid;
        auto lp = dec.lastProbe.find(key);
        bool fresh = lp == dec.lastProbe.end() || tick - lp->second > 5000;
        dec.lastProbe[key] = tick;
        if (dec.lastProbe.size() > 5000) dec.lastProbe.clear();
        auto cit = c.clients.find(rec.src);
        bool newClient = cit == c.clients.end();
        ClientRec& cl = c.clients[rec.src];
        if (newClient) {
            cl.mac = rec.src;
            cl.vendor = rec.vendor;
            cl.first = now;
        }
        cl.last = now;
        cl.probes++;
        if (f.hasSignal) cl.dbm = f.dbm;
        if (ssid != "<any>" && std::find(cl.ssids.begin(), cl.ssids.end(), ssid) == cl.ssids.end() && cl.ssids.size() < 32)
            cl.ssids.push_back(ssid);
        if (fresh) {
            rec.ssid = ssid;
            PushRecent(c, rec);
        }
        if (newClient) {
            AlertRec a;
            a.event = "client_probe";
            a.title = "CLIENT PROBE";
            a.summary = Fmt("%s (%s) looking for %s", rec.src.c_str(), rec.vendor.c_str(), ssid.c_str());
            a.detail = Fmt("A device is probing for networks.\nClient: %s\nVendor: %s\nSSID: %s", rec.src.c_str(),
                           rec.vendor.c_str(), ssid.c_str());
            a.vars = {{"mac", rec.src}, {"vendor", rec.vendor}, {"ssid", ssid}};
            alerts.push_back(a);
        }
        break;
    }
    case FrameKind::Deauth:
    case FrameKind::Disassoc: {
        c.deauths++;
        rec.info = f.isProtected ? Fmt("-> %s (PMF protected)", MacToString(f.addr1).c_str())
                                 : Fmt("-> %s reason %u", MacToString(f.addr1).c_str(), f.reason);
        PushRecent(c, rec);
        if (widsDeauth || f.isProtected) break; // protected deauths can't be forged
        dec.deauthTimes.push_back(tick);
        while (!dec.deauthTimes.empty() && tick - dec.deauthTimes.front() > 10000) dec.deauthTimes.pop_front();
        if (dec.deauthTimes.size() >= 30 && tick - dec.lastDeauthAlert > 60000) {
            dec.lastDeauthAlert = tick;
            AlertRec a;
            a.event = "deauth_flood_detected";
            a.title = "DEAUTH FLOOD";
            a.summary = Fmt("%zu deauth/disassoc frames in 10s", dec.deauthTimes.size());
            a.detail = Fmt("Many deauthentication frames were seen.\nLast source: %s\nLast target: %s\nBSSID: %s",
                           rec.src.c_str(), MacToString(f.addr1).c_str(), MacToString(f.addr3).c_str());
            a.vars = {{"source_mac", rec.src}, {"destination_mac", MacToString(f.addr1)}, {"ap_mac", MacToString(f.addr3)}};
            alerts.push_back(a);
        }
        break;
    }
    case FrameKind::Eapol: {
        c.eapol++;
        const uint8_t *ap = nullptr, *cl = nullptr;
        DataFramePeers(f, &ap, &cl);
        std::string apS = MacToString(ap), clS = MacToString(cl);
        rec.src = apS;
        rec.vendor = OuiDb::I().Short(ap);
        rec.info = f.eapolMsg ? Fmt("M%d  client %s", f.eapolMsg, clS.c_str()) : "EAPOL (not 4-way)";
        PushRecent(c, rec);
        if (f.eapolMsg) {
            std::string key = apS + "|" + clS;
            int& mask = dec.eapolPairs[key];
            mask |= 1 << f.eapolMsg;
            bool complete = ((mask & 6) == 6) || ((mask & 12) == 12); // M1+M2 or M2+M3
            if (complete && !dec.handshakeDone.count(key)) {
                dec.handshakeDone.insert(key);
                c.handshakes++;
                std::string ssid = c.beaconAps.count(apS) ? c.beaconAps[apS] : "?";
                AlertRec a;
                a.event = "handshake_captured";
                a.title = "HANDSHAKE";
                a.summary = Fmt("%s  AP %s  client %s", ssid.c_str(), apS.c_str(), clS.c_str());
                a.detail = Fmt("WPA 4-way handshake frames were captured.\nSSID: %s\nAP: %s\nClient: %s\nSaved in: %s",
                               ssid.c_str(), apS.c_str(), clS.c_str(), RelToApp(c.file).c_str());
                a.vars = {{"ssid", ssid}, {"ap_mac", apS}, {"client_mac", clS}, {"pcap", PathToUtf8(c.file)}};
                alerts.push_back(a);
            }
        }
        break;
    }
    default: break;
    }
    return true;
}

void DecodeNet(int dlt, const uint8_t* data, size_t len) {
    NetPacket p;
    if (!ParseNetPacket(dlt, data, len, p)) return;
    App& g = G();
    std::lock_guard<std::mutex> lk(g.capMx);
    CaptureState& c = g.cap;
    if (p.arp) c.arp++;
    if (p.ipv4) c.ipv4++;
    if (p.ipv6) c.ipv6++;
    if (p.tcp) c.tcp++;
    if (p.udp) c.udp++;
    if (p.icmp) c.icmp++;
    if (p.dns) c.dns++;
    FrameRec r;
    r.t = UnixNow();
    if (p.arp && !p.arpText.empty()) {
        r.kind = "ARP";
        r.info = p.arpText;
        PushRecent(c, r);
    } else if (p.dns && p.dnsQuery) {
        r.kind = "DNS";
        r.src = p.src;
        r.info = "? " + p.dnsName;
        PushRecent(c, r);
    } else if (p.tcpSyn) {
        r.kind = "TCP";
        r.src = p.src;
        r.info = Fmt("SYN -> %s:%d", p.dst.c_str(), p.dport);
        PushRecent(c, r);
    }
}

// --demo: the same recording, counting and decoding, fed with made-up packets (demo.cpp).
void DemoCaptureMain(const std::string& devDesc) {
    App& g = G();
    const int dlt = 1; // Ethernet
    fs::path file = LootDir() / "captures" / Utf8ToPath("capture_" + NowStamp() + ".pcap");
    std::error_code ec;
    fs::create_directories(file.parent_path(), ec);
    PcapFile out;
    bool saving = out.Open(file, dlt);
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        g.cap.dlt = dlt;
        g.cap.rfmon = false;
        g.cap.file = saving ? file : fs::path();
        if (!saving) g.cap.note = "could not create the .pcap file";
    }
    g.Log(Fmt("capture started on %s dlt=%d rfmon=0 (demo: made-up traffic)", devDesc.c_str(), dlt));
    g.SetStatus("CAPTURING PACKETS");
    PlaySfx(Sfx::Confirm);
    uint64_t n = 0, rateTick = TickMs(), ratePackets = 0, lastFlush = TickMs();
    while (!g.capStop && !g.quitting) {
        Sleep(20);
        int burst = 1 + (int)(n % 3);
        for (int k = 0; k < burst; k++) {
            std::vector<uint8_t> pkt = DemoPacket(n++);
            FILETIME ft;
            GetSystemTimeAsFileTime(&ft);
            uint64_t us = ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ULL) / 10;
            if (saving) out.Write((uint32_t)(us / 1000000), (uint32_t)(us % 1000000), pkt.data(), (uint32_t)pkt.size(), (uint32_t)pkt.size());
            {
                std::lock_guard<std::mutex> lk(g.capMx);
                g.cap.packets++;
                g.cap.bytes += pkt.size();
                g.cap.fileBytes = out.Bytes();
            }
            ratePackets++;
            DecodeNet(dlt, pkt.data(), pkt.size());
        }
        uint64_t tick = TickMs();
        if (tick - rateTick >= 1000) {
            std::lock_guard<std::mutex> lk(g.capMx);
            g.cap.rate = ratePackets * 1000.0 / (double)(tick - rateTick);
            ratePackets = 0;
            rateTick = tick;
        }
        if (tick - lastFlush > 1000) {
            out.Flush();
            lastFlush = tick;
        }
    }
    out.Close();
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        g.cap.running = false;
        g.cap.stopped = UnixNow();
        g.cap.rate = 0;
    }
    g.Log("capture stopped");
    if (!g.quitting) {
        g.SetStatus(saving ? "PCAP SAVED TO LOOT" : "CAPTURE STOPPED");
        PlaySfx(Sfx::PayloadDone);
    }
}

void CaptureMain(std::string devName, std::string devDesc, bool rfmon) {
    App& g = G();
    if (g.demo) return DemoCaptureMain(devDesc);
    auto fail = [&](const std::string& e) {
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            g.cap.running = false;
            g.cap.error = e;
            g.cap.stopped = UnixNow();
        }
        g.Log("capture: " + e);
        g.SetStatus("CAPTURE: " + ToUpper(e), 6000);
        PlaySfx(Sfx::Error);
    };
    char err[kErrbuf] = {0};
    pcap* p = api.create(devName.c_str(), err);
    if (!p) return fail(std::string("open failed: ") + err);
    // Monitor mode only if the driver can do it; otherwise capture this PC's own traffic instead of failing.
    std::string fallback;
    if (rfmon) {
        int can = api.can_set_rfmon ? api.can_set_rfmon(p) : 0;
        if (can != 1) {
            fallback = can == 0 ? "no monitor mode on this adapter - capturing this PC's own traffic"
                                : "monitor check failed (" + StatusText(can, p) + ") - capturing this PC's own traffic";
            rfmon = false;
        }
    }
    api.set_snaplen(p, 65535);
    api.set_promisc(p, rfmon ? 0 : 1);
    api.set_timeout(p, 100);
    if (api.set_immediate_mode) api.set_immediate_mode(p, 1);
    if (rfmon) api.set_rfmon(p, 1);
    int rc = api.activate(p);
    if (rc < 0) {
        std::string e = StatusText(rc, p);
        api.close(p);
        if (rc == -8 /*PERM_DENIED*/ || e.find("ermission") != std::string::npos) e += " (try Run as administrator)";
        return fail(e);
    }
    int dlt = api.datalink(p);
    fs::path file = LootDir() / "captures" / Utf8ToPath("capture_" + NowStamp() + ".pcap");
    std::error_code ec;
    fs::create_directories(file.parent_path(), ec);
    PcapFile out;
    bool saving = out.Open(file, dlt);
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        CaptureState& c = g.cap;
        c.dlt = dlt;
        c.rfmon = rfmon;
        c.file = saving ? file : fs::path();
        c.note = rc > 0 ? "warning: " + StatusText(rc, p) : std::string();
        if (!saving) c.note = "could not create the .pcap file";
        if (rfmon && dlt != 127 && dlt != 105) c.note = Fmt("monitor mode asked, but link type is %d", dlt);
        if (!fallback.empty()) c.note = fallback;
    }
    if (!fallback.empty()) g.Log("capture: " + fallback);
    g.Log(Fmt("capture started on %s dlt=%d rfmon=%d", devDesc.c_str(), dlt, rfmon ? 1 : 0));
    g.SetStatus(rfmon ? "CAPTURING 802.11 (MONITOR)" : "CAPTURING PACKETS");
    PlaySfx(Sfx::Confirm);

    Decoder dec;
    dec.rateTick = TickMs();
    uint64_t lastFlush = TickMs(), started = TickMs(), cfgTick = 0;
    bool widsFrames = false;
    std::string endError;
    // WIDS channel hopping (Settings > WIDS): only in monitor mode, and only if asked for
    std::atomic<bool> hopStop{false};
    std::thread hopper;
    {
        Config cfg = g.Cfg();
        bool radio = dlt == 127 || dlt == 105 || dlt == 119 || dlt == 163 || dlt == 192;
        if (rfmon && radio && cfg.widsOn && cfg.widsHop > 0)
            hopper = std::thread(HopperMain, GuidFromNpf(devName), cfg.widsHop, &hopStop);
    }
    while (!g.capStop && !g.quitting) {
        pcap_pkthdr* hdr = nullptr;
        const unsigned char* pkt = nullptr;
        int r = api.next_ex(p, &hdr, &pkt);
        uint64_t tick = TickMs();
        if (r == 1 && hdr && pkt) {
            uint32_t cl = std::min<uint32_t>(hdr->caplen, 65535);
            if (saving) out.Write((uint32_t)hdr->ts.tv_sec, (uint32_t)hdr->ts.tv_usec, pkt, cl, hdr->len);
            {
                std::lock_guard<std::mutex> lk(g.capMx);
                g.cap.packets++;
                g.cap.bytes += hdr->len;
                g.cap.fileBytes = out.Bytes();
            }
            dec.ratePackets++;
            if (tick - cfgTick >= 1000) {
                Config cfg = g.Cfg();
                widsFrames = cfg.widsOn && cfg.widsFrames;
                cfgTick = tick;
            }
            std::vector<AlertRec> alerts;
            size_t skip = 0;
            int d11 = Dot11Dlt(dlt, pkt, cl, skip); // radiotap / raw 802.11, or Prism / AVS / PPI in front
            if (d11 >= 0) {
                Dot11Frame f;
                bool ok = Decode80211(dec, d11, pkt + skip, cl - skip, alerts, f, widsFrames);
                for (auto& a : alerts) RaiseAlert(a);
                if (ok && widsFrames) {
                    int64_t ms = (int64_t)hdr->ts.tv_sec * 1000 + hdr->ts.tv_usec / 1000;
                    WidsOnFrame(f, ms, hdr->caplen < hdr->len, tick - started < 10000);
                }
            } else {
                DecodeNet(dlt, pkt, cl);
            }
        } else if (r < 0) {
            endError = StatusText(r, p);
            break;
        }
        if (tick - dec.rateTick >= 1000) {
            std::lock_guard<std::mutex> lk(g.capMx);
            g.cap.rate = dec.ratePackets * 1000.0 / (double)(tick - dec.rateTick);
            dec.ratePackets = 0;
            dec.rateTick = tick;
        }
        if (tick - lastFlush > 1000) {
            out.Flush();
            lastFlush = tick;
        }
    }
    hopStop = true;
    if (hopper.joinable()) hopper.join();
    out.Close();
    api.close(p);
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        g.cap.running = false;
        g.cap.stopped = UnixNow();
        g.cap.rate = 0;
        if (!endError.empty()) g.cap.error = "capture ended: " + endError;
    }
    g.Log("capture stopped" + (endError.empty() ? std::string() : ": " + endError));
    if (!g.quitting) {
        g.SetStatus(saving ? "PCAP SAVED TO LOOT" : "CAPTURE STOPPED");
        PlaySfx(Sfx::PayloadDone);
    }
}

} // namespace

bool LoadNpcap() {
    App& g = G();
    if (g.demo) { // made-up adapters: one online Ethernet, one Wi-Fi without monitor mode, loopback
        {
            std::lock_guard<std::mutex> lk(g.capMx);
            g.cap.npcap = true;
            g.cap.npcapError.clear();
            g.cap.npcapVersion = "Npcap (demo mode: made-up adapters and traffic)";
        }
        g.Log("npcap: demo mode");
        RefreshCaptureDevices();
        return true;
    }
    if (api.dll) return true;
    std::string dir = NpcapDir();
    std::wstring full = Widen(dir + "\\wpcap.dll");
    // Full path + altered search path finds Packet.dll next to wpcap.dll.
    api.dll = LoadLibraryExW(full.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!api.dll) api.dll = LoadLibraryW(L"wpcap.dll"); // WinPcap-compatible install
    std::string err;
    if (!api.dll) err = "Npcap is not installed";
    bool ok = api.dll && Bind(api.findalldevs, "pcap_findalldevs") && Bind(api.freealldevs, "pcap_freealldevs") &&
              Bind(api.create, "pcap_create") && Bind(api.set_snaplen, "pcap_set_snaplen") &&
              Bind(api.set_promisc, "pcap_set_promisc") && Bind(api.set_timeout, "pcap_set_timeout") &&
              Bind(api.set_rfmon, "pcap_set_rfmon") && Bind(api.can_set_rfmon, "pcap_can_set_rfmon") &&
              Bind(api.set_immediate_mode, "pcap_set_immediate_mode", false) && Bind(api.activate, "pcap_activate") &&
              Bind(api.datalink, "pcap_datalink") && Bind(api.next_ex, "pcap_next_ex") && Bind(api.close, "pcap_close") &&
              Bind(api.geterr, "pcap_geterr") && Bind(api.lib_version, "pcap_lib_version") &&
              Bind(api.statustostr, "pcap_statustostr", false);
    if (api.dll && !ok) {
        err = "wpcap.dll is too old (need Npcap)";
        FreeLibrary(api.dll);
        api.dll = nullptr;
    }
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        g.cap.npcap = ok;
        g.cap.npcapError = err;
        g.cap.npcapVersion = ok ? api.lib_version() : "";
    }
    g.Log(ok ? "npcap: " + std::string(api.lib_version()) : "npcap: " + err);
    if (ok) RefreshCaptureDevices();
    return ok;
}

void RefreshCaptureDevices() {
    App& g = G();
    if (g.demo) {
        std::vector<CapDevice> devs(3);
        devs[0].name = "\\Device\\NPF_{DEMO-ETHERNET}";
        devs[0].desc = "Intel(R) Ethernet Connection I219-V";
        devs[0].up = devs[0].online = true;
        devs[0].conn = 1;
        devs[1].name = "\\Device\\NPF_{DEMO-WIFI}";
        devs[1].desc = "Intel(R) Wi-Fi 6E AX211 160MHz";
        devs[1].up = devs[1].wireless = true;
        devs[1].monitor = 0;
        devs[1].conn = 2;
        devs[2].name = "\\Device\\NPF_Loopback";
        devs[2].desc = "Adapter for loopback traffic capture";
        devs[2].up = devs[2].loopback = true;
        devs[2].conn = 3;
        std::lock_guard<std::mutex> lk(g.capMx);
        g.cap.devices = devs;
        return;
    }
    if (!api.dll) return;
    std::vector<CapDevice> devs;
    pcap_if* all = nullptr;
    char err[kErrbuf] = {0};
    if (api.findalldevs(&all, err) == 0) {
        std::set<std::string> wifi = WlanGuids();
        std::set<std::string> online = OnlineAdapterGuids();
        for (pcap_if* d = all; d; d = d->next) {
            CapDevice cd;
            cd.name = d->name ? d->name : "";
            cd.desc = d->description ? d->description : cd.name;
            if (StartsWith(cd.desc, "Network adapter '") && cd.desc.size() > 18) {
                size_t q = cd.desc.find('\'', 17);
                cd.desc = cd.desc.substr(17, q == std::string::npos ? std::string::npos : q - 17);
            }
            cd.guid = GuidFromNpf(cd.name);
            cd.loopback = (d->flags & kIfLoopback) != 0;
            cd.up = (d->flags & kIfUp) != 0;
            // Windows' Wi-Fi list decides; Npcap's "wireless" flag also covers Bluetooth, so it's only used
            // when that list is empty (WLAN service off) and never for Bluetooth.
            bool btooth = ToLower(cd.desc).find("bluetooth") != std::string::npos;
            cd.wireless = wifi.count(ToUpper(cd.guid)) > 0 || (wifi.empty() && (d->flags & kIfWireless) != 0 && !btooth);
            cd.conn = (int)((d->flags & kIfConnMask) >> kIfConnShift);
            cd.online = online.count(ToUpper(cd.guid)) > 0;
            if (cd.wireless && api.can_set_rfmon) { // ask the driver now, so SETUP can say so before START
                char e2[kErrbuf] = {0};
                if (pcap* p = api.create(cd.name.c_str(), e2)) {
                    int can = api.can_set_rfmon(p);
                    cd.monitor = can == 1 ? 1 : can == 0 ? 0 : -1;
                    api.close(p);
                }
            }
            devs.push_back(cd);
        }
        api.freealldevs(all);
    }
    // Wi-Fi that can do monitor mode first, then the adapters this PC is online with, other Wi-Fi,
    // other connected (virtual) adapters, the rest; loopback last.
    auto rank = [](const CapDevice& d) {
        if (d.loopback) return 9;
        if (d.wireless && d.monitor == 1) return 0;
        if (d.online) return 1;
        if (d.wireless) return 2;
        return d.conn == 1 ? 3 : 4;
    };
    std::stable_sort(devs.begin(), devs.end(), [&](const CapDevice& a, const CapDevice& b) { return rank(a) < rank(b); });
    std::lock_guard<std::mutex> lk(g.capMx);
    g.cap.devices = devs;
}

bool StartCapture(const std::string& devName, bool rfmon, std::string& error) {
    App& g = G();
    if (!api.dll && !g.demo) {
        error = "Npcap is not installed";
        return false;
    }
    std::string desc;
    {
        std::lock_guard<std::mutex> lk(g.capMx);
        if (g.cap.running) {
            error = "already capturing";
            return false;
        }
        for (auto& d : g.cap.devices)
            if (d.name == devName) desc = d.desc;
        if (desc.empty()) {
            error = "pick an adapter first";
            return false;
        }
        CaptureState& c = g.cap;
        c.running = true;
        c.error.clear();
        c.note.clear();
        c.devDesc = desc;
        c.started = UnixNow();
        c.stopped = 0;
        c.packets = c.bytes = c.fileBytes = 0;
        c.mgmt = c.ctrl = c.data = c.beacons = c.probes = c.deauths = c.eapol = c.handshakes = 0;
        c.arp = c.ipv4 = c.ipv6 = c.tcp = c.udp = c.icmp = c.dns = 0;
        c.rate = 0;
        c.recent.clear();
        c.clients.clear();
        c.beaconAps.clear();
        c.dlt = -1;
    }
    if (g.capThread.joinable()) g.capThread.join();
    g.capStop = false;
    g.capThread = std::thread(CaptureMain, devName, desc, rfmon);
    return true;
}

void StopCapture() {
    App& g = G();
    g.capStop = true;
    if (g.capThread.joinable()) g.capThread.join();
}

bool ResetAdapterToManaged(const std::string& devName, std::string& msg) {
    if (G().demo) {
        msg = "demo mode: made-up adapters, nothing to change";
        return false;
    }
    std::string guid = GuidFromNpf(devName);
    if (guid.empty()) {
        msg = "not a Wi-Fi adapter";
        return false;
    }
    std::string exe = NpcapDir() + "\\WlanHelper.exe";
    std::error_code ec;
    if (!fs::exists(Utf8ToPath(exe), ec)) {
        msg = "WlanHelper.exe not found (install Npcap with raw 802.11 support)";
        return false;
    }
    if (!IsElevated()) {
        msg = "needs Run as administrator";
        return false;
    }
    std::string out;
    DWORD code = 1;
    if (!RunWlanHelper(guid + " mode managed", out, code, 10000)) {
        msg = "could not start WlanHelper: " + WinErrorText(GetLastError());
        return false;
    }
    bool success = code == 0 || ToLower(out).find("success") != std::string::npos;
    msg = success ? "adapter set back to managed mode" : "WlanHelper: " + (out.empty() ? Fmt("exit %lu", code) : out);
    return success;
}

} // namespace wp
