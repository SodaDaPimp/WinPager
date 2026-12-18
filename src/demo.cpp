// --demo data: made-up access points and packets (see demo.h).
#include "common.h"
#include "demo.h"
#include "oui.h"
#include "wifi_parse.h"
#include <algorithm>
#include <cmath>

namespace wp {

namespace {

struct DemoApDef {
    const char* ssid;   // nullptr = hidden network
    const char* mac;
    int freq, rssi;
    const char* security;
    const char* akm;
    const char* phy;
    int stations, util; // -1 = the AP does not say
    bool connected;
    int fromScan;       // first scan that finds it
};

// Made-up names; the first half of each address is a real maker's prefix so the vendor column fills in.
const DemoApDef kAps[] = {
    {"HOME-NETWORK-5G", "A0:40:A0:5C:21:7E", 5180, -42, "WPA2/WPA3", "PSK+SAE", "Wi-Fi 6", 4, 12, true, 1},
    {"HOME-NETWORK", "A0:40:A0:5C:21:7D", 2437, -46, "WPA2/WPA3", "PSK+SAE", "Wi-Fi 6", 3, 31, false, 1},
    {"SkyLab-6E", "24:A4:3C:9E:10:42", 6135, -57, "WPA3", "SAE", "Wi-Fi 7", 1, 3, false, 1},
    {"CoffeeHouse Guest", "00:18:0A:7B:33:C1", 2462, -63, "OPEN", "", "Wi-Fi 4", 14, 38, false, 1},
    {"TP-Link_4F2A", "50:C7:BF:31:4F:2A", 2412, -66, "WPA2", "PSK", "Wi-Fi 4", 2, 22, false, 1},
    {"OfficeNet", "B4:FB:E4:62:A8:10", 5745, -69, "WPA2-ENT", "802.1X", "Wi-Fi 6", 9, 17, false, 1},
    {nullptr, "B4:FB:E4:62:A8:11", 5745, -70, "WPA2-ENT", "802.1X", "Wi-Fi 6", 9, 17, false, 1},
    {"DIRECT-7A-HP OfficeJet", "3C:52:82:17:7A:0E", 2437, -74, "WPA2", "PSK", "Wi-Fi 4", -1, -1, false, 1},
    {"Apartment-3B", "04:D9:F5:A1:3B:06", 5220, -77, "WPA2", "PSK", "Wi-Fi 5", 3, 9, false, 1},
    {"Pixel_7731", "3A:91:5D:0C:77:31", 2412, -79, "WPA3", "SAE", "Wi-Fi 6", 1, -1, false, 1},
    {"Neighbors_WiFi", "10:DA:43:88:02:5B", 2462, -83, "WPA2", "PSK", "Wi-Fi 4", -1, -1, false, 1},
    {"RaspberryPi-Lab", "E4:5F:01:3D:9C:44", 2437, -86, "WPA2", "PSK", "Wi-Fi 4", 0, -1, false, 1},
    {"Guest-Lounge", "00:18:0A:7B:40:02", 5240, -71, "OPEN", "", "Wi-Fi 5", 6, 14, false, 3},
    // From the sixth scan an open copy of HOME-NETWORK from another (made-up, randomized)
    // address: an "evil twin" for the WIDS screen to catch.
    {"HOME-NETWORK", "DA:A1:19:4E:22:90", 2437, -80, "OPEN", "", "Wi-Fi 4", 0, -1, false, 6},
};

// ---- packet building (network byte order)
using Bytes = std::vector<uint8_t>;

void Put16(Bytes& b, uint16_t v) {
    b.push_back((uint8_t)(v >> 8));
    b.push_back((uint8_t)v);
}
void PutMac(Bytes& b, const char* mac) {
    uint8_t m[6]{};
    ParseMac(mac, m);
    b.insert(b.end(), m, m + 6);
}
void PutIp(Bytes& b, const uint8_t ip[4]) { b.insert(b.end(), ip, ip + 4); }

uint16_t Checksum(const uint8_t* p, size_t n, uint32_t sum = 0) {
    for (size_t i = 0; i + 1 < n; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) sum += (uint32_t)(p[n - 1] << 8);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

const char* kPcMac = "8C:EC:4B:5A:10:23"; // this (made-up) PC
const char* kGwMac = "A0:40:A0:5C:21:7C"; // its router
const char* kPrMac = "3C:52:82:17:7A:0F"; // a printer
const uint8_t kPc[4] = {192, 168, 1, 23};
const uint8_t kGw[4] = {192, 168, 1, 1};
const uint8_t kPr[4] = {192, 168, 1, 40};
// Documentation-only address blocks (RFC 5737): they belong to nobody.
const uint8_t kWeb[4][4] = {{203, 0, 113, 10}, {198, 51, 100, 7}, {203, 0, 113, 55}, {192, 0, 2, 25}};
const char* kNames[] = {"example.com", "www.example.org", "github.com", "www.wikipedia.org", "time.windows.com",
                        "www.bing.com"};

Bytes Ether(const char* dst, const char* src, uint16_t type) {
    Bytes b;
    PutMac(b, dst);
    PutMac(b, src);
    Put16(b, type);
    return b;
}

Bytes Arp(bool reply) {
    Bytes b = Ether(reply ? kPcMac : "FF:FF:FF:FF:FF:FF", reply ? kGwMac : kPcMac, 0x0806);
    Put16(b, 1);      // Ethernet
    Put16(b, 0x0800); // IPv4
    b.push_back(6);
    b.push_back(4);
    Put16(b, reply ? 2 : 1);
    if (reply) {
        PutMac(b, kGwMac);
        PutIp(b, kGw);
        PutMac(b, kPcMac);
        PutIp(b, kPc);
    } else {
        PutMac(b, kPcMac);
        PutIp(b, kPc);
        PutMac(b, "00:00:00:00:00:00");
        PutIp(b, kGw);
    }
    return b;
}

// An IPv4 packet in an Ethernet frame: header with a real checksum, then l4 (its checksum filled in).
Bytes Ip4(bool outbound, const uint8_t peer[4], const char* peerMac, uint8_t proto, Bytes l4, uint16_t id) {
    const uint8_t* src = outbound ? kPc : peer;
    const uint8_t* dst = outbound ? peer : kPc;
    // TCP / UDP checksum over the pseudo-header
    if (proto == 6 || proto == 17) {
        size_t at = proto == 6 ? 16 : 6;
        l4[at] = l4[at + 1] = 0;
        Bytes ph;
        PutIp(ph, src);
        PutIp(ph, dst);
        ph.push_back(0);
        ph.push_back(proto);
        Put16(ph, (uint16_t)l4.size());
        ph.insert(ph.end(), l4.begin(), l4.end());
        uint16_t c = Checksum(ph.data(), ph.size());
        if (proto == 17 && c == 0) c = 0xFFFF;
        l4[at] = (uint8_t)(c >> 8);
        l4[at + 1] = (uint8_t)c;
    } else if (proto == 1) {
        l4[2] = l4[3] = 0;
        uint16_t c = Checksum(l4.data(), l4.size());
        l4[2] = (uint8_t)(c >> 8);
        l4[3] = (uint8_t)c;
    }
    Bytes b = Ether(outbound ? peerMac : kPcMac, outbound ? kPcMac : peerMac, 0x0800);
    size_t h = b.size();
    b.push_back(0x45);
    b.push_back(0);
    Put16(b, (uint16_t)(20 + l4.size()));
    Put16(b, id);
    Put16(b, 0x4000); // don't fragment
    b.push_back(outbound ? 128 : 57);
    b.push_back(proto);
    Put16(b, 0);
    PutIp(b, src);
    PutIp(b, dst);
    uint16_t c = Checksum(b.data() + h, 20);
    b[h + 10] = (uint8_t)(c >> 8);
    b[h + 11] = (uint8_t)c;
    b.insert(b.end(), l4.begin(), l4.end());
    return b;
}

Bytes Udp(uint16_t sport, uint16_t dport, const Bytes& payload) {
    Bytes u;
    Put16(u, sport);
    Put16(u, dport);
    Put16(u, (uint16_t)(8 + payload.size()));
    Put16(u, 0);
    u.insert(u.end(), payload.begin(), payload.end());
    return u;
}

Bytes Tcp(uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags, size_t dataLen, uint64_t n) {
    Bytes t;
    Put16(t, sport);
    Put16(t, dport);
    Put16(t, (uint16_t)(seq >> 16));
    Put16(t, (uint16_t)seq);
    Put16(t, (uint16_t)(ack >> 16));
    Put16(t, (uint16_t)ack);
    t.push_back(0x50); // 20-byte header
    t.push_back(flags);
    Put16(t, 64240);
    Put16(t, 0);
    Put16(t, 0);
    for (size_t i = 0; i < dataLen; i++) t.push_back((uint8_t)(n * 31 + i * 7)); // stands in for encrypted data
    return t;
}

Bytes DnsMessage(const char* name, bool answer, uint16_t id) {
    Bytes d;
    Put16(d, id);
    Put16(d, answer ? 0x8180 : 0x0100);
    Put16(d, 1);
    Put16(d, answer ? 1 : 0);
    Put16(d, 0);
    Put16(d, 0);
    for (const std::string& label : Split(name, '.')) {
        d.push_back((uint8_t)label.size());
        d.insert(d.end(), label.begin(), label.end());
    }
    d.push_back(0);
    Put16(d, 1); // A
    Put16(d, 1); // IN
    if (answer) {
        Put16(d, 0xC00C);
        Put16(d, 1);
        Put16(d, 1);
        Put16(d, 0);
        Put16(d, 300);
        Put16(d, 4);
        const uint8_t* ip = kWeb[id % 4];
        d.insert(d.end(), ip, ip + 4);
    }
    return d;
}

Bytes Mdns6(uint64_t n) {
    Bytes b = Ether("33:33:00:00:00:FB", kPrMac, 0x86DD);
    Bytes payload = DnsMessage("_ipp._tcp.local", false, 0);
    Bytes u = Udp(5353, 5353, payload);
    b.push_back(0x60);
    b.push_back(0);
    Put16(b, 0);
    Put16(b, (uint16_t)u.size());
    b.push_back(17);
    b.push_back(255);
    const uint8_t src[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x3e, 0x52, 0x82, 0xff, 0xfe, 0x17, 0x7a, (uint8_t)(0x0f + (n & 1))};
    const uint8_t dst[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb};
    b.insert(b.end(), src, src + 16);
    b.insert(b.end(), dst, dst + 16);
    b.insert(b.end(), u.begin(), u.end()); // checksum left 0 (allowed to be wrong in a demo; Wireshark just notes it)
    return b;
}

} // namespace

std::vector<ApInfo> DemoAps(int scanNo, int64_t now) {
    std::vector<ApInfo> out;
    int i = 0;
    for (const DemoApDef& d : kAps) {
        i++;
        if (scanNo < d.fromScan) continue;
        ApInfo a;
        a.hidden = d.ssid == nullptr;
        a.ssid = a.hidden ? "<hidden>" : d.ssid;
        ParseMac(d.mac, a.bssid);
        a.bssidStr = MacToString(a.bssid);
        Vendor v = OuiDb::I().Find(a.bssid);
        a.vendor = v.shortName;
        a.vendorLong = v.longName;
        a.freqMHz = d.freq;
        a.band = FreqToBand(d.freq);
        a.channel = FreqToChannel(d.freq);
        // A slow, smooth wobble plus a little noise, like a real signal.
        int wobble = (int)std::lround(3.0 * std::sin(scanNo * 0.45 + i * 1.3)) + ((scanNo * 7 + i * 3) % 3) - 1;
        a.rssi = std::clamp(d.rssi + wobble, -95, -30);
        a.quality = std::clamp(2 * (a.rssi + 100), 0, 100);
        a.security = d.security;
        a.akm = d.akm;
        std::string sec = d.security;
        a.pmf = sec == "WPA3" ? 3 : sec == "WPA2/WPA3" ? 2 : sec == "OPEN" ? 0 : 1;
        a.phy = d.phy;
        a.beaconMs = 102;
        a.stations = d.stations;
        a.utilPct = d.util;
        a.country = "US";
        a.connected = d.connected;
        a.firstSeen = a.lastSeen = now;
        a.timesSeen = 1;
        out.push_back(a);
    }
    return out;
}

std::vector<uint8_t> DemoPacket(uint64_t n) {
    uint64_t round = n / 24;
    const char* name = kNames[round % (sizeof(kNames) / sizeof(kNames[0]))];
    const uint8_t* web = kWeb[round % 4];
    uint16_t port = (uint16_t)(50000 + (round * 13) % 9000);
    uint16_t id = (uint16_t)(0x1000 + n);
    uint32_t seq = (uint32_t)(0x1A2B0000u + round * 4096);
    switch (n % 24) {
    case 0: return Arp(false);
    case 1: return Arp(true);
    case 2: return Ip4(true, kGw, kGwMac, 17, Udp(port, 53, DnsMessage(name, false, id)), id);
    case 3: return Ip4(false, kGw, kGwMac, 17, Udp(53, port, DnsMessage(name, true, (uint16_t)(id - 1))), id);
    case 4: return Ip4(true, web, kGwMac, 6, Tcp(port, 443, seq, 0, 0x02, 0, n), id);          // SYN
    case 5: return Ip4(false, web, kGwMac, 6, Tcp(443, port, 0x77000000u, seq + 1, 0x12, 0, n), id); // SYN-ACK
    case 6: return Ip4(true, web, kGwMac, 6, Tcp(port, 443, seq + 1, 0x77000001u, 0x10, 0, n), id);
    case 7: return Ip4(true, web, kGwMac, 6, Tcp(port, 443, seq + 1, 0x77000001u, 0x18, 517, n), id);
    case 8: case 9: case 10: case 11:
        return Ip4(false, web, kGwMac, 6, Tcp(443, port, 0x77000001u + (uint32_t)(n % 24 - 8) * 1400, seq + 518, 0x10, 1400, n), id);
    case 12: return Ip4(true, web, kGwMac, 6, Tcp(port, 443, seq + 518, 0x77001600u, 0x10, 0, n), id);
    case 13: return Ip4(true, kGw, kGwMac, 17, Udp((uint16_t)(port + 1), 53, DnsMessage(kNames[(round + 2) % 6], false, (uint16_t)(id + 7))), id);
    case 14: return Ip4(false, kGw, kGwMac, 17, Udp(53, (uint16_t)(port + 1), DnsMessage(kNames[(round + 2) % 6], true, (uint16_t)(id + 6))), id);
    case 15: case 16: case 17: {
        Bytes quic(n % 24 == 15 ? 1250 : 980, (uint8_t)(0x40 + n % 7));
        bool out = n % 24 != 16;
        return out ? Ip4(true, kWeb[(round + 1) % 4], kGwMac, 17, Udp((uint16_t)(port + 2), 443, quic), id)
                   : Ip4(false, kWeb[(round + 1) % 4], kGwMac, 17, Udp(443, (uint16_t)(port + 2), quic), id);
    }
    case 18: case 19: {
        Bytes icmp = {(uint8_t)(n % 24 == 18 ? 8 : 0), 0, 0, 0, 0x00, 0x01, (uint8_t)(round >> 8), (uint8_t)round};
        for (int k = 0; k < 32; k++) icmp.push_back((uint8_t)('a' + k % 23));
        return Ip4(n % 24 == 18, kGw, kGwMac, 1, icmp, id);
    }
    case 20: return Ip4(true, kPr, kPrMac, 6, Tcp((uint16_t)(port + 3), 631, seq + 9, 0, 0x02, 0, n), id); // printer (IPP)
    case 21: return Mdns6(n);
    case 22: return Ip4(false, web, kGwMac, 6, Tcp(443, port, 0x77001600u, seq + 518, 0x18, 310, n), id);
    default: return Ip4(true, web, kGwMac, 6, Tcp(port, 443, seq + 518, 0x77001736u, 0x10, 0, n), id);
    }
}

} // namespace wp
