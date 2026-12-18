// Unit tests for the parts of WinPager that work on bytes: 802.11 / radiotap /
// EAPOL / network parsing, RTTTL, the vendor list, the pcap writer, config and
// text helpers. Build target "test_core"; prints each failure and exits 1 on any.
#include "audio.h"
#include "common.h"
#include "config.h"
#include "demo.h"
#include "expansion.h"
#include "oui.h"
#include "pcap_file.h"
#include "recon_export.h"
#include "vm_guide.h"
#include "wids.h"
#include "wifi_parse.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

using namespace wp;

static int gFails = 0, gPass = 0;
#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (cond) gPass++;                                                          \
        else { gFails++; printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); }   \
    } while (0)
#define CHECK_EQ(a, b)                                                                                      \
    do {                                                                                                    \
        auto va = (a);                                                                                      \
        auto vb = (b);                                                                                      \
        if (va == vb) gPass++;                                                                              \
        else { gFails++; printf("FAIL %s:%d  %s == %s\n", __FILE__, __LINE__, #a, #b); }                    \
    } while (0)

using Bytes = std::vector<uint8_t>;
static void Put(Bytes& b, std::initializer_list<int> v) { for (int x : v) b.push_back((uint8_t)x); }
static void PutMac(Bytes& b, const uint8_t* m) { b.insert(b.end(), m, m + 6); }
static void PutIe(Bytes& b, int id, const Bytes& body) {
    b.push_back((uint8_t)id);
    b.push_back((uint8_t)body.size());
    b.insert(b.end(), body.begin(), body.end());
}
static Bytes Str(const char* s) { return Bytes(s, s + strlen(s)); }

static const uint8_t kAp[6] = {0x3C, 0xF0, 0x83, 0xDB, 0x7F, 0xD8};
static const uint8_t kSta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t kBcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static Bytes Rsn(std::initializer_list<int> akms) {
    Bytes r;
    Put(r, {1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4});
    Put(r, {(int)akms.size(), 0});
    for (int a : akms) Put(r, {0x00, 0x0F, 0xAC, a});
    Put(r, {0x80, 0x00});
    return r;
}

static Bytes Beacon(const char* ssid, bool zeroSsid, int channel, const Bytes& rsn, bool privacy, bool he) {
    Bytes f;
    Put(f, {0x80, 0x00, 0, 0});
    PutMac(f, kBcast);
    PutMac(f, kAp);
    PutMac(f, kAp);
    Put(f, {0x10, 0x00});
    Put(f, {1, 2, 3, 4, 5, 6, 7, 8, 0x64, 0x00, privacy ? 0x11 : 0x01, 0x04});
    Bytes s = Str(ssid);
    if (zeroSsid) std::fill(s.begin(), s.end(), 0);
    PutIe(f, 0, s);
    PutIe(f, 1, {0x82, 0x84, 0x8B, 0x96});
    PutIe(f, 3, {(uint8_t)channel});
    PutIe(f, 7, {'U', 'S', ' ', 1, 11, 30});
    PutIe(f, 11, {5, 0, 117, 0x40, 0x00}); // BSS Load: 5 stations, 117/255 busy
    if (!rsn.empty()) PutIe(f, 48, rsn);
    PutIe(f, 45, Bytes(26, 0));
    if (he) {
        Bytes heCap(23, 0);
        heCap[0] = 35;
        PutIe(f, 255, heCap);
    }
    return f;
}

static Bytes Radiotap(int freq, int dbm, bool fcs) {
    Bytes r;
    Put(r, {0, 0, 15, 0, 0x2A, 0, 0, 0}); // present: flags, channel, dBm signal
    Put(r, {fcs ? 0x10 : 0x00, 0});       // flags + 1 pad byte (channel aligns to 2)
    Put(r, {freq & 0xFF, freq >> 8, 0xA0, 0x00});
    Put(r, {dbm & 0xFF});
    return r;
}

static Bytes Eapol(bool fromAp, uint16_t keyInfo) {
    Bytes f;
    Put(f, {0x08, fromAp ? 0x02 : 0x01, 0, 0});
    if (fromAp) { PutMac(f, kSta); PutMac(f, kAp); PutMac(f, kAp); }
    else { PutMac(f, kAp); PutMac(f, kSta); PutMac(f, kAp); }
    Put(f, {0x20, 0x00});
    Put(f, {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E});
    Put(f, {0x02, 0x03, 0x00, 0x5F, 0x02, keyInfo >> 8, keyInfo & 0xFF});
    f.resize(f.size() + 92, 0);
    return f;
}

static void TestBeacon() {
    Bytes b = Beacon("TestNet", false, 6, Rsn({2, 8}), true, true);
    Dot11Frame f;
    CHECK(ParseDot11(105, b.data(), b.size(), f));
    CHECK(f.kind == FrameKind::Beacon);
    CHECK_EQ(f.ie.ssid, std::string("TestNet"));
    CHECK(!f.ie.ssidHidden);
    CHECK_EQ(f.channel, 6);
    CHECK_EQ(f.ie.country, std::string("US"));
    CHECK(f.ie.hasBssLoad && f.ie.stationCount == 5);
    CHECK_EQ(f.ie.channelUtilPct, 46); // 117/255 rounded
    CHECK_EQ(SecurityLabel(f.privacyBit, f.ie), std::string("WPA2/WPA3"));
    CHECK_EQ(AkmLabel(f.ie), std::string("PSK+SAE"));
    CHECK(f.ie.ht && f.ie.he);
    CHECK_EQ(PhyLabel(f.ie, 2), std::string("Wi-Fi 6"));

    Bytes w3 = Beacon("Sae", false, 36, Rsn({8}), true, false);
    CHECK(ParseDot11(105, w3.data(), w3.size(), f));
    CHECK_EQ(SecurityLabel(f.privacyBit, f.ie), std::string("WPA3"));
    CHECK_EQ(PhyLabel(f.ie, 5), std::string("Wi-Fi 4"));

    Bytes ent = Beacon("Corp", false, 1, Rsn({1}), true, false);
    CHECK(ParseDot11(105, ent.data(), ent.size(), f));
    CHECK_EQ(SecurityLabel(f.privacyBit, f.ie), std::string("WPA2-ENT"));

    Bytes open = Beacon("Cafe", false, 11, {}, false, false);
    CHECK(ParseDot11(105, open.data(), open.size(), f));
    CHECK_EQ(SecurityLabel(f.privacyBit, f.ie), std::string("OPEN"));
    CHECK_EQ(AkmLabel(f.ie), std::string(""));

    Bytes wep = Beacon("Old", false, 11, {}, true, false);
    CHECK(ParseDot11(105, wep.data(), wep.size(), f));
    CHECK_EQ(SecurityLabel(f.privacyBit, f.ie), std::string("WEP"));

    Bytes owe = Beacon("Enh", false, 6, Rsn({18}), true, false);
    CHECK(ParseDot11(105, owe.data(), owe.size(), f));
    CHECK_EQ(SecurityLabel(f.privacyBit, f.ie), std::string("OWE"));

    Bytes hidden = Beacon("Secret1", true, 1, Rsn({2}), true, false);
    CHECK(ParseDot11(105, hidden.data(), hidden.size(), f));
    CHECK(f.ie.ssidHidden);

    // every truncation of a frame parses without reading past the end
    for (size_t cut = 0; cut < b.size(); cut++) {
        Bytes part(b.begin(), b.begin() + (long)cut);
        Dot11Frame g;
        ParseDot11(105, part.data(), part.size(), g);
    }
    gPass++;
}

static void TestRadiotap() {
    Bytes b = Radiotap(2437, -42, true);
    Bytes frame = Beacon("RtNet", false, 6, Rsn({2}), true, false);
    b.insert(b.end(), frame.begin(), frame.end());
    Put(b, {0xDE, 0xAD, 0xBE, 0xEF}); // FCS
    RadiotapInfo rt = ParseRadiotap(b.data(), b.size());
    CHECK(rt.ok);
    CHECK_EQ(rt.length, (size_t)15);
    CHECK(rt.hasSignal && rt.dbm == -42);
    CHECK_EQ(rt.freq, 2437);
    CHECK(rt.fcsAtEnd);
    Dot11Frame f;
    CHECK(ParseDot11(127, b.data(), b.size(), f));
    CHECK(f.kind == FrameKind::Beacon);
    CHECK_EQ(f.ie.ssid, std::string("RtNet"));
    CHECK(f.hasSignal && f.dbm == -42);
    CHECK_EQ(f.channel, 6);

    CHECK_EQ(FreqToChannel(2412), 1);
    CHECK_EQ(FreqToChannel(2484), 14);
    CHECK_EQ(FreqToChannel(5180), 36);
    CHECK_EQ(FreqToChannel(5825), 165);
    CHECK_EQ(FreqToChannel(5955), 1);
    CHECK_EQ(FreqToBand(2437), 2);
    CHECK_EQ(FreqToBand(5500), 5);
    CHECK_EQ(FreqToBand(6115), 6);
    Bytes junk = {0, 0, 200, 0, 0, 0, 0, 0};
    CHECK(!ParseRadiotap(junk.data(), junk.size()).ok);
}

static void TestProbeDeauthEapol() {
    Bytes p;
    Put(p, {0x40, 0x00, 0, 0});
    PutMac(p, kBcast);
    PutMac(p, kSta);
    PutMac(p, kBcast);
    Put(p, {0x00, 0x00});
    PutIe(p, 0, Str("HomeWiFi"));
    PutIe(p, 1, {0x82, 0x84});
    Dot11Frame f;
    CHECK(ParseDot11(105, p.data(), p.size(), f));
    CHECK(f.kind == FrameKind::ProbeReq);
    CHECK_EQ(f.ie.ssid, std::string("HomeWiFi"));
    CHECK(memcmp(f.addr2, kSta, 6) == 0);

    Bytes d;
    Put(d, {0xC0, 0x00, 0, 0});
    PutMac(d, kSta);
    PutMac(d, kAp);
    PutMac(d, kAp);
    Put(d, {0x00, 0x00, 7, 0});
    CHECK(ParseDot11(105, d.data(), d.size(), f));
    CHECK(f.kind == FrameKind::Deauth);
    CHECK_EQ((int)f.reason, 7);

    struct { bool fromAp; uint16_t ki; int msg; } kHs[] = {
        {true, 0x008A, 1}, {false, 0x010A, 2}, {true, 0x13CA, 3}, {false, 0x030A, 4}};
    for (auto& h : kHs) {
        Bytes e = Eapol(h.fromAp, h.ki);
        CHECK(ParseDot11(105, e.data(), e.size(), f));
        CHECK(f.kind == FrameKind::Eapol);
        CHECK_EQ(f.eapolMsg, h.msg);
        const uint8_t *ap = nullptr, *cl = nullptr;
        DataFramePeers(f, &ap, &cl);
        CHECK(ap && memcmp(ap, kAp, 6) == 0);
        CHECK(cl && memcmp(cl, kSta, 6) == 0);
    }
}

static void TestNet() {
    Bytes a;
    PutMac(a, kBcast);
    PutMac(a, kSta);
    Put(a, {0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1});
    PutMac(a, kSta);
    Put(a, {192, 168, 1, 5});
    Put(a, {0, 0, 0, 0, 0, 0});
    Put(a, {192, 168, 1, 1});
    NetPacket n;
    CHECK(ParseNetPacket(1, a.data(), a.size(), n));
    CHECK(n.arp);
    CHECK_EQ(n.arpText, std::string("who-has 192.168.1.1 tell 192.168.1.5"));

    // IPv4 UDP DNS query for example.com
    Bytes q;
    PutMac(q, kAp);
    PutMac(q, kSta);
    Put(q, {0x08, 0x00});
    Put(q, {0x45, 0, 0, 57, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 168, 1, 5, 1, 1, 1, 1});
    Put(q, {0xC0, 0x00, 0, 53, 0, 37, 0, 0});
    Put(q, {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0});
    Put(q, {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1});
    CHECK(ParseNetPacket(1, q.data(), q.size(), n));
    CHECK(n.ipv4 && n.udp && n.dns && n.dnsQuery);
    CHECK_EQ(n.dnsName, std::string("example.com"));
    CHECK_EQ(n.src, std::string("192.168.1.5"));
    CHECK_EQ(n.dport, 53);

    // IPv6 TCP SYN
    Bytes s;
    PutMac(s, kAp);
    PutMac(s, kSta);
    Put(s, {0x86, 0xDD, 0x60, 0, 0, 0, 0, 20, 6, 64});
    Put(s, {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    Put(s, {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2});
    Put(s, {0x30, 0x39, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0});
    CHECK(ParseNetPacket(1, s.data(), s.size(), n));
    CHECK(n.ipv6 && n.tcp && n.tcpSyn);
    CHECK_EQ(n.src, std::string("fe80::1"));
    CHECK_EQ(n.dst, std::string("2001:db8::2"));
    CHECK_EQ(n.dport, 443);
}

static void TestRtttl() {
    std::vector<Note> notes;
    std::string name, err;
    CHECK(ParseRtttl("tune:d=4,o=5,b=120:c,8e,g.,2c6,p,c#,8d#6", notes, &name, &err));
    CHECK_EQ(name, std::string("tune"));
    CHECK_EQ(notes.size(), (size_t)7);
    if (notes.size() == 7) {
        // quarter at 120 bpm = 500 ms; eighth = 250; dotted quarter = 750; half = 1000
        CHECK_EQ(notes[0].ms, 500);
        CHECK_EQ(notes[1].ms, 250);
        CHECK_EQ(notes[2].ms, 750);
        CHECK_EQ(notes[3].ms, 1000);
        CHECK_EQ(notes[4].freq, 0);
        CHECK(notes[0].freq >= 522 && notes[0].freq <= 524);  // C5
        CHECK(notes[3].freq >= 1045 && notes[3].freq <= 1048); // C6
        CHECK(notes[5].freq >= 553 && notes[5].freq <= 555);  // C#5
        CHECK_EQ(NotesDurationMs(notes), 500 + 250 + 750 + 1000 + 500 + 500 + 250);
    }
    CHECK(!ParseRtttl("garbage", notes, nullptr, &err));
    CHECK(!err.empty());
}

static void TestOui() {
    std::string pre, s, l;
    CHECK(ParseManufLine("00:00:0C\tCisco\tCisco Systems, Inc", pre, s, l));
    CHECK_EQ(pre, std::string("00000C"));
    CHECK_EQ(s, std::string("Cisco"));
    CHECK_EQ(l, std::string("Cisco Systems, Inc"));
    CHECK(ParseManufLine("00:1B:C5:00:00/36\tConverge\tConverging Systems Inc.", pre, s, l));
    CHECK_EQ(pre, std::string("001BC5000"));
    CHECK(ParseManufLine("8C:1F:64:F0:00/28\tShort\tLong Name", pre, s, l));
    CHECK_EQ(pre, std::string("8C1F64F"));
    CHECK(!ParseManufLine("# comment", pre, s, l));
    CHECK(!ParseManufLine("", pre, s, l));

    fs::path tmp = fs::temp_directory_path() / L"winpager_test_oui.txt";
    std::string manuf = "00:00:0C\tCisco\tCisco Systems, Inc\n8C:1F:64:F0:00/28\tTwentyEight\tTwenty Eight Co\n"
                        "00:1B:C5:00:00/36\tThirtySix\tThirty Six Co\n00:1B:C5\tIEEERA\tIEEE Registration Authority\n";
    std::string tiny = manuf;
    for (int i = 0; i < 150; i++) manuf += Fmt("10:%02X:%02X\tFiller%d\tFiller vendor %d\n", i / 256, i % 256, i, i);
    OuiDb& db = OuiDb::I();
    WriteFileText(tmp, tiny);
    CHECK(!db.Load(tmp)); // a file with almost no vendors is refused (broken download)
    WriteFileText(tmp, manuf);
    CHECK(db.Load(tmp));
    CHECK_EQ(db.Count(), (size_t)(150 + 4));
    uint8_t m1[6] = {0x00, 0x00, 0x0C, 1, 2, 3}, m2[6] = {0x8C, 0x1F, 0x64, 0xF0, 0x12, 0x34},
            m3[6] = {0x00, 0x1B, 0xC5, 0x00, 0x00, 0x12}, m4[6] = {0x00, 0x1B, 0xC5, 0x99, 0, 0},
            m5[6] = {0xDA, 0, 0, 0, 0, 1};
    CHECK_EQ(db.Find(m1).shortName, std::string("Cisco"));
    CHECK_EQ(db.Find(m2).shortName, std::string("TwentyEight"));
    CHECK_EQ(db.Find(m3).shortName, std::string("ThirtySix")); // most specific wins
    CHECK_EQ(db.Find(m4).shortName, std::string("IEEERA"));
    CHECK_EQ(db.Find(m5).shortName, std::string("Random"));    // locally administered
    std::error_code ec;
    fs::remove(tmp, ec);
}

static void TestPcap() {
    fs::path tmp = fs::temp_directory_path() / L"winpager_test.pcap";
    {
        PcapFile p;
        CHECK(p.Open(tmp, 127));
        uint8_t pkt[5] = {1, 2, 3, 4, 5};
        CHECK(p.Write(1700000000, 123456, pkt, 5, 9));
        CHECK_EQ(p.Bytes(), (uint64_t)(24 + 16 + 5));
    }
    std::string data = ReadFileText(tmp, 1024);
    CHECK_EQ(data.size(), (size_t)45);
    const uint8_t* d = reinterpret_cast<const uint8_t*>(data.data());
    if (data.size() == 45) {
        CHECK(d[0] == 0xD4 && d[1] == 0xC3 && d[2] == 0xB2 && d[3] == 0xA1); // little-endian magic
        CHECK(d[4] == 2 && d[6] == 4);                                       // version 2.4
        CHECK(d[20] == 127);                                                 // link type
        CHECK(d[24 + 8] == 5 && d[24 + 12] == 9);                            // caplen, origlen
        CHECK(d[44] == 5);
    }
    std::error_code ec;
    fs::remove(tmp, ec);
}

static void TestConfigAndText() {
    Config a;
    a.theme = 1;
    a.lcdScale = 3;
    a.brightness = 70;
    a.alertTone = "urgent";
    a.pinSalt = "aabb";
    a.pinHash = "ccdd";
    a.winX = -1200;
    a.winY = 40;
    a.alertProbe = true;
    Config b;
    ConfigFromText(b, ConfigToText(a));
    CHECK(b.theme == 1 && b.lcdScale == 3 && b.brightness == 70 && b.alertTone == "urgent");
    CHECK(b.pinSalt == "aabb" && b.pinHash == "ccdd" && b.winX == -1200 && b.winY == 40 && b.alertProbe);
    Config c;
    ConfigFromText(c, "theme=9\nbrightness=5\nvolume=900\nnot_a_key=1\n");
    CHECK(c.theme >= 0 && c.theme <= 2);
    CHECK(c.brightness >= 20 && c.volume <= 100);

    CHECK_EQ(Fit("abcdefgh", 5), std::string("abcd~"));
    CHECK_EQ(Fit("abc", 5), std::string("abc"));
    CHECK_EQ(PadRight("ab", 4), std::string("ab  "));
    std::vector<std::string> w = WrapText("one two three four", 9);
    CHECK_EQ(w.size(), (size_t)3);
    if (w.size() == 3) {
        CHECK_EQ(w[0], std::string("one two"));
        CHECK_EQ(w[1], std::string("three"));
        CHECK_EQ(w[2], std::string("four"));
    }
    CHECK_EQ(WrapText("a\n\nb", 10).size(), (size_t)3);
    CHECK_EQ(WrapText("\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9", 4).size(), (size_t)2); // counts letters, not bytes
    uint8_t mac[6];
    CHECK(ParseMac("3c-f0-83-db-7f-d8", mac) && mac[0] == 0x3C && mac[5] == 0xD8);
    CHECK_EQ(MacToString(mac), std::string("3C:F0:83:DB:7F:D8"));
    CHECK(!ParseMac("nope", mac));
    CHECK_EQ(HumanBytes(1536), std::string("1.5K"));
    CHECK_EQ(AgoText(59), std::string("59s"));
    CHECK_EQ(AgoText(3600 * 3), std::string("3h"));
    CHECK_EQ(ToUpper("abc"), std::string("ABC"));
    const uint8_t bad[] = {'o', 'k', 0x00, 0xFF, 'x'};
    std::string san = SanitizeText(bad, sizeof(bad));
    CHECK(san.find('\0') == std::string::npos && san.find("ok") == 0);
}

static void TestExport() {
    // RFC 4180 fields
    CHECK_EQ(CsvField("plain"), std::string("plain"));
    CHECK_EQ(CsvField("a,b"), std::string("\"a,b\""));
    CHECK_EQ(CsvField("say \"hi\""), std::string("\"say \"\"hi\"\"\""));
    CHECK_EQ(CsvField("two\r\nlines"), std::string("\"two\r\nlines\""));
    CHECK_EQ(CsvField(" pad"), std::string("\" pad\""));
    CHECK_EQ(CsvField(""), std::string(""));
    // a network name can't become a spreadsheet formula
    CHECK_EQ(CsvText("=HYPERLINK(\"x\")"), std::string("\"'=HYPERLINK(\"\"x\"\")\""));
    CHECK_EQ(CsvText("@cmd"), std::string("'@cmd"));
    CHECK_EQ(CsvText("Home WiFi"), std::string("Home WiFi"));
    // JSON strings
    CHECK_EQ(JsonString("a\"b\\c"), std::string("\"a\\\"b\\\\c\""));
    CHECK_EQ(JsonString("x\ny\tz\x01"), std::string("\"x\\ny\\tz\\u0001\""));
    CHECK_EQ(JsonString("caf\xC3\xA9"), std::string("\"caf\xC3\xA9\""));
    CHECK_EQ(OuiPrefix("3c:84:6a:11:22:33"), std::string("3C:84:6A"));
    CHECK_EQ(BandText(2), std::string("2.4"));
    CHECK_EQ(BandText(5), std::string("5"));

    ApInfo a;
    a.ssid = "Cafe, \"Guest\"";
    a.bssidStr = "3c:84:6a:11:22:33";
    a.vendor = "TP-Link";
    a.channel = 6;
    a.band = 2;
    a.freqMHz = 2437;
    a.rssi = -52;
    a.quality = 88;
    a.security = "WPA2";
    a.akm = "PSK";
    a.phy = "802.11ax";
    a.timesSeen = 3;
    std::string csv = ReconCsv({a});
    CHECK(csv.find("3c:84:6a:11:22:33,\"Cafe, \"\"Guest\"\"\",0,3C:84:6A,TP-Link,6,2.4,2437,-52,88,WPA2,PSK,802.11ax,0,,,3\r\n") !=
          std::string::npos);
    CHECK(StartsWith(csv, "bssid,ssid,hidden,oui,"));
    std::string js = ReconJson({a}, 0, "Realtek", "WinPager test");
    CHECK(js.find("\"ssid\": \"Cafe, \\\"Guest\\\"\"") != std::string::npos);
    CHECK(js.find("\"band_ghz\": 2.4,") != std::string::npos);
    CHECK(js.find("\"stations\": null,") != std::string::npos);
    CHECK(js.find("\"count\": 1,") != std::string::npos);
    CHECK_EQ(std::count(js.begin(), js.end(), '{'), std::count(js.begin(), js.end(), '}'));
    CHECK_EQ(ReconJson({}, 0, "", "g").find("\"access_points\": []"), ReconJson({}, 0, "", "g").find("\"access_points\""));

    std::vector<RssiSample> h = {{1000, -60, 70}, {1003, -50, 90}, {1006, -55, 80}};
    std::string sj = ApSnapshotJson(a, h, 1006, "WinPager test");
    CHECK(sj.find("\"samples\": 3, \"min_dbm\": -60, \"max_dbm\": -50, \"avg_dbm\": -55.0") != std::string::npos);
    CHECK(sj.find("\"unix_time\": 1003, \"rssi_dbm\": -50, \"quality\": 90}") != std::string::npos);
    CHECK_EQ(std::count(sj.begin(), sj.end(), '['), std::count(sj.begin(), sj.end(), ']'));
    std::string sc = ApSnapshotCsv(a, h);
    CHECK_EQ(std::count(sc.begin(), sc.end(), '\n'), 4);
    CHECK(sc.find(",1006,3c:84:6a:11:22:33,\"Cafe, \"\"Guest\"\"\",6,-55,80\r\n") != std::string::npos);
}

static void TestVmGuide() {
    const auto& rows = VmGuideRows(64);
    const auto& cmds = VmGuideCommands();
    CHECK(cmds.size() > 20);
    size_t widest = 0;
    std::vector<int> firstRow(cmds.size(), -1);
    for (size_t i = 0; i < rows.size(); i++) {
        widest = std::max(widest, rows[i].text.size() + (rows[i].label.empty() ? 0 : rows[i].label.size() + 2));
        int c = rows[i].cmd;
        if (rows[i].kind == 'C' && c >= 0 && firstRow[c] < 0) {
            firstRow[c] = (int)i;
            CHECK(rows[i].text.rfind("$ ", 0) == 0);
            CHECK(cmds[c].rfind(rows[i].text.substr(2), 0) == 0); // shown piece is the start of what is copied
        }
    }
    CHECK(widest <= 64);
    CHECK(std::count(firstRow.begin(), firstRow.end(), -1) == 0);
    for (const auto& c : cmds) {
        CHECK(c.find("--band 6") == std::string::npos && c.find("abg6") == std::string::npos);
        CHECK(c.find('#') == std::string::npos); // nothing that breaks a Wireshark filter when pasted
    }
    // 6 GHz PSC hopper: channels 5, 21 ... 229 at 5950 + 5 x channel MHz
    std::string psc;
    for (int ch = 5; ch <= 229; ch += 16) psc += (psc.empty() ? "" : " ") + std::to_string(5950 + 5 * ch);
    bool hopper = false;
    for (const auto& c : cmds) hopper |= c.find("for f in " + psc + "; do iw dev wlan0 set freq $f") != std::string::npos;
    CHECK(hopper);
    std::string txt = VmGuideText();
    CHECK(txt.find('\n') != std::string::npos);
    size_t lone = 0;
    for (size_t i = 0; i < txt.size(); i++)
        if (txt[i] == '\n' && (i == 0 || txt[i - 1] != '\r')) lone++;
    CHECK_EQ(lone, (size_t)0);
    std::string flat = txt;
    for (size_t p; (p = flat.find("\r\n")) != std::string::npos;) flat.replace(p, 2, " ");
    CHECK(flat.find("Authorized Testing Only: Keep custom payloads and packet capture restricted to networks and "
                    "devices you own or have explicit authorization to test.") != std::string::npos);
    CHECK(flat.find("    sudo iw reg set US ") != std::string::npos);
    CHECK(flat.find("Press A") == std::string::npos); // pager-only line stays out of the .txt
}

// --demo: made-up networks and packets must look real to the parsers and use only made-up addresses.
static void TestDemo() {
    std::vector<ApInfo> first = DemoAps(1, 1000), third = DemoAps(3, 1000);
    CHECK_EQ(first.size(), (size_t)12);
    CHECK_EQ(third.size(), (size_t)13); // the guest network turns up on scan 3
    std::vector<std::string> macs;
    int open = 0, hidden = 0, six = 0, connected = 0;
    for (const ApInfo& a : third) {
        macs.push_back(a.bssidStr);
        CHECK(a.channel > 0 && a.band > 0 && a.rssi <= -30 && a.rssi >= -95);
        CHECK(a.quality >= 0 && a.quality <= 100);
        open += a.security == "OPEN";
        hidden += a.hidden && a.ssid == "<hidden>";
        connected += a.connected;
        if (a.band == 6) {
            six++;
            CHECK_EQ(a.channel, 37);
        }
    }
    std::sort(macs.begin(), macs.end());
    CHECK(std::unique(macs.begin(), macs.end()) == macs.end());
    CHECK(open == 2 && hidden == 1 && six == 1 && connected == 1);
    // the signal moves between scans
    bool moved = false;
    std::vector<ApInfo> later = DemoAps(9, 1000);
    for (size_t i = 0; i < first.size(); i++) moved |= first[i].rssi != later[i].rssi;
    CHECK(moved);

    int arp = 0, dnsQ = 0, dnsA = 0, syn = 0, tcp = 0, udp = 0, icmp = 0, v6 = 0;
    auto madeUp = [](const std::string& ip) {
        return ip.rfind("192.168.1.", 0) == 0 || ip.rfind("203.0.113.", 0) == 0 || ip.rfind("198.51.100.", 0) == 0 ||
               ip.rfind("192.0.2.", 0) == 0 || ip.rfind("fe80:", 0) == 0 || ip.rfind("ff02:", 0) == 0;
    };
    for (uint64_t n = 0; n < 96; n++) {
        std::vector<uint8_t> p = DemoPacket(n);
        NetPacket np;
        CHECK(ParseNetPacket(1, p.data(), p.size(), np));
        CHECK(madeUp(np.src) && madeUp(np.dst));
        if (np.ipv4) { // the IPv4 header checksum adds up
            uint32_t sum = 0;
            for (size_t i = 14; i < 34; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
            while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
            CHECK_EQ(sum, (uint32_t)0xFFFF);
        }
        arp += np.arp;
        dnsQ += np.dns && np.dnsQuery;
        dnsA += np.dns && !np.dnsQuery;
        syn += np.tcpSyn;
        tcp += np.tcp;
        udp += np.udp;
        icmp += np.icmp;
        v6 += np.ipv6;
        if (n % 24 == 0) CHECK_EQ(np.arpText, std::string("who-has 192.168.1.1 tell 192.168.1.23"));
        if (n % 24 == 2) CHECK(np.dnsName.find('.') != std::string::npos);
    }
    CHECK(arp == 8 && syn == 8 && icmp == 8 && v6 == 4);
    CHECK(dnsQ >= 12 && dnsA == 8 && tcp > 40 && udp > 20);
    // A demo capture saved as .pcap reads back as Ethernet (link type 1)
    std::vector<uint8_t> p0 = DemoPacket(4);
    CHECK(p0.size() == 14 + 20 + 20 && p0[12] == 0x08 && p0[13] == 0x00);
}

// ---------------------------------------------------------------- WIDS
static int CountType(const std::vector<WidsEvent>& ev, const char* type) {
    int n = 0;
    for (const WidsEvent& e : ev) n += e.type == type;
    return n;
}
static const WidsEvent* FindType(const std::vector<WidsEvent>& ev, const char* type) {
    for (const WidsEvent& e : ev)
        if (e.type == type) return &e;
    return nullptr;
}
static PcapReader MemReader(const std::vector<uint8_t>& data, size_t& pos) {
    return PcapReader([&data, &pos](uint8_t* dst, size_t n) {
        size_t k = std::min(n, data.size() - pos);
        if (k) memcpy(dst, data.data() + pos, k);
        pos += k;
        return k;
    });
}
static WidsFileResult CheckBytes(const std::vector<uint8_t>& data, const WidsOptions& o) {
    size_t pos = 0;
    PcapReader r = MemReader(data, pos);
    return WidsCheckFile(r, o, nullptr, "pcap");
}
static void Be32(Bytes& b, uint32_t v) { Put(b, {(int)(v >> 24), (int)((v >> 16) & 0xFF), (int)((v >> 8) & 0xFF), (int)(v & 0xFF)}); }
static void Le32(Bytes& b, uint32_t v) { Put(b, {(int)(v & 0xFF), (int)((v >> 8) & 0xFF), (int)((v >> 16) & 0xFF), (int)(v >> 24)}); }
static void Le16(Bytes& b, uint16_t v) { Put(b, {v & 0xFF, v >> 8}); }

static void TestWidsParse() {
    // RSN capabilities -> 802.11w PMF level
    Bytes ies;
    PutIe(ies, 48, Rsn({2})); // caps 0x0080: capable, not required
    IeInfo ie = ParseIes(ies.data(), ies.size());
    CHECK(ie.rsn && ie.rsnCapsPresent);
    CHECK_EQ(ie.rsnCaps, (uint16_t)0x0080);
    CHECK_EQ(PmfLevel(ie), 2);
    ies[ies.size() - 2] = 0xC0;
    CHECK_EQ(PmfLevel(ParseIes(ies.data(), ies.size())), 3);
    ies[ies.size() - 2] = 0x00;
    CHECK_EQ(PmfLevel(ParseIes(ies.data(), ies.size())), 1);
    Bytes noCaps;
    Bytes r = Rsn({2});
    r.resize(r.size() - 2);
    PutIe(noCaps, 48, r);
    ie = ParseIes(noCaps.data(), noCaps.size());
    CHECK(ie.rsn && !ie.rsnCapsPresent);
    CHECK_EQ(PmfLevel(ie), 1);
    Bytes oneByte;
    r.push_back(0xC0); // half a capabilities field: not trusted
    PutIe(oneByte, 48, r);
    CHECK(!ParseIes(oneByte.data(), oneByte.size()).rsnCapsPresent);
    // two pairwise ciphers and two AKMs move the capabilities field
    Bytes two;
    PutIe(two, 48, {1, 0, 0x00, 0x0F, 0xAC, 4, 2, 0, 0x00, 0x0F, 0xAC, 4, 0x00, 0x0F, 0xAC, 2, 2, 0, 0x00, 0x0F, 0xAC, 2,
                    0x00, 0x0F, 0xAC, 8, 0xC0, 0x00});
    ie = ParseIes(two.data(), two.size());
    CHECK_EQ(ie.rsnAkms.size(), (size_t)2);
    CHECK_EQ(PmfLevel(ie), 3);
    CHECK_EQ(PmfLevel(IeInfo()), 0);
    CHECK_EQ(std::string(PmfLabel(2)), std::string("OPTIONAL"));
    CHECK_EQ(std::string(PmfLabel(-1)), std::string("?"));

    // Order bit set: a 4-byte HT Control field follows the management header
    Bytes b = Beacon("HTC-NET", false, 6, Rsn({2}), true, false);
    b[1] |= 0x80;
    b.insert(b.begin() + 24, {0x11, 0x22, 0x33, 0x44});
    Dot11Frame f;
    CHECK(ParseDot11(105, b.data(), b.size(), f));
    CHECK(f.kind == FrameKind::Beacon);
    CHECK_EQ(f.ie.ssid, std::string("HTC-NET"));
    CHECK_EQ(PmfLevel(f.ie), 2);

    // radiotap "bad FCS" flag
    Bytes rt = Radiotap(2437, -50, true);
    rt[8] |= 0x40;
    Bytes beacon = Beacon("BAD", false, 6, Bytes(), false, false);
    rt.insert(rt.end(), beacon.begin(), beacon.end());
    Put(rt, {1, 2, 3, 4});
    Dot11Frame g;
    CHECK(ParseDot11(127, rt.data(), rt.size(), g));
    CHECK(g.badFcs);
    CHECK_EQ(g.ie.ssid, std::string("BAD"));
    rt[8] &= (uint8_t)~0x40;
    Dot11Frame h;
    CHECK(ParseDot11(127, rt.data(), rt.size(), h) && !h.badFcs);
}

static void TestWidsText() {
    WidsTrust t;
    std::string why;
    CHECK(ParseTrustLine("  A0-40-A0-5C-21-7D   My Home Wifi \r", t, &why));
    CHECK_EQ(t.bssid, std::string("a0:40:a0:5c:21:7d"));
    CHECK_EQ(t.ssid, std::string("My Home Wifi"));
    CHECK(!t.wildcard);
    CHECK_EQ(TrustLine(t), std::string("a0:40:a0:5c:21:7d  My Home Wifi"));
    CHECK(ParseTrustLine("aa:bb:cc:*\tOffice", t, &why) && t.wildcard && t.bssid == "aa:bb:cc:");
    CHECK(ParseTrustLine("b4:fb:e4:62:a8:1* OfficeNet", t, &why) && t.bssid == "b4:fb:e4:62:a8:1");
    CHECK(!ParseTrustLine("aa:bb* X", t, &why) && !why.empty());
    CHECK(!ParseTrustLine("zz:bb:cc:dd:ee:ff X", t, &why) && !why.empty());
    CHECK(!ParseTrustLine("aa:bb:cc:dd:ee:ff", t, &why) && why.find("SSID") != std::string::npos);
    CHECK(!ParseTrustLine("# a0:40:a0:5c:21:7d Home", t, &why) && why.empty());
    CHECK(!ParseTrustLine("   ", t, &why) && why.empty());
    CHECK(ParseTrustLine("a0:40:a0:5c:21:7d freq=2437,5180,2437 Home Net", t, &why));
    CHECK(t.ssid == "Home Net" && t.freqs == std::vector<int>({2437, 5180}));
    CHECK_EQ(TrustLine(t), std::string("a0:40:a0:5c:21:7d  freq=2437,5180  Home Net"));
    WidsTrust back;
    CHECK(ParseTrustLine(TrustLine(t), back, &why) && SameTrust(back, t) && back.freqs == t.freqs);
    CHECK(!ParseTrustLine("a0:40:a0:5c:21:7d freq=2437,9999 Home", t, &why) && why.find("9999") != std::string::npos);
    CHECK(!ParseTrustLine("a0:40:a0:5c:21:7d freq=6 Home", t, &why) && !why.empty()); // a channel, not MHz
    CHECK(!ParseTrustLine("a0:40:a0:5c:21:7d freq=2437", t, &why) && why.find("SSID") != std::string::npos);
    CHECK_EQ(ChannelToFreq(6, 2), 2437);
    CHECK_EQ(ChannelToFreq(14, 2), 2484);
    CHECK_EQ(ChannelToFreq(36, 5), 5180);
    CHECK_EQ(ChannelToFreq(37, 6), 6135);
    CHECK_EQ(ChannelToFreq(15, 2), 0);
    std::vector<std::string> probs;
    auto list = ParseTrustText("\xEF\xBB\xBF# trusted\r\na0:40:a0:5c:21:7d Home\r\nnope Home\r\nA0:40:A0:5C:21:7D Home\r\n"
                               "a0:40:a0:5c:21:7e Home 5G",
                               &probs);
    CHECK_EQ(list.size(), (size_t)2);
    CHECK_EQ(probs.size(), (size_t)1);
    if (!probs.empty()) CHECK(probs[0].rfind("line 3:", 0) == 0);
    if (list.size() == 2) CHECK_EQ(list[1].ssid, std::string("Home 5G"));
    CHECK(ParseTrustLine("\xEF\xBB\xBF" "a0:40:a0:5c:21:7d Home", t, &why));

    WidsEngine eng;
    WidsOptions o;
    o.trusted = WidsSampleTrusted();
    eng.Configure(o);
    CHECK_EQ(eng.TrustOf("OfficeNet", "b4:fb:e4:62:a8:1f"), 1);
    CHECK_EQ(eng.TrustOf("OfficeNet", "b4:fb:e4:62:a8:20"), 2);
    CHECK_EQ(eng.TrustOf("HOME-NETWORK", "a0:40:a0:5c:21:7d"), 1);
    CHECK_EQ(eng.TrustOf("HOME-NETWORK", "a0:40:a0:5c:21:7e"), 2);
    CHECK_EQ(eng.TrustOf("home-network", "a0:40:a0:5c:21:7d"), 0); // SSIDs are case-sensitive
    uint8_t rnd[6] = {0xDA, 1, 2, 3, 4, 5}, fixed[6] = {0x8C, 1, 2, 3, 4, 5};
    CHECK(IsRandomMac(rnd) && !IsRandomMac(fixed));
    CHECK_EQ(WidsMac(rnd), std::string("da:01:02:03:04:05"));

    CHECK_EQ(Iso8601Utc(1796126400000LL), std::string("2026-12-01T12:00:00.000Z"));
    CHECK_EQ(Iso8601Utc(951782400123LL), std::string("2000-02-29T00:00:00.123Z"));
    CHECK_EQ(Iso8601Utc(0), std::string("1970-01-01T00:00:00.000Z"));
    CHECK_EQ(Iso8601Utc(-1), std::string("1969-12-31T23:59:59.999Z"));
    CHECK_EQ(Iso8601Utc(4102444800000LL), std::string("2100-01-01T00:00:00.000Z"));
    CHECK_EQ(JsonEscape("a\"b\\c\n\x01\t"), std::string("a\\\"b\\\\c\\n\\u0001\\t"));
    CHECK_EQ(JsonEscape("caf\xC3\xA9 \xFF!"), std::string("caf\xC3\xA9 ?!"));
    CHECK_EQ(JsonEscape("\xE2\x82"), std::string("??")); // cut-off UTF-8
    CHECK_EQ(std::string(BandName(2437)), std::string("2.4GHz"));
    CHECK_EQ(std::string(BandName(5745)), std::string("5GHz"));
    CHECK_EQ(std::string(BandName(6135)), std::string("6GHz"));
    CHECK_EQ(std::string(BandName(0)), std::string("unknown"));
    CHECK_EQ(std::string(DeauthReasonText(7)), std::string("class 3 frame from a non-associated station"));

    WidsEvent e;
    e.tMs = 1796126400250LL;
    e.sev = WidsSev::High;
    e.type = "deauth_flood";
    e.title = "DEAUTH FLOOD";
    e.summary = "12 deauth \"frames\"";
    e.source = "capture";
    e.freq = 2437;
    e.channel = 6;
    e.hasRssi = true;
    e.rssi = -40;
    e.Str("src_mac", "a0:40:a0:5c:21:7d");
    e.Num("frame_count", 12);
    e.Num("ratio", 0.5, 2);
    e.Bool("broadcast", false);
    CHECK_EQ(e.Get("frame_count"), std::string("12"));
    CHECK_EQ(e.Get("missing"), std::string());
    std::string j = WidsJson(e, "winpager", "windows", "");
    CHECK(j.rfind("{\"@timestamp\":\"2026-12-01T12:00:00.250Z\",\"sensor\":\"winpager\",\"host_os\":\"windows\"", 0) == 0);
    CHECK(j.find("\"severity\":\"high\",\"event_type\":\"deauth_flood\"") != std::string::npos);
    CHECK(j.find("\"rf\":{\"band\":\"2.4GHz\",\"freq_mhz\":2437,\"channel\":6,\"rssi_dbm\":-40}") != std::string::npos);
    CHECK(j.find("\"frame_count\":12,\"ratio\":0.50,\"broadcast\":false") != std::string::npos);
    CHECK(j.find("\"message\":\"DEAUTH FLOOD: 12 deauth \\\"frames\\\"\"}") != std::string::npos);
    CHECK(j.find("interface") == std::string::npos);
    CHECK(WidsJson(e, "s", "linux", "wlan0mon").find("\"interface\":\"wlan0mon\"") != std::string::npos);
    CHECK(j.find('\n') == std::string::npos);
    CHECK(WidsDetailText(e).find("Channel: 6  (2.4GHz, 2437 MHz)") != std::string::npos);
}

static void TestWidsSample() {
    std::vector<PcapPacket> pk = WidsSamplePackets();
    CHECK_EQ(pk.size(), (size_t)201);
    std::vector<uint8_t> file = MakePcap(127, pk);
    WidsOptions o;
    o.trusted = WidsSampleTrusted();
    WidsFileResult res = CheckBytes(file, o);
    CHECK(res.error.empty());
    CHECK_EQ(res.packets, (uint64_t)pk.size());
    CHECK_EQ(res.wifiFrames, (uint64_t)pk.size());
    CHECK_EQ(res.dlt, 127);
    CHECK_EQ(res.firstMs, 1796126400000LL);
    CHECK_EQ(res.events.size(), (size_t)16);
    CHECK_EQ(CountType(res.events, "weak_ap_security"), 5);
    CHECK_EQ(CountType(res.events, "ap_channel_mismatch"), 1);
    CHECK_EQ(CountType(res.events, "unknown_bssid_detected"), 0); // strict mode is off
    CHECK_EQ(CountType(res.events, "pmf_optional_audit"), 1);
    CHECK_EQ(CountType(res.events, "pmf_disabled_audit"), 1);
    CHECK_EQ(CountType(res.events, "unauthorized_ap_bssid"), 2);
    CHECK_EQ(CountType(res.events, "security_mismatch"), 1);
    CHECK_EQ(CountType(res.events, "rssi_spoof_anomaly"), 1);
    CHECK_EQ(CountType(res.events, "deauth_flood"), 1);
    CHECK_EQ(CountType(res.events, "disassoc_flood"), 1);
    CHECK_EQ(CountType(res.events, "trusted_ssid_probe_leak"), 2);
    CHECK_EQ(CountType(res.events, "client_probe_request"), 0);
    CHECK_EQ(res.stats.protectedDrops, (uint64_t)20);
    CHECK_EQ(res.stats.badFcs, (uint64_t)1);
    bool ordered = true;
    for (size_t i = 1; i < res.events.size(); i++) ordered &= res.events[i - 1].tMs <= res.events[i].tMs;
    CHECK(ordered);
    for (const WidsEvent& e : res.events) {
        if (e.type != "unauthorized_ap_bssid") continue;
        bool twin = e.Get("rogue_bssid") == "da:a1:19:4e:22:90";
        bool karma = e.Get("rogue_bssid") == "02:13:37:c0:ff:ee";
        CHECK(twin || karma);
        CHECK(e.sev == WidsSev::Critical);
        CHECK_EQ(e.Get("mac_type"), std::string("randomized"));
        if (twin) CHECK(e.Get("ssid") == "HOME-NETWORK" && e.Get("seen_in") == "beacon" && e.Get("security_mode") == "OPEN");
        if (karma) CHECK(e.Get("ssid") == "HOME-NETWORK-5G" && e.Get("seen_in") == "probe_response");
    }
    if (const WidsEvent* e = FindType(res.events, "pmf_disabled_audit")) {
        CHECK_EQ(e->Get("bssid"), std::string("b4:fb:e4:62:a8:10"));
        CHECK(e->sev == WidsSev::Medium);
        CHECK_EQ(e->freq, 5745);
        CHECK_EQ(e->channel, 149);
    }
    if (const WidsEvent* e = FindType(res.events, "security_mismatch")) {
        CHECK_EQ(e->Get("expected_security"), std::string("WPA2/WPA3"));
        CHECK_EQ(e->Get("seen_security"), std::string("OPEN"));
    }
    if (const WidsEvent* e = FindType(res.events, "rssi_spoof_anomaly")) {
        CHECK_EQ(e->Get("bssid"), std::string("a0:40:a0:5c:21:7d"));
        CHECK_EQ(e->Get("observed_dbm"), std::string("-15"));
        CHECK(e->hasRssi && e->rssi == -15);
    }
    if (const WidsEvent* e = FindType(res.events, "deauth_flood")) {
        CHECK_EQ(e->Get("dst_mac"), std::string("8c:ec:4b:5a:10:23"));
        CHECK_EQ(e->Get("frame_count"), std::string("10"));
        CHECK_EQ(e->Get("reason_code"), std::string("7"));
        CHECK_EQ(e->Get("broadcast"), std::string("false"));
    }
    if (const WidsEvent* e = FindType(res.events, "disassoc_flood")) {
        CHECK_EQ(e->Get("dst_mac"), std::string("multiple"));
        CHECK_EQ(e->Get("receivers"), std::string("12"));
    }
    int high = 0, med = 0;
    for (const WidsEvent& e : res.events)
        if (e.type == "trusted_ssid_probe_leak") (e.sev == WidsSev::High ? high : med)++;
    CHECK(high == 1 && med == 1);
    std::set<std::string> weak;
    for (const WidsEvent& e : res.events)
        if (e.type == "weak_ap_security") {
            weak.insert(e.Get("bssid") + " " + e.Get("weakness"));
            CHECK(e.sev == (e.Get("weakness") == "wpa1" ? WidsSev::Medium : WidsSev::High));
        }
    CHECK(weak.count("00:18:0a:7b:33:c1 open") && weak.count("00:1b:a9:3c:7e:51 wep") &&
          weak.count("28:57:be:0a:6c:19 wpa1") && weak.count("da:a1:19:4e:22:90 open") &&
          weak.count("a0:40:a0:5c:21:7d open"));
    if (const WidsEvent* e = FindType(res.events, "ap_channel_mismatch")) {
        CHECK_EQ(e->Get("bssid"), std::string("b4:fb:e4:62:a8:10"));
        CHECK_EQ(e->Get("observed_freq_mhz"), std::string("5260"));
        CHECK_EQ(e->Get("expected_freqs_mhz"), std::string("[5745]"));
        CHECK_EQ(e->channel, 52);
        CHECK(WidsJson(*e, "winpager", "windows", "").find("\"expected_freqs_mhz\":[5745],") != std::string::npos);
    }
    CHECK(WidsFileSummary(res, "sample").find("3 CRITICAL  9 HIGH  3 MEDIUM  1 LOW  0 INFO") != std::string::npos);

    WidsOptions all = o;
    all.probes = 2;
    WidsFileResult r2 = CheckBytes(file, all);
    CHECK_EQ(r2.events.size(), (size_t)17);
    CHECK_EQ(CountType(r2.events, "client_probe_request"), 1);
    WidsOptions none = o;
    none.probes = 0;
    none.pmfAudit = false;
    CHECK_EQ(CheckBytes(file, none).events.size(), (size_t)12);
    none.weakAps = false;
    CHECK_EQ(CheckBytes(file, none).events.size(), (size_t)7);
    WidsOptions untrusted;
    WidsFileResult r3 = CheckBytes(file, untrusted); // nothing trusted: the floods and the weak APs
    CHECK_EQ(r3.events.size(), (size_t)7);
    WidsOptions strictO = o;
    strictO.strictAllowlist = true; // + every address not on the list (not the rogue copies: they have their own rule)
    WidsFileResult rst = CheckBytes(file, strictO);
    CHECK_EQ(rst.events.size(), (size_t)19);
    CHECK_EQ(CountType(rst.events, "unknown_bssid_detected"), 3);
    WidsOptions strict = o;
    strict.deauthCount = 50; // 40 frames: below the line
    WidsFileResult r4 = CheckBytes(file, strict);
    CHECK_EQ(CountType(r4.events, "deauth_flood"), 0);
    CHECK_EQ(CountType(r4.events, "disassoc_flood"), 0);
    WidsOptions noFrames = o;
    noFrames.frameRules = false;
    CHECK(CheckBytes(file, noFrames).events.empty());

    // a capture that stopped mid-write: everything before the cut is still checked
    std::vector<uint8_t> cut(file.begin(), file.begin() + (long)(file.size() - 7));
    WidsFileResult rc = CheckBytes(cut, o);
    CHECK(rc.error.empty());
    CHECK_EQ(rc.packets, (uint64_t)pk.size() - 1);
    // snap length shorter than the frames: security is not judged from half a beacon
    std::vector<PcapPacket> shortPk = pk;
    for (PcapPacket& p : shortPk)
        if (p.data.size() > 60) p.data.resize(60);
    WidsFileResult rs = CheckBytes(MakePcap(127, shortPk), o);
    CHECK_EQ(CountType(rs.events, "security_mismatch"), 0);
    CHECK_EQ(CountType(rs.events, "pmf_optional_audit"), 0);
    CHECK_EQ(CountType(rs.events, "deauth_flood"), 1);

    // an Ethernet capture is read but has nothing for WIDS
    std::vector<PcapPacket> eth(1);
    eth[0].dlt = 1;
    eth[0].tUs = 1796126400000000LL;
    eth[0].data = DemoPacket(4);
    WidsFileResult re = CheckBytes(MakePcap(1, eth), o);
    CHECK(re.error.empty() && re.packets == 1 && re.wifiFrames == 0 && re.events.empty());
    CHECK(WidsFileSummary(re, "eth.pcap").find("Ethernet") != std::string::npos);
    WidsFileResult rg = CheckBytes(std::vector<uint8_t>{'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'}, o);
    CHECK(rg.error.find("not a pcap") != std::string::npos);
    CHECK(!CheckBytes(std::vector<uint8_t>(), o).error.empty());
}

static void TestWidsFiles() {
    Bytes frame = Radiotap(2437, -40, false);
    Bytes bcn = Beacon("NG", false, 6, Rsn({2}), true, false);
    frame.insert(frame.end(), bcn.begin(), bcn.end());

    // classic pcap, big-endian, nanosecond times
    Bytes be;
    Put(be, {0xA1, 0xB2, 0x3C, 0x4D, 0, 2, 0, 4});
    Be32(be, 0);
    Be32(be, 0);
    Be32(be, 65535);
    Be32(be, 127);
    Be32(be, 1796126400);
    Be32(be, 123456789);
    Be32(be, (uint32_t)frame.size());
    Be32(be, (uint32_t)frame.size());
    be.insert(be.end(), frame.begin(), frame.end());
    size_t pos = 0;
    PcapReader r = MemReader(be, pos);
    std::string err;
    CHECK(r.Begin(err) && !r.IsPcapng());
    PcapPacket p;
    CHECK(r.Next(p, err));
    CHECK_EQ(p.dlt, 127);
    CHECK_EQ(p.tUs, 1796126400123456LL);
    CHECK(p.data == frame);
    CHECK(!r.Next(p, err) && err.empty());

    // pcapng: section, interface (radiotap, nanosecond resolution), enhanced + simple packet blocks
    Bytes ng;
    Le32(ng, 0x0A0D0D0A); Le32(ng, 28); Le32(ng, 0x1A2B3C4D); Le16(ng, 1); Le16(ng, 0);
    Le32(ng, 0xFFFFFFFF); Le32(ng, 0xFFFFFFFF); Le32(ng, 28);
    Le32(ng, 1); Le32(ng, 28); Le16(ng, 127); Le16(ng, 0); Le32(ng, 0);
    Le16(ng, 9); Le16(ng, 1); Put(ng, {9, 0, 0, 0}); Le32(ng, 28); // if_tsresol = 10^-9
    Le32(ng, 0x00000BAD); Le32(ng, 16); Le32(ng, 0); Le32(ng, 16);  // unknown block: skipped
    uint64_t ns = 1796126400000000000ULL + 5000000;                 // +5 ms
    size_t padded = (frame.size() + 3) & ~(size_t)3;
    uint32_t epbLen = (uint32_t)(32 + padded);
    Le32(ng, 6); Le32(ng, epbLen); Le32(ng, 0); Le32(ng, (uint32_t)(ns >> 32)); Le32(ng, (uint32_t)ns);
    Le32(ng, (uint32_t)frame.size()); Le32(ng, (uint32_t)frame.size());
    ng.insert(ng.end(), frame.begin(), frame.end());
    ng.resize(ng.size() + (padded - frame.size()), 0);
    Le32(ng, epbLen);
    uint32_t spbLen = (uint32_t)(16 + padded);
    Le32(ng, 3); Le32(ng, spbLen); Le32(ng, (uint32_t)frame.size());
    ng.insert(ng.end(), frame.begin(), frame.end());
    ng.resize(ng.size() + (padded - frame.size()), 0);
    Le32(ng, spbLen);
    pos = 0;
    PcapReader n = MemReader(ng, pos);
    CHECK(n.Begin(err) && n.IsPcapng());
    CHECK(n.Next(p, err));
    CHECK_EQ(p.dlt, 127);
    CHECK_EQ(p.tUs, 1796126400005000LL);
    CHECK(p.data == frame);
    CHECK(n.Next(p, err));
    CHECK(p.data == frame && p.tUs == 0);
    CHECK(!n.Next(p, err) && err.empty());
    // a packet that names an interface the file never described
    Bytes badNg(ng.begin(), ng.begin() + 28);
    Le32(badNg, 6); Le32(badNg, epbLen); Le32(badNg, 0); Le32(badNg, 0); Le32(badNg, 0);
    Le32(badNg, (uint32_t)frame.size()); Le32(badNg, (uint32_t)frame.size());
    badNg.insert(badNg.end(), frame.begin(), frame.end());
    badNg.resize(badNg.size() + (padded - frame.size()), 0);
    Le32(badNg, epbLen);
    pos = 0;
    PcapReader bn = MemReader(badNg, pos);
    CHECK(bn.Begin(err));
    CHECK(!bn.Next(p, err) && !err.empty());

    // PPI / Prism / AVS headers in front of 802.11
    Bytes ppi;
    Put(ppi, {0, 0, 8, 0, 127, 0, 0, 0});
    ppi.insert(ppi.end(), frame.begin(), frame.end());
    size_t skip = 0;
    CHECK_EQ(Dot11Dlt(192, ppi.data(), ppi.size(), skip), 127);
    CHECK_EQ(skip, (size_t)8);
    Bytes avs;
    Put(avs, {0x80, 0x21, 0x10, 0x01, 0, 0, 0, 64});
    avs.resize(64, 0);
    avs.insert(avs.end(), bcn.begin(), bcn.end());
    CHECK_EQ(Dot11Dlt(163, avs.data(), avs.size(), skip), 105);
    CHECK_EQ(skip, (size_t)64);
    Dot11Frame f;
    CHECK(ParseDot11(105, avs.data() + skip, avs.size() - skip, f) && f.ie.ssid == "NG");
    CHECK_EQ(Dot11Dlt(1, frame.data(), frame.size(), skip), -1);
    CHECK_EQ(Dot11Dlt(127, frame.data(), frame.size(), skip), 127);
    CHECK_EQ(skip, (size_t)0);
}

static void TestWidsScans() {
    WidsOptions o;
    o.trusted = WidsSampleTrusted();
    WidsEngine eng;
    eng.Configure(o);
    std::vector<WidsEvent> ev;
    auto scan = [&](int64_t t, int rssi, const char* sec, int pmf) {
        WidsScanAp a;
        a.ssid = "HOME-NETWORK";
        const uint8_t m[6] = {0xA0, 0x40, 0xA0, 0x5C, 0x21, 0x7D};
        memcpy(a.bssid, m, 6);
        a.freq = 2437;
        a.rssi = rssi;
        a.security = sec;
        a.pmf = pmf;
        eng.OnScan({a}, t, "scan", ev);
    };
    int64_t t = 1796126400000LL;
    for (int i = 0; i < 10; i++) scan(t += 5000, -50 + (i % 3), "WPA2/WPA3", 3);
    CHECK(ev.empty()); // PMF required: nothing to report
    // a louder copy taking turns with the real one
    for (int i = 0; i < 6; i++) scan(t += 5000, i % 2 ? -50 : -20, "WPA2/WPA3", 3);
    CHECK_EQ(CountType(ev, "rssi_spoof_anomaly"), 1);
    // walking away: the level drops once and stays there -> baseline moves, no spoof alert
    ev.clear();
    for (int i = 0; i < 8; i++) scan(t += 5000, -80, "WPA2/WPA3", 3);
    CHECK_EQ(CountType(ev, "rssi_spoof_anomaly"), 0);
    CHECK_EQ(CountType(ev, "rssi_baseline_moved"), 1);
    ev.clear();
    for (int i = 0; i < 4; i++) scan(t += 5000, -79, "WPA2/WPA3", 3);
    CHECK(ev.empty());
    // a rogue copy with another address, found by a scan
    WidsScanAp rogue;
    rogue.ssid = "OfficeNet";
    const uint8_t rm[6] = {0x02, 0xAB, 0xCD, 0xEF, 0x01, 0x02};
    memcpy(rogue.bssid, rm, 6);
    rogue.freq = 5180;
    rogue.rssi = -60;
    rogue.security = "OPEN";
    rogue.pmf = 0;
    eng.OnScan({rogue}, t += 5000, "scan", ev);
    eng.OnScan({rogue}, t += 5000, "scan", ev); // reported once
    CHECK_EQ(CountType(ev, "unauthorized_ap_bssid"), 1);
    if (const WidsEvent* e = FindType(ev, "unauthorized_ap_bssid")) {
        CHECK_EQ(e->Get("seen_in"), std::string("scan"));
        CHECK_EQ(e->channel, 36);
    }
    CHECK_EQ(CountType(ev, "weak_ap_security"), 1); // and it's open
    // a trusted address on a frequency its line doesn't allow
    WidsScanAp moved;
    moved.ssid = "OfficeNet";
    const uint8_t om[6] = {0xB4, 0xFB, 0xE4, 0x62, 0xA8, 0x10};
    memcpy(moved.bssid, om, 6);
    moved.freq = 5180;
    moved.rssi = -70;
    moved.security = "WPA2-ENT";
    moved.pmf = 1;
    ev.clear();
    eng.OnScan({moved}, t += 5000, "scan", ev);
    eng.OnScan({moved}, t += 5000, "scan", ev);
    CHECK_EQ(CountType(ev, "ap_channel_mismatch"), 1);
    CHECK_EQ(CountType(ev, "pmf_disabled_audit"), 1);
    moved.freq = 5745;
    ev.clear();
    eng.OnScan({moved}, t += 5000, "scan", ev);
    CHECK_EQ(CountType(ev, "ap_channel_mismatch"), 0);
    // a hidden network or an empty name is never "trusted"
    WidsScanAp hidden = rogue;
    hidden.ssid = "";
    hidden.hidden = true;
    ev.clear();
    eng.OnScan({hidden}, t += 5000, "scan", ev);
    CHECK(ev.empty());
    // a new trusted list forgets what was reported, so it is reported again
    WidsOptions o2 = o;
    o2.trusted.push_back({"aa:bb:cc:dd:ee:ff", false, "Spare"});
    eng.Configure(o2);
    eng.OnScan({rogue}, t += 5000, "scan", ev);
    CHECK_EQ(CountType(ev, "unauthorized_ap_bssid"), 1);
    eng.OnScan({rogue}, t += 5000, "scan", ev);
    CHECK_EQ(CountType(ev, "unauthorized_ap_bssid"), 1);
    o2.scanRules = false;
    eng.Configure(o2);
    ev.clear();
    eng.Reset();
    eng.OnScan({rogue}, t += 5000, "scan", ev);
    CHECK(ev.empty());
    CHECK_EQ(eng.GetStats().scans, (uint64_t)0);

    // strict allowlist: every address that isn't listed, hidden ones too
    WidsEngine st;
    WidsOptions so;
    so.trusted = WidsSampleTrusted();
    so.strictAllowlist = true;
    st.Configure(so);
    WidsScanAp n1;
    n1.ssid = "Neighbors";
    const uint8_t nm[6] = {0x10, 0xDA, 0x43, 0x88, 0x02, 0x5B};
    memcpy(n1.bssid, nm, 6);
    n1.freq = 2462;
    n1.rssi = -80;
    n1.security = "WPA2";
    n1.pmf = 2;
    WidsScanAp n2 = n1;
    n2.ssid.clear();
    n2.hidden = true;
    n2.bssid[5] = 0x5C;
    WidsScanAp home;
    home.ssid = "HOME-NETWORK";
    const uint8_t hm[6] = {0xA0, 0x40, 0xA0, 0x5C, 0x21, 0x7D};
    memcpy(home.bssid, hm, 6);
    home.freq = 2437;
    home.rssi = -45;
    home.security = "WPA2/WPA3";
    home.pmf = 3;
    ev.clear();
    st.OnScan({n1, n2, home}, t, "scan", ev);
    st.OnScan({n1, n2, home}, t + 30000, "scan", ev);
    CHECK_EQ(ev.size(), (size_t)2);
    CHECK_EQ(CountType(ev, "unknown_bssid_detected"), 2);
    if (ev.size() == 2) CHECK(ev[1].Get("ssid").empty() && ev[1].summary.find("<hidden>") == 0);

    // 2.4 GHz: a beacon heard a channel away says its own channel; that one counts
    WidsEngine adj;
    WidsOptions ao;
    ao.trusted = {{"3c:f0:83:db:7f:d8", false, "ADJ", {2437}}};
    adj.Configure(ao);
    auto heard = [&](int rxFreq, int dsChannel) {
        Bytes f = Radiotap(rxFreq, -50, false);
        Bytes b = Beacon("ADJ", false, dsChannel, Rsn({2, 8}), true, false);
        f.insert(f.end(), b.begin(), b.end());
        Dot11Frame d;
        std::vector<WidsEvent> out;
        if (ParseDot11(127, f.data(), f.size(), d)) adj.OnFrame(d, t, "capture", out);
        return CountType(out, "ap_channel_mismatch");
    };
    CHECK_EQ(heard(2442, 6), 0);  // ch 6 AP heard while tuned to ch 7
    CHECK_EQ(heard(2442, 11), 1); // it says channel 11: moved
}

static void TestExpansion() {
    // the catalog is sound: every entry has a vendor, product, capability and at least one tool
    const auto& cat = ExpCatalog();
    CHECK(cat.size() >= 20);
    for (const ExpDevice& d : cat) {
        CHECK(d.vendor && d.vendor[0] && d.product && d.product[0] && d.can && d.can[0] && d.tools && d.tools[0]);
        CHECK(!ToolsFor(d).empty()); // every named tool resolves
        CHECK(std::string(ExpCatName(d.cat))[0] != '?');
    }
    // exact USB match wins over a vendor family
    const ExpDevice* rtl = MatchUsbDevice(0x0bda, 0x2838);
    CHECK(rtl && rtl->cat == ExpCat::SubGhz && std::string(rtl->product).find("RTL-SDR") != std::string::npos);
    const ExpDevice* hack = MatchUsbDevice(0x1d50, 0x6089);
    CHECK(hack && std::string(hack->product) == "HackRF One");
    const ExpDevice* nfc = MatchUsbDevice(0x072f, 0x2200);
    CHECK(nfc && nfc->cat == ExpCat::NfcRfid);
    // a vendor-family entry (Arduino) matches any product id
    const ExpDevice* ard = MatchUsbDevice(0x2341, 0x1234);
    CHECK(ard && ard->cat == ExpCat::DevBoard && ard->anyPid);
    const ExpDevice* esp = MatchUsbDevice(0x10c4, 0xea60);
    CHECK(esp && std::string(esp->tools).find("esptool") != std::string::npos);
    // an id the catalog doesn't know
    CHECK(MatchUsbDevice(0x1234, 0x5678) == nullptr);
    // tool lookup and category text
    CHECK(FindTool("rtl_433") && std::string(FindTool("rtl_433")->url).rfind("https://", 0) == 0);
    CHECK(FindTool("nope") == nullptr);
    CHECK(std::string(ExpCatWhat(ExpCat::SubGhz)).find("Garage") != std::string::npos);
    CHECK(std::string(ExpCatCan(ExpCat::NfcRfid)).find("UID") != std::string::npos);
}

int main() {
    TestDemo();
    TestBeacon();
    TestRadiotap();
    TestProbeDeauthEapol();
    TestNet();
    TestRtttl();
    TestOui();
    TestPcap();
    TestConfigAndText();
    TestExport();
    TestVmGuide();
    TestWidsParse();
    TestWidsText();
    TestWidsSample();
    TestWidsFiles();
    TestWidsScans();
    TestExpansion();
    printf("%d passed, %d failed\n", gPass, gFails);
    return gFails ? 1 : 0;
}
