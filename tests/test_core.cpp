// Unit tests for the parts of WinPager that work on bytes: 802.11 / radiotap /
// EAPOL / network parsing, RTTTL, the vendor list, the pcap writer, config and
// text helpers. Build target "test_core"; prints each failure and exits 1 on any.
#include "audio.h"
#include "common.h"
#include "config.h"
#include "demo.h"
#include "oui.h"
#include "pcap_file.h"
#include "recon_export.h"
#include "vm_guide.h"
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
    printf("%d passed, %d failed\n", gPass, gFails);
    return gFails ? 1 : 0;
}
