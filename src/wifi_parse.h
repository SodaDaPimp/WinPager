// 802.11 parsing that does not touch Windows APIs, so tests can feed it bytes.
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace wp {

// Information elements (tags) from beacons, probe responses and WLAN_BSS_ENTRY.
struct IeInfo {
    bool hasSsid = false;
    std::string ssid;          // printable UTF-8
    bool ssidHidden = false;   // length 0 or all zero bytes
    int dsChannel = 0;         // DS Parameter Set
    bool rsn = false, wpa = false;
    std::vector<uint32_t> rsnAkms, wpaAkms; // suite type numbers
    bool rsnCapsPresent = false; // RSN capabilities field (absent = all bits 0)
    uint16_t rsnCaps = 0;        // bit 7 MFPC (PMF capable), bit 6 MFPR (PMF required)
    bool ht = false, vht = false, he = false, eht = false;
    std::string country;
    bool hasBssLoad = false;
    int stationCount = 0;
    int channelUtilPct = 0;
};

IeInfo ParseIes(const uint8_t* p, size_t n);
// "OPEN", "WEP", "WPA", "WPA2", "WPA3", "WPA2/WPA3", "WPA2-ENT", "WPA3-ENT", "OWE"...
std::string SecurityLabel(bool privacyBit, const IeInfo& ie);
// Key management suites, e.g. "PSK+SAE" (empty for open/WEP networks).
std::string AkmLabel(const IeInfo& ie);
std::string PhyLabel(const IeInfo& ie, int band);
// 802.11w Protected Management Frames: 0 no RSN element (open/WEP/WPA1), 1 off, 2 optional, 3 required.
int PmfLevel(const IeInfo& ie);
const char* PmfLabel(int level); // "NONE" "OFF" "OPTIONAL" "REQUIRED", "?" for -1 (unknown)
int FreqToChannel(int mhz);
int FreqToBand(int mhz); // 2, 5, 6 (GHz) or 0

// Radiotap header (DLT 127)
struct RadiotapInfo {
    bool ok = false;
    size_t length = 0;
    bool hasSignal = false;
    int dbm = 0;
    int freq = 0;
    bool fcsAtEnd = false;
    bool badFcs = false; // the driver says the frame failed its checksum (garbage bytes)
};
RadiotapInfo ParseRadiotap(const uint8_t* d, size_t n);

enum class FrameKind {
    Unknown, Beacon, ProbeReq, ProbeResp, AssocReq, AssocResp, ReassocReq, Auth, Deauth, Disassoc,
    Action, OtherMgmt, Control, Data, Eapol, NullData
};
const char* FrameKindName(FrameKind k);

struct Dot11Frame {
    FrameKind kind = FrameKind::Unknown;
    int type = -1, subtype = -1;
    bool toDs = false, fromDs = false, isProtected = false, retry = false;
    bool badFcs = false;       // radiotap: failed checksum, so addresses and SSID may be garbage
    uint8_t addr1[6]{}, addr2[6]{}, addr3[6]{};
    bool hasAddr2 = false, hasAddr3 = false;
    IeInfo ie;                 // beacons / probes
    bool privacyBit = false;   // capability field of beacon / probe response
    uint16_t reason = 0;       // deauth / disassoc
    int eapolMsg = 0;          // 1..4 for WPA 4-way handshake frames, 0 otherwise
    bool hasSignal = false;
    int dbm = 0;
    int freq = 0;
    int channel = 0;
};

// dlt: 105 (raw 802.11) or 127 (radiotap). Returns false if not an 802.11 frame we understand.
bool ParseDot11(int dlt, const uint8_t* d, size_t n, Dot11Frame& out);
// The access point and the client of a data/EAPOL frame (by ToDS/FromDS).
void DataFramePeers(const Dot11Frame& f, const uint8_t** ap, const uint8_t** client);

// Ethernet / IP summaries for managed-mode captures (DLT 1 and DLT 0 loopback).
struct NetPacket {
    bool arp = false, ipv4 = false, ipv6 = false, tcp = false, udp = false, icmp = false, dns = false;
    bool tcpSyn = false;
    std::string src, dst;   // addresses as text
    int sport = 0, dport = 0;
    std::string dnsName;    // query name when dns && query
    bool dnsQuery = false;
    std::string arpText;    // "who-has 192.168.1.1 tell 192.168.1.5"
};
bool ParseNetPacket(int dlt, const uint8_t* d, size_t n, NetPacket& out);

} // namespace wp
