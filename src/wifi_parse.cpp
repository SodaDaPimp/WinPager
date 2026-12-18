#include "wifi_parse.h"
#include <cstdio>
#include <cstring>

namespace wp {

static std::string Printable(const uint8_t* p, size_t n) {
    // Same rules as common.cpp SanitizeText but kept local so tests need only this file.
    std::string out;
    size_t i = 0;
    while (i < n) {
        uint8_t c = p[i];
        if (c < 0x20 || c == 0x7F) { out.push_back(c == 0 ? ' ' : '.'); i++; continue; }
        if (c < 0x80) { out.push_back((char)c); i++; continue; }
        int len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        bool ok = len > 0 && i + len <= n;
        for (int k = 1; ok && k < len; k++) ok = (p[i + k] & 0xC0) == 0x80;
        if (ok) { out.append((const char*)p + i, len); i += len; }
        else { out.push_back('?'); i++; }
    }
    return out;
}

static uint16_t Le16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint16_t Be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }

// RSN and WPA elements share a layout: version, group suite, pairwise list, AKM list
// (RSN then has a capabilities field: PMF bits).
static void ParseSuiteElement(const uint8_t* p, size_t n, const uint8_t oui[3], std::vector<uint32_t>& akms,
                              bool* capsPresent = nullptr, uint16_t* caps = nullptr) {
    size_t off = 2;                 // version
    if (n < off + 4) return;
    off += 4;                       // group cipher
    if (n < off + 2) return;
    size_t pc = Le16(p + off);
    off += 2 + pc * 4;
    if (n < off + 2) return;
    size_t ac = Le16(p + off);
    off += 2;
    for (size_t i = 0; i < ac && off + 4 <= n; i++, off += 4) {
        if (memcmp(p + off, oui, 3) == 0) akms.push_back(p[off + 3]);
        else akms.push_back(0x100 | p[off + 3]); // vendor-specific AKM, kept but flagged
    }
    if (caps && off == 10 + pc * 4 + ac * 4 && off + 2 <= n) { // every AKM was there, then 2 bytes of capabilities
        *caps = Le16(p + off);
        if (capsPresent) *capsPresent = true;
    }
}

IeInfo ParseIes(const uint8_t* p, size_t n) {
    static const uint8_t kRsnOui[3] = {0x00, 0x0F, 0xAC};
    static const uint8_t kWpaOui[3] = {0x00, 0x50, 0xF2};
    IeInfo ie;
    size_t off = 0;
    while (p && off + 2 <= n) {
        uint8_t id = p[off], len = p[off + 1];
        if (off + 2 + len > n) break;
        const uint8_t* b = p + off + 2;
        switch (id) {
        case 0:
            if (!ie.hasSsid) {
                ie.hasSsid = true;
                bool allZero = true;
                for (int i = 0; i < len; i++) if (b[i]) allZero = false;
                ie.ssidHidden = len == 0 || allZero;
                if (!ie.ssidHidden) ie.ssid = Printable(b, len);
            }
            break;
        case 3: if (len >= 1) ie.dsChannel = b[0]; break;
        case 7: if (len >= 2) ie.country = Printable(b, 2); break;
        case 11:
            if (len >= 5) {
                ie.hasBssLoad = true;
                ie.stationCount = Le16(b);
                ie.channelUtilPct = (b[2] * 100 + 127) / 255;
            }
            break;
        case 45: ie.ht = true; break;
        case 191: ie.vht = true; break;
        case 48:
            if (!ie.rsn) { // only the first RSN element counts
                ie.rsn = true;
                ParseSuiteElement(b, len, kRsnOui, ie.rsnAkms, &ie.rsnCapsPresent, &ie.rsnCaps);
            }
            break;
        case 221:
            if (len >= 4 && memcmp(b, kWpaOui, 3) == 0 && b[3] == 1) {
                ie.wpa = true;
                ParseSuiteElement(b + 4, len - 4, kWpaOui, ie.wpaAkms);
            }
            break;
        case 255:
            if (len >= 1) {
                if (b[0] == 35) ie.he = true;
                if (b[0] == 108) ie.eht = true;
            }
            break;
        default: break;
        }
        off += 2 + len;
    }
    return ie;
}

std::string AkmLabel(const IeInfo& ie) {
    std::string out;
    auto add = [&](const std::string& s) {
        if (out.find(s) == std::string::npos) out += (out.empty() ? "" : "+") + s;
    };
    for (uint32_t a : ie.rsnAkms) {
        switch (a) {
        case 1: add("802.1X"); break;
        case 2: add("PSK"); break;
        case 3: add("FT-802.1X"); break;
        case 4: add("FT-PSK"); break;
        case 5: add("802.1X-SHA256"); break;
        case 6: add("PSK-SHA256"); break;
        case 8: add("SAE"); break;
        case 9: add("FT-SAE"); break;
        case 11: case 12: add("SUITE-B"); break;
        case 13: add("FT-802.1X-384"); break;
        case 18: add("OWE"); break;
        case 24: add("SAE-EXT"); break;
        case 25: add("FT-SAE-EXT"); break;
        default: add("AKM" + std::to_string(a)); break;
        }
    }
    for (uint32_t a : ie.wpaAkms) add(a == 1 ? "WPA1-802.1X" : a == 2 ? "WPA1-PSK" : "WPA1-AKM" + std::to_string(a));
    return out;
}

std::string SecurityLabel(bool privacy, const IeInfo& ie) {
    if (ie.rsn) {
        bool ent = false, ent192 = false, psk = false, sae = false, owe = false;
        for (uint32_t a : ie.rsnAkms) {
            switch (a) {
            case 1: case 3: case 5: case 0x0D: ent = true; break;
            case 11: case 12: ent192 = true; break;
            case 2: case 4: case 6: psk = true; break;
            case 8: case 9: case 24: case 25: sae = true; break;
            case 18: owe = true; break;
            default: break;
            }
        }
        if (ent192) return "WPA3-ENT";
        if (ent) return "WPA2-ENT";
        if (sae && psk) return "WPA2/WPA3";
        if (sae) return "WPA3";
        if (owe && !psk) return "OWE";
        if (ie.wpa) return "WPA/WPA2";
        return "WPA2";
    }
    if (ie.wpa) {
        for (uint32_t a : ie.wpaAkms) if (a == 1) return "WPA-ENT";
        return "WPA";
    }
    return privacy ? "WEP" : "OPEN";
}

std::string PhyLabel(const IeInfo& ie, int band) {
    if (ie.eht) return "Wi-Fi 7";
    if (ie.he) return band == 6 ? "Wi-Fi 6E" : "Wi-Fi 6";
    if (ie.vht) return "Wi-Fi 5";
    if (ie.ht) return "Wi-Fi 4";
    return band == 5 ? "802.11a" : "802.11g";
}

int PmfLevel(const IeInfo& ie) {
    if (!ie.rsn) return 0;
    bool mfpc = (ie.rsnCaps & 0x0080) != 0, mfpr = (ie.rsnCaps & 0x0040) != 0;
    if (mfpc && mfpr) return 3;
    if (mfpc) return 2;
    return 1; // MFPR without MFPC is not allowed by the standard: treat it as off
}

const char* PmfLabel(int level) {
    switch (level) {
    case 0: return "NONE";
    case 1: return "OFF";
    case 2: return "OPTIONAL";
    case 3: return "REQUIRED";
    default: return "?";
    }
}

int FreqToChannel(int mhz) {
    if (mhz == 2484) return 14;
    if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
    if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5;
    if (mhz == 5935) return 2;
    if (mhz >= 5000 && mhz <= 5925) return (mhz - 5000) / 5;
    if (mhz >= 4910 && mhz <= 4980) return (mhz - 4000) / 5;
    return 0;
}

int FreqToBand(int mhz) {
    if (mhz >= 2400 && mhz < 2500) return 2;
    if (mhz >= 4900 && mhz < 5930 && mhz != 5935) return 5;
    if (mhz >= 5930 && mhz <= 7125) return 6;
    return 0;
}

RadiotapInfo ParseRadiotap(const uint8_t* d, size_t n) {
    RadiotapInfo r;
    if (!d || n < 8 || d[0] != 0) return r;
    size_t len = Le16(d + 2);
    if (len < 8 || len > n) return r;
    r.length = len;
    // Walk the chain of "present" words.
    size_t off = 4;
    uint32_t present0 = 0;
    bool first = true;
    while (true) {
        if (off + 4 > len) return r;
        uint32_t w = (uint32_t)d[off] | ((uint32_t)d[off + 1] << 8) | ((uint32_t)d[off + 2] << 16) | ((uint32_t)d[off + 3] << 24);
        if (first) { present0 = w; first = false; }
        off += 4;
        if (!(w & 0x80000000u)) break;
    }
    // Fields 0..5 of the default namespace come first, each aligned to its own size.
    static const struct { int align, size; } kFields[6] = {
        {8, 8}, // TSFT
        {1, 1}, // Flags
        {1, 1}, // Rate
        {2, 4}, // Channel: freq u16, flags u16
        {2, 2}, // FHSS
        {1, 1}, // dBm antenna signal
    };
    for (int bit = 0; bit < 6; bit++) {
        if (!(present0 & (1u << bit))) continue;
        size_t a = (size_t)kFields[bit].align;
        off = (off + a - 1) & ~(a - 1);
        if (off + kFields[bit].size > len) { r.ok = true; return r; }
        const uint8_t* f = d + off;
        if (bit == 1) {
            r.fcsAtEnd = (f[0] & 0x10) != 0;
            r.badFcs = (f[0] & 0x40) != 0;
        }
        if (bit == 3) r.freq = Le16(f);
        if (bit == 5) { r.hasSignal = true; r.dbm = (int8_t)f[0]; }
        off += kFields[bit].size;
    }
    r.ok = true;
    return r;
}

const char* FrameKindName(FrameKind k) {
    switch (k) {
    case FrameKind::Beacon: return "BEACON";
    case FrameKind::ProbeReq: return "PROBE";
    case FrameKind::ProbeResp: return "PRB-RSP";
    case FrameKind::AssocReq: return "ASSOC";
    case FrameKind::AssocResp: return "ASC-RSP";
    case FrameKind::ReassocReq: return "REASSOC";
    case FrameKind::Auth: return "AUTH";
    case FrameKind::Deauth: return "DEAUTH";
    case FrameKind::Disassoc: return "DISASSOC";
    case FrameKind::Action: return "ACTION";
    case FrameKind::OtherMgmt: return "MGMT";
    case FrameKind::Control: return "CTRL";
    case FrameKind::Data: return "DATA";
    case FrameKind::NullData: return "NULL";
    case FrameKind::Eapol: return "EAPOL";
    default: return "?";
    }
}

bool ParseDot11(int dlt, const uint8_t* d, size_t n, Dot11Frame& f) {
    f = Dot11Frame();
    const uint8_t* p = d;
    size_t len = n;
    if (dlt == 127) {
        RadiotapInfo rt = ParseRadiotap(d, n);
        if (!rt.ok) return false;
        p += rt.length;
        len -= rt.length;
        if (rt.fcsAtEnd && len >= 4) len -= 4;
        f.hasSignal = rt.hasSignal;
        f.dbm = rt.dbm;
        f.freq = rt.freq;
        f.badFcs = rt.badFcs;
    } else if (dlt != 105) {
        return false;
    }
    if (len < 10) return false;
    uint8_t fc0 = p[0], fc1 = p[1];
    if ((fc0 & 3) != 0) return false; // protocol version must be 0
    f.type = (fc0 >> 2) & 3;
    f.subtype = (fc0 >> 4) & 0xF;
    f.toDs = (fc1 & 0x01) != 0;
    f.fromDs = (fc1 & 0x02) != 0;
    f.retry = (fc1 & 0x08) != 0;
    f.isProtected = (fc1 & 0x40) != 0;
    memcpy(f.addr1, p + 4, 6);
    if (f.freq) f.channel = FreqToChannel(f.freq);

    if (f.type == 1) {
        f.kind = FrameKind::Control;
        if (len >= 16) { memcpy(f.addr2, p + 10, 6); f.hasAddr2 = true; }
        return true;
    }
    if (f.type == 3 || len < 24) return false;
    memcpy(f.addr2, p + 10, 6);
    memcpy(f.addr3, p + 16, 6);
    f.hasAddr2 = f.hasAddr3 = true;

    if (f.type == 0) {
        // Order bit on a management frame = a 4-byte HT Control field follows the header.
        size_t mh = (fc1 & 0x80) ? 28 : 24;
        if (len < mh) return false;
        const uint8_t* body = p + mh;
        size_t bl = len - mh;
        switch (f.subtype) {
        case 8:
        case 5:
            f.kind = f.subtype == 8 ? FrameKind::Beacon : FrameKind::ProbeResp;
            if (bl >= 12) {
                f.privacyBit = (Le16(body + 10) & 0x0010) != 0;
                f.ie = ParseIes(body + 12, bl - 12);
            }
            break;
        case 4:
            f.kind = FrameKind::ProbeReq;
            f.ie = ParseIes(body, bl);
            break;
        case 12:
        case 10:
            f.kind = f.subtype == 12 ? FrameKind::Deauth : FrameKind::Disassoc;
            if (bl >= 2 && !f.isProtected) f.reason = Le16(body);
            break;
        case 0: f.kind = FrameKind::AssocReq; break;
        case 1: case 3: f.kind = FrameKind::AssocResp; break;
        case 2: f.kind = FrameKind::ReassocReq; break;
        case 11: f.kind = FrameKind::Auth; break;
        case 13: case 14: f.kind = FrameKind::Action; break;
        default: f.kind = FrameKind::OtherMgmt; break;
        }
        if (f.ie.dsChannel) f.channel = f.ie.dsChannel;
        return true;
    }

    // Data frames
    size_t hdr = 24;
    if (f.toDs && f.fromDs) hdr += 6;
    bool qos = (f.subtype & 0x08) != 0;
    if (qos) {
        hdr += 2;
        if (fc1 & 0x80) hdr += 4; // +HTC
    }
    f.kind = (f.subtype == 4 || f.subtype == 12) ? FrameKind::NullData : FrameKind::Data;
    if (f.kind == FrameKind::Data && !f.isProtected && len >= hdr + 8 + 7) {
        static const uint8_t kSnapEapol[8] = {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E};
        if (memcmp(p + hdr, kSnapEapol, 8) == 0) {
            const uint8_t* e = p + hdr + 8;
            f.kind = FrameKind::Eapol;
            if (e[1] == 3) { // EAPOL-Key
                uint16_t ki = Be16(e + 5);
                bool pairwise = ki & 0x0008, install = ki & 0x0040, ack = ki & 0x0080;
                bool mic = ki & 0x0100, secure = ki & 0x0200;
                if (pairwise) {
                    if (ack && !mic) f.eapolMsg = 1;
                    else if (ack && mic && install) f.eapolMsg = 3;
                    else if (!ack && mic && !secure) f.eapolMsg = 2;
                    else if (!ack && mic && secure) f.eapolMsg = 4;
                }
            }
        }
    }
    return true;
}

void DataFramePeers(const Dot11Frame& f, const uint8_t** ap, const uint8_t** client) {
    if (f.fromDs && !f.toDs) { *ap = f.addr2; *client = f.addr1; }
    else if (f.toDs && !f.fromDs) { *ap = f.addr1; *client = f.addr2; }
    else { *ap = f.addr3; *client = f.addr2; }
}

static std::string Ip4(const uint8_t* p) {
    char b[20];
    snprintf(b, sizeof(b), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return b;
}

static std::string Ip6(const uint8_t* p) {
    uint16_t g[8];
    for (int i = 0; i < 8; i++) g[i] = Be16(p + i * 2);
    int bestStart = -1, bestLen = 0;
    for (int i = 0; i < 8;) {
        if (g[i] != 0) { i++; continue; }
        int j = i;
        while (j < 8 && g[j] == 0) j++;
        if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
        i = j;
    }
    std::string s;
    for (int i = 0; i < 8; i++) {
        if (i == bestStart) {
            s += "::";
            i += bestLen - 1;
            continue;
        }
        if (!s.empty() && s.back() != ':') s += ":";
        char b[8];
        snprintf(b, sizeof(b), "%x", g[i]);
        s += b;
    }
    return s;
}

static bool ParseDnsQuery(const uint8_t* p, size_t n, std::string& name) {
    if (n < 12) return false;
    if (p[2] & 0x80) return false; // response
    if (Be16(p + 4) == 0) return false;
    size_t off = 12;
    name.clear();
    while (off < n) {
        uint8_t l = p[off++];
        if (l == 0) return !name.empty();
        if (l & 0xC0) return false;
        if (off + l > n || name.size() + l > 253) return false;
        if (!name.empty()) name.push_back('.');
        for (size_t i = 0; i < l; i++) {
            char c = (char)p[off + i];
            name.push_back((c >= 0x21 && c < 0x7F) ? c : '?');
        }
        off += l;
    }
    return false;
}

bool ParseNetPacket(int dlt, const uint8_t* d, size_t n, NetPacket& r) {
    r = NetPacket();
    size_t off = 0;
    int ethertype = 0;
    if (dlt == 1) {
        if (n < 14) return false;
        ethertype = Be16(d + 12);
        off = 14;
        if (ethertype == 0x8100 && n >= 18) { ethertype = Be16(d + 16); off = 18; }
    } else if (dlt == 0) {
        if (n < 4) return false;
        uint32_t fam = d[0] | (d[1] << 8) | (d[2] << 16) | ((uint32_t)d[3] << 24);
        if (fam == 2) ethertype = 0x0800;
        else if (fam == 24 || fam == 28 || fam == 30) ethertype = 0x86DD;
        else return false;
        off = 4;
    } else if (dlt == 12 || dlt == 14 || dlt == 101) {
        if (n < 1) return false;
        ethertype = (d[0] >> 4) == 6 ? 0x86DD : 0x0800;
    } else {
        return false;
    }

    if (ethertype == 0x0806) {
        r.arp = true;
        if (n >= off + 28) {
            uint16_t op = Be16(d + off + 6);
            std::string sip = Ip4(d + off + 14), tip = Ip4(d + off + 24);
            r.src = sip;
            r.dst = tip;
            if (op == 1) r.arpText = "who-has " + tip + " tell " + sip;
            else if (op == 2) {
                char mac[24];
                const uint8_t* m = d + off + 8;
                snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
                r.arpText = sip + " is-at " + mac;
            }
        }
        return true;
    }

    size_t l4 = 0;
    int proto = -1;
    if (ethertype == 0x0800) {
        if (n < off + 20) return true;
        r.ipv4 = true;
        size_t ihl = (size_t)(d[off] & 0x0F) * 4;
        if (ihl < 20 || n < off + ihl) return true;
        r.src = Ip4(d + off + 12);
        r.dst = Ip4(d + off + 16);
        uint16_t frag = Be16(d + off + 6) & 0x1FFF;
        if (frag != 0) return true;
        proto = d[off + 9];
        l4 = off + ihl;
    } else if (ethertype == 0x86DD) {
        if (n < off + 40) return true;
        r.ipv6 = true;
        r.src = Ip6(d + off + 8);
        r.dst = Ip6(d + off + 24);
        proto = d[off + 6];
        l4 = off + 40;
    } else {
        return true;
    }

    if (proto == 1 || proto == 58) { r.icmp = true; return true; }
    if (proto == 6 && n >= l4 + 14) {
        r.tcp = true;
        r.sport = Be16(d + l4);
        r.dport = Be16(d + l4 + 2);
        uint8_t fl = d[l4 + 13];
        r.tcpSyn = (fl & 0x02) && !(fl & 0x10);
        return true;
    }
    if (proto == 17 && n >= l4 + 8) {
        r.udp = true;
        r.sport = Be16(d + l4);
        r.dport = Be16(d + l4 + 2);
        if (r.sport == 53 || r.dport == 53 || r.sport == 5353 || r.dport == 5353) {
            r.dns = true;
            r.dnsQuery = ParseDnsQuery(d + l4 + 8, n - l4 - 8, r.dnsName);
        }
        return true;
    }
    return true;
}

} // namespace wp
