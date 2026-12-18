// EXPANSION, Windows side: find which modular add-ons are plugged in (USB SetupAPI),
// and launch the outside tool that pairs with one. Receive / analyse only; it never
// transmits. See expansion.h.
#include "common.h"
#include "expansion.h"
#include <setupapi.h>
#include <functional>
#include <algorithm>
#include <cwchar>

namespace wp {

namespace {

// Pull "VID_xxxx" and "PID_xxxx" out of a hardware id like "USB\VID_0BDA&PID_2838&..."
bool VidPidFromId(const std::wstring& id, uint16_t& vid, uint16_t& pid) {
    auto hex4 = [&](const wchar_t* key, uint16_t& out) {
        size_t p = id.find(key);
        if (p == std::wstring::npos) return false;
        p += wcslen(key);
        if (p + 4 > id.size()) return false;
        unsigned v = 0;
        for (int i = 0; i < 4; i++) {
            wchar_t c = id[p + i];
            int d = (c >= L'0' && c <= L'9') ? c - L'0'
                  : (c >= L'a' && c <= L'f') ? c - L'a' + 10
                  : (c >= L'A' && c <= L'F') ? c - L'A' + 10 : -1;
            if (d < 0) return false;
            v = v * 16 + (unsigned)d;
        }
        out = (uint16_t)v;
        return true;
    };
    return hex4(L"VID_", vid) && hex4(L"PID_", pid);
}

std::wstring Prop(HDEVINFO di, SP_DEVINFO_DATA& dd, DWORD prop) {
    wchar_t buf[512];
    DWORD type = 0, size = 0;
    if (SetupDiGetDeviceRegistryPropertyW(di, &dd, prop, &type, (PBYTE)buf, sizeof(buf) - sizeof(wchar_t), &size) && size) {
        buf[std::min<DWORD>(size / sizeof(wchar_t), 510)] = 0;
        return buf;
    }
    return {};
}

// "USB Serial Device (COM5)" -> "COM5"
std::string ComFromName(const std::wstring& name) {
    size_t p = name.find(L"(COM");
    if (p == std::wstring::npos) return {};
    size_t e = name.find(L')', p);
    if (e == std::wstring::npos) return {};
    return Narrow(name.substr(p + 1, e - p - 1));
}

// Walk one SetupAPI device class, calling fn with (hardware id, friendly name).
void EnumClass(const GUID* classGuid, DWORD flags, const std::function<void(const std::wstring&, const std::wstring&)>& fn) {
    HDEVINFO di = SetupDiGetClassDevsW(classGuid, nullptr, nullptr, flags);
    if (di == INVALID_HANDLE_VALUE) return;
    SP_DEVINFO_DATA dd{};
    dd.cbSize = sizeof(dd);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(di, i, &dd); i++) {
        std::wstring hwid = Prop(di, dd, SPDRP_HARDWAREID);
        std::wstring name = Prop(di, dd, SPDRP_FRIENDLYNAME);
        if (name.empty()) name = Prop(di, dd, SPDRP_DEVICEDESC);
        fn(hwid, name);
    }
    SetupDiDestroyDeviceInfoList(di);
}

} // namespace

std::vector<ExpFound> ExpScanHardware() {
    std::vector<ExpFound> out;
    std::vector<std::pair<uint32_t, std::string>> coms; // vid<<16|pid -> COM port
    auto add = [&](const std::wstring& hwid, const std::wstring& name, const std::string& com) {
        uint16_t vid = 0, pid = 0;
        if (!VidPidFromId(hwid, vid, pid)) return;
        const ExpDevice* known = MatchUsbDevice(vid, pid);
        if (!known) return; // only list add-ons the catalog recognises
        uint32_t key = ((uint32_t)vid << 16) | pid;
        for (const ExpFound& f : out)
            if (f.vid == vid && f.pid == pid && f.comPort == com) return; // one row per device + port
        ExpFound f;
        f.vid = vid;
        f.pid = pid;
        f.idText = Fmt("%04x:%04x", vid, pid);
        f.name = name.empty() ? known->product : Narrow(name);
        f.comPort = com;
        f.known = known;
        f.cat = known->cat;
        out.push_back(f);
        (void)key;
    };
    // Serial boards: the Ports class gives both the VID/PID (in the hardware id) and the COM port.
    static const GUID kPorts = {0x4D36E978, 0xE325, 0x11CE, {0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18}};
    EnumClass(&kPorts, DIGCF_PRESENT, [&](const std::wstring& hwid, const std::wstring& name) {
        add(hwid, name, ComFromName(name));
    });
    // Everything else: present USB devices.
    static const GUID kUsbDevice = {0xA5DCBF10, 0x6530, 0x11D2, {0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED}};
    EnumClass(&kUsbDevice, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
              [&](const std::wstring& hwid, const std::wstring& name) { add(hwid, name, {}); });
    std::stable_sort(out.begin(), out.end(), [](const ExpFound& a, const ExpFound& b) {
        if (a.cat != b.cat) return (int)a.cat < (int)b.cat;
        return a.name < b.name;
    });
    return out;
}

bool ExpLaunchTool(const std::string& toolName, const std::string& args, std::string& why) {
    const ExpTool* t = FindTool(toolName);
    if (!t) {
        why = "unknown tool";
        return false;
    }
    if (t->exe[0] == 0) { // GUI with no console command: just open its page
        why = t->url[0] ? t->url : "no launcher; open it yourself";
        return false;
    }
    wchar_t found[MAX_PATH];
    std::wstring exe = Widen(t->exe);
    DWORD n = SearchPathW(nullptr, exe.c_str(), L".exe", MAX_PATH, found, nullptr);
    if (n == 0 || n >= MAX_PATH) {
        why = t->url[0] ? std::string("not installed - get it from ") + t->url : "not found on PATH";
        return false;
    }
    bool ok = ShellOpen(Narrow(found), args);
    if (!ok) why = "could not start " + std::string(t->exe);
    return ok;
}

} // namespace wp
