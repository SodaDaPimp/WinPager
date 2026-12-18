// Battery, CPU/RAM stats, ARP cache, local IPs, Wireshark, elevation.
#include "app.h"
#include "oui.h"
#include <iphlpapi.h>
#include <icmpapi.h>
#include <algorithm>
#include <mutex>
#include <set>
#include <psapi.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <tlhelp32.h>

namespace wp {

PowerInfo GetPower() {
    PowerInfo p;
    SYSTEM_POWER_STATUS s{};
    if (!GetSystemPowerStatus(&s)) return p;
    p.onAc = s.ACLineStatus == 1;
    p.hasBattery = s.BatteryFlag != 128 && s.BatteryFlag != 255 && s.BatteryLifePercent != 255;
    if (p.hasBattery) p.percent = s.BatteryLifePercent;
    p.charging = (s.BatteryFlag & 8) != 0;
    return p;
}

bool ResolveIPv4(const std::string& host, std::string& ip, uint32_t* addr, std::string& err) {
    static std::once_flag once;
    std::call_once(once, [] {
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
    });
    if (host.empty()) {
        err = "no host";
        return false;
    }
    ADDRINFOW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    ADDRINFOW* res = nullptr;
    int rc = GetAddrInfoW(Widen(host).c_str(), nullptr, &hints, &res);
    if (rc != 0 || !res) {
        err = (rc == WSAHOST_NOT_FOUND || rc == WSANO_DATA) ? "host not found" : WinErrorText((DWORD)rc);
        if (res) FreeAddrInfoW(res);
        return false;
    }
    uint32_t a = reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr.S_un.S_addr;
    FreeAddrInfoW(res);
    if (addr) *addr = a;
    ip = Fmt("%lu.%lu.%lu.%lu", (unsigned long)(a & 0xFF), (unsigned long)((a >> 8) & 0xFF),
             (unsigned long)((a >> 16) & 0xFF), (unsigned long)((a >> 24) & 0xFF));
    return true;
}

int PingOnce(const std::string& host, int timeoutMs, std::string& ip, std::string& err) {
    uint32_t addr = 0;
    if (!ResolveIPv4(host, ip, &addr, err)) return -1;
    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) {
        err = "ping is not available: " + WinErrorText(GetLastError());
        return -1;
    }
    char data[32] = "WinPager ping";
    std::vector<uint8_t> reply(sizeof(ICMP_ECHO_REPLY) + sizeof(data) + 8 + 64);
    DWORD n = IcmpSendEcho(h, addr, data, (WORD)sizeof(data), nullptr, reply.data(), (DWORD)reply.size(), (DWORD)timeoutMs);
    DWORD le = GetLastError();
    IcmpCloseHandle(h);
    auto* r = reinterpret_cast<PICMP_ECHO_REPLY>(reply.data());
    if (n == 0 || r->Status != IP_SUCCESS) {
        DWORD st = n ? r->Status : le;
        err = st == IP_REQ_TIMED_OUT ? "timed out"
            : st == IP_DEST_HOST_UNREACHABLE ? "host unreachable"
            : st == IP_DEST_NET_UNREACHABLE ? "network unreachable"
            : Fmt("no reply (%lu)", (unsigned long)st);
        return -1;
    }
    return (int)r->RoundTripTime;
}

std::vector<ArpEntry> GetArpTable() {
    std::vector<ArpEntry> out;
    if (G().demo) { // made-up neighbours
        for (auto [ip, mac] : {std::pair<const char*, const char*>{"192.168.1.1", "A0:40:A0:5C:21:7C"},
                               {"192.168.1.40", "3C:52:82:17:7A:0F"}, {"192.168.1.52", "E4:5F:01:3D:9C:45"}}) {
            uint8_t m[6]{};
            ParseMac(mac, m);
            out.push_back({ip, MacToString(m), OuiDb::I().Short(m), "dynamic"});
        }
        return out;
    }
    ULONG size = 0;
    if (GetIpNetTable(nullptr, &size, TRUE) != ERROR_INSUFFICIENT_BUFFER || size == 0) return out;
    std::vector<uint8_t> buf(size);
    auto* t = reinterpret_cast<PMIB_IPNETTABLE>(buf.data());
    if (GetIpNetTable(t, &size, TRUE) != NO_ERROR) return out;
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        const MIB_IPNETROW& r = t->table[i];
        if (r.dwPhysAddrLen != 6 || r.dwType == MIB_IPNET_TYPE_INVALID) continue;
        const uint8_t* m = r.bPhysAddr;
        bool bcast = true, zero = true;
        for (int k = 0; k < 6; k++) {
            if (m[k] != 0xFF) bcast = false;
            if (m[k] != 0) zero = false;
        }
        if (bcast || zero || (m[0] & 1)) continue; // broadcast / multicast
        ArpEntry e;
        DWORD ip = r.dwAddr;
        e.ip = Fmt("%lu.%lu.%lu.%lu", ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
        e.mac = MacToString(m);
        e.vendor = OuiDb::I().Short(m);
        e.type = r.dwType == MIB_IPNET_TYPE_DYNAMIC ? "dynamic" : r.dwType == MIB_IPNET_TYPE_STATIC ? "static" : "other";
        out.push_back(e);
    }
    return out;
}

// GUIDs (upper case, no braces) of adapters that are up and have a default gateway: the ones this PC is online with.
std::set<std::string> OnlineAdapterGuids() {
    std::set<std::string> out;
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buf;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int tries = 0; tries < 3 && rc == ERROR_BUFFER_OVERFLOW; tries++) {
        buf.resize(size);
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
    }
    if (rc != NO_ERROR) return out;
    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || !a->FirstGatewayAddress) continue;
        std::string g = ToUpper(a->AdapterName ? a->AdapterName : "");
        g.erase(std::remove(g.begin(), g.end(), '{'), g.end());
        g.erase(std::remove(g.begin(), g.end(), '}'), g.end());
        if (!g.empty()) out.insert(g);
    }
    return out;
}

std::vector<LocalIp> GetLocalIps() {
    std::vector<LocalIp> out;
    if (G().demo) return {{"Ethernet", "192.168.1.23", "192.168.1.1", false}};
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buf;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int tries = 0; tries < 3 && rc == ERROR_BUFFER_OVERFLOW; tries++) {
        buf.resize(size);
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
    }
    if (rc != NO_ERROR) return out;
    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        std::string gw;
        for (auto* g = a->FirstGatewayAddress; g; g = g->Next) {
            auto* sin = reinterpret_cast<sockaddr_in*>(g->Address.lpSockaddr);
            if (sin && sin->sin_family == AF_INET) {
                const uint8_t* b = reinterpret_cast<const uint8_t*>(&sin->sin_addr);
                gw = Fmt("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
                break;
            }
        }
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            if (!sin || sin->sin_family != AF_INET) continue;
            const uint8_t* b = reinterpret_cast<const uint8_t*>(&sin->sin_addr);
            LocalIp l;
            l.adapter = Narrow(a->FriendlyName);
            l.ip = Fmt("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
            l.gateway = gw;
            l.wifi = a->IfType == IF_TYPE_IEEE80211;
            out.push_back(l);
        }
    }
    return out;
}

static uint64_t FtToU64(const FILETIME& f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }

ProcStats SampleProcStats() {
    static uint64_t lastIdle = 0, lastKernel = 0, lastUser = 0, lastProc = 0;
    static ProcStats last;
    ProcStats s = last;
    FILETIME idle, kern, user, c, e, pk, pu;
    if (GetSystemTimes(&idle, &kern, &user) && GetProcessTimes(GetCurrentProcess(), &c, &e, &pk, &pu)) {
        uint64_t i = FtToU64(idle), k = FtToU64(kern), u = FtToU64(user), p = FtToU64(pk) + FtToU64(pu);
        uint64_t total = (k - lastKernel) + (u - lastUser);
        if (lastKernel && total > 0) {
            s.cpuSystem = 100.0 * (double)(total - (i - lastIdle)) / (double)total;
            s.cpuProcess = 100.0 * (double)(p - lastProc) / (double)total;
        }
        lastIdle = i;
        lastKernel = k;
        lastUser = u;
        lastProc = p;
    }
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) s.workingSet = pmc.WorkingSetSize;
    DWORD hc = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &hc)) s.handles = hc;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        int n = 0;
        DWORD pid = GetCurrentProcessId();
        for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
            if (te.th32OwnerProcessID == pid) n++;
        CloseHandle(snap);
        s.threads = n;
    }
    MEMORYSTATUSEX mem{};
    mem.dwLength = sizeof(mem);
    if (GlobalMemoryStatusEx(&mem)) s.ramPct = (int)mem.dwMemoryLoad; // whole PC, not just WinPager
    last = s;
    return s;
}

bool OpenInEditor(const fs::path& file, std::string& how) {
    App& g = G();
    if (g.uitest) { // a test run never opens windows outside WinPager
        g.Log("uitest: edit " + PathToUtf8(file.filename()));
        how = "EDIT " + ToUpper(PathToUtf8(file.filename()));
        return true;
    }
    std::wstring ext = Widen(ToLower(PathToUtf8(file.extension())));
    std::wstring dir = file.parent_path().wstring();
    auto exeFor = [&](const wchar_t* verb) -> std::wstring {
        wchar_t buf[MAX_PATH * 2];
        DWORD n = ARRAYSIZE(buf);
        if (AssocQueryStringW(ASSOCF_INIT_IGNOREUNKNOWN | ASSOCF_NOTRUNCATE, ASSOCSTR_EXECUTABLE, ext.c_str(), verb, buf, &n) == S_OK)
            return buf;
        return L"";
    };
    // A program that would RUN the script instead of showing it is never used.
    auto runsCode = [](const std::wstring& exe) {
        std::string name = ToLower(PathToUtf8(fs::path(exe).filename()));
        for (const char* bad : {"lua", "wlua", "luajit", "cmd.exe", "powershell", "pwsh", "wscript", "cscript", "openwith",
                                "winpager", "rundll32", "conhost", "wt.exe", "windowsterminal"})
            if (StartsWith(name, bad)) return true;
        return false;
    };
    if (ext == L".lua") { // VS Code, Notepad++, SciTE... when one is set up for .lua
        std::wstring exe = exeFor(L"open");
        if (!exe.empty() && !runsCode(exe) &&
            (INT_PTR)ShellExecuteW(nullptr, L"open", file.c_str(), nullptr, dir.c_str(), SW_SHOWNORMAL) > 32) {
            how = "OPENED IN " + ToUpper(PathToUtf8(fs::path(exe).stem()));
            return true;
        }
    }
    std::wstring editExe = exeFor(L"edit");
    if (!editExe.empty() && !runsCode(editExe) &&
        (INT_PTR)ShellExecuteW(nullptr, L"edit", file.c_str(), nullptr, dir.c_str(), SW_SHOWNORMAL) > 32) {
        how = "OPENED IN " + ToUpper(PathToUtf8(fs::path(editExe).stem()));
        return true;
    }
    std::wstring args = L"\"" + file.wstring() + L"\"";
    if ((INT_PTR)ShellExecuteW(nullptr, L"open", L"notepad.exe", args.c_str(), dir.c_str(), SW_SHOWNORMAL) > 32) {
        how = "OPENED IN NOTEPAD";
        return true;
    }
    how = "COULD NOT OPEN AN EDITOR";
    return false;
}

std::string FindWireshark() {
    wchar_t buf[MAX_PATH] = {0};
    DWORD sz = sizeof(buf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Wireshark.exe", nullptr,
                     RRF_RT_REG_SZ, nullptr, buf, &sz) == ERROR_SUCCESS) {
        std::error_code ec;
        if (fs::exists(fs::path(buf), ec)) return Narrow(buf);
    }
    for (const wchar_t* env : {L"ProgramFiles", L"ProgramW6432", L"ProgramFiles(x86)"}) {
        wchar_t pf[MAX_PATH];
        if (!GetEnvironmentVariableW(env, pf, MAX_PATH)) continue;
        fs::path p = fs::path(pf) / L"Wireshark" / L"Wireshark.exe";
        std::error_code ec;
        if (fs::exists(p, ec)) return PathToUtf8(p);
    }
    return {};
}

bool OpenInWireshark(const fs::path& file, std::string& msg) {
    std::string ws = FindWireshark();
    std::wstring arg = L"\"" + file.wstring() + L"\"";
    if (!ws.empty()) {
        HINSTANCE r = ShellExecuteW(nullptr, L"open", Widen(ws).c_str(), arg.c_str(), nullptr, SW_SHOWNORMAL);
        if ((INT_PTR)r > 32) {
            msg = "OPENED IN WIRESHARK";
            return true;
        }
    }
    HINSTANCE r = ShellExecuteW(nullptr, L"open", file.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if ((INT_PTR)r > 32) {
        msg = "OPENED WITH THE .PCAP APP";
        return true;
    }
    msg = "WIRESHARK NOT INSTALLED";
    return false;
}

bool RelaunchAsAdmin(std::string& msg) {
    std::wstring exe(32768, L'\0');
    exe.resize(GetModuleFileNameW(nullptr, exe.data(), (DWORD)exe.size()));
    std::wstring params = L"--wait-pid " + std::to_wstring(GetCurrentProcessId());
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        DWORD e = GetLastError();
        msg = e == ERROR_CANCELLED ? "CANCELLED" : "COULD NOT RESTART: " + WinErrorText(e);
        return false;
    }
    msg = "RESTARTING AS ADMIN";
    return true;
}

} // namespace wp
