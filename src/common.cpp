#include "common.h"
#include <atomic>
#include <shellapi.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <fstream>
#include <sstream>

namespace wp {

std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::string FromCodePage(const std::string& bytes, UINT cp) {
    if (bytes.empty()) return {};
    int n = MultiByteToWideChar(cp, 0, bytes.data(), (int)bytes.size(), nullptr, 0);
    if (n <= 0) return bytes;
    std::wstring w(n, L'\0');
    MultiByteToWideChar(cp, 0, bytes.data(), (int)bytes.size(), w.data(), n);
    return Narrow(w);
}

std::string PathToUtf8(const fs::path& p) { return Narrow(p.wstring()); }
fs::path Utf8ToPath(const std::string& s) { return fs::path(Widen(s)); }

std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= ' ') a++;
    while (b > a && (unsigned char)s[b - 1] <= ' ') b--;
    return s.substr(a, b - a);
}

std::string ToLower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

std::string ToUpper(std::string s) {
    for (auto& c : s) c = (char)std::toupper((unsigned char)c);
    return s;
}

bool StartsWith(const std::string& s, const std::string& p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

bool EndsWithI(const std::string& s, const std::string& suf) {
    if (s.size() < suf.size()) return false;
    return ToLower(s.substr(s.size() - suf.size())) == ToLower(suf);
}

std::string Fmt(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) return {};
    if (n < (int)sizeof(buf)) return std::string(buf, n);
    std::string big(n + 1, '\0');
    va_start(ap, fmt);
    vsnprintf(big.data(), big.size(), fmt, ap);
    va_end(ap);
    big.resize(n);
    return big;
}

std::vector<std::string> Split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

// Counts UTF-8 code points so wrapping matches what is drawn.
static size_t CpLen(const std::string& s) {
    size_t n = 0;
    for (unsigned char c : s) if ((c & 0xC0) != 0x80) n++;
    return n;
}

static size_t CpByteOffset(const std::string& s, size_t cps) {
    size_t i = 0, n = 0;
    while (i < s.size() && n < cps) {
        i++;
        while (i < s.size() && ((unsigned char)s[i] & 0xC0) == 0x80) i++;
        n++;
    }
    return i;
}

std::vector<std::string> WrapText(const std::string& text, size_t width) {
    std::vector<std::string> out;
    if (width < 4) width = 4;
    std::string norm;
    norm.reserve(text.size());
    for (char c : text) {
        if (c == '\r') continue;
        if (c == '\t') { norm += "    "; continue; }
        norm.push_back(c);
    }
    for (const std::string& raw : Split(norm, '\n')) {
        std::string line = raw;
        if (line.empty()) { out.push_back(""); continue; }
        while (CpLen(line) > width) {
            size_t cut = CpByteOffset(line, width);
            size_t space = line.rfind(' ', cut);
            size_t minCut = CpByteOffset(line, width / 2);
            if (space != std::string::npos && space > minCut) {
                out.push_back(line.substr(0, space));
                line = line.substr(space + 1);
            } else {
                out.push_back(line.substr(0, cut));
                line = line.substr(cut);
            }
        }
        out.push_back(line);
    }
    return out;
}

std::string Fit(const std::string& s, size_t width) {
    if (CpLen(s) <= width) return s;
    if (width == 0) return {};
    return s.substr(0, CpByteOffset(s, width - 1)) + "~";
}

std::string PadRight(const std::string& s, size_t width) {
    std::string r = Fit(s, width);
    size_t n = CpLen(r);
    if (n < width) r.append(width - n, ' ');
    return r;
}

std::string MacToString(const uint8_t* m) {
    char b[24];
    snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    return b;
}

bool ParseMac(const std::string& s, uint8_t out[6]) {
    std::string hex;
    for (char c : s) {
        if (std::isxdigit((unsigned char)c)) hex.push_back(c);
        else if (c != ':' && c != '-' && c != '.' && c != ' ') return false;
    }
    if (hex.size() != 12) return false;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)std::stoi(hex.substr(i * 2, 2), nullptr, 16);
    return true;
}

std::string SanitizeText(const uint8_t* p, size_t n) {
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

const fs::path& AppDir() {
    static fs::path dir = [] {
        std::wstring buf(32768, L'\0');
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), (DWORD)buf.size());
        buf.resize(n);
        return fs::path(buf).parent_path();
    }();
    return dir;
}

fs::path AppPath(const std::string& rel) { return AppDir() / Utf8ToPath(rel); }

std::string RelToApp(const fs::path& p) {
    std::error_code ec;
    fs::path r = fs::relative(p, AppDir(), ec);
    if (ec || r.empty() || StartsWith(PathToUtf8(r), "..")) return PathToUtf8(p);
    return PathToUtf8(r);
}

int64_t UnixNow() { return (int64_t)std::time(nullptr); }
uint64_t TickMs() { return GetTickCount64(); }

static std::tm LocalTm(int64_t t) {
    std::tm tm{};
    time_t tt = (time_t)t;
    localtime_s(&tm, &tt);
    return tm;
}

std::string NowStamp() {
    std::tm tm = LocalTm(UnixNow());
    char b[32];
    strftime(b, sizeof(b), "%Y%m%d_%H%M%S", &tm);
    return b;
}

std::string ClockText(bool h24) {
    std::tm tm = LocalTm(UnixNow());
    if (h24) return Fmt("%02d:%02d", tm.tm_hour, tm.tm_min);
    int h = tm.tm_hour % 12;
    if (h == 0) h = 12;
    return Fmt("%d:%02d%c", h, tm.tm_min, tm.tm_hour < 12 ? 'A' : 'P');
}

std::string TimeOfDay(int64_t t) {
    std::tm tm = LocalTm(t);
    return Fmt("%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec);
}

std::string DateTimeText(int64_t t) {
    std::tm tm = LocalTm(t);
    char b[48];
    strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%S", &tm);
    return b;
}

std::string AgoText(int64_t s) {
    if (s < 0) s = 0;
    if (s < 60) return Fmt("%llds", (long long)s);
    if (s < 3600) return Fmt("%lldm", (long long)(s / 60));
    if (s < 86400) return Fmt("%lldh", (long long)(s / 3600));
    return Fmt("%lldd", (long long)(s / 86400));
}

std::string HumanBytes(uint64_t b) {
    if (b < 1024) return Fmt("%lluB", (unsigned long long)b);
    if (b < 1024ull * 1024) return Fmt("%.1fK", b / 1024.0);
    if (b < 1024ull * 1024 * 1024) return Fmt("%.1fM", b / (1024.0 * 1024));
    return Fmt("%.2fG", b / (1024.0 * 1024 * 1024));
}

std::string ReadFileText(const fs::path& p, size_t maxBytes, bool* truncated) {
    if (truncated) *truncated = false;
    std::ifstream f(p, std::ios::binary);
    if (!f) return {};
    std::string data;
    data.resize(maxBytes);
    f.read(data.data(), (std::streamsize)maxBytes);
    data.resize((size_t)f.gcount());
    if (truncated && f.peek() != EOF) *truncated = true;
    // Strip a UTF-8 BOM, decode UTF-16LE files (PowerShell's default for Out-File).
    if (data.size() >= 3 && (uint8_t)data[0] == 0xEF && (uint8_t)data[1] == 0xBB && (uint8_t)data[2] == 0xBF)
        data.erase(0, 3);
    else if (data.size() >= 2 && (uint8_t)data[0] == 0xFF && (uint8_t)data[1] == 0xFE) {
        std::wstring w((data.size() - 2) / 2, L'\0');
        memcpy(w.data(), data.data() + 2, w.size() * 2);
        data = Narrow(w);
    }
    return data;
}

bool WriteFileText(const fs::path& p, const std::string& text) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    fs::path tmp = p;
    tmp += L".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(text.data(), (std::streamsize)text.size());
        if (!f) return false;
    }
    if (!MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

bool AppendFileText(const fs::path& p, const std::string& text) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::app);
    if (!f) return false;
    f.write(text.data(), (std::streamsize)text.size());
    return (bool)f;
}

static std::atomic<bool> gShellBlocked{false};

bool CopyToClipboard(HWND owner, const std::string& utf8) {
    if (gShellBlocked) return true; // --uitest never touches the user's clipboard
    std::wstring w = Widen(utf8);
    if (!OpenClipboard(owner)) return false;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    bool ok = false;
    if (h) {
        void* dst = GlobalLock(h);
        memcpy(dst, w.c_str(), (w.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(h);
        ok = SetClipboardData(CF_UNICODETEXT, h) != nullptr;
        if (!ok) GlobalFree(h);
    }
    CloseClipboard();
    return ok;
}

void SetShellOpenBlocked(bool blocked) { gShellBlocked = blocked; }

bool ShellOpen(const std::string& target, const std::string& params, int show) {
    if (gShellBlocked) return true;
    std::wstring t = Widen(target), pr = Widen(params);
    HINSTANCE r = ShellExecuteW(nullptr, L"open", t.c_str(), pr.empty() ? nullptr : pr.c_str(), nullptr, show);
    return (INT_PTR)r > 32;
}

bool ShowInExplorer(const fs::path& p) {
    if (gShellBlocked) return true;
    std::error_code ec;
    if (fs::is_directory(p, ec)) return ShellOpen(PathToUtf8(p));
    std::wstring args = L"/select,\"" + p.wstring() + L"\"";
    HINSTANCE r = ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    return (INT_PTR)r > 32;
}

bool IsElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{};
    DWORD len = 0;
    bool r = GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &len) && el.TokenIsElevated;
    CloseHandle(tok);
    return r;
}

std::string WinErrorText(DWORD err) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    std::string s = msg ? Trim(Narrow(msg)) : Fmt("error %lu", (unsigned long)err);
    if (msg) LocalFree(msg);
    return s;
}

} // namespace wp
