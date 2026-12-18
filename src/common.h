// WinPager - shared helpers. Every source file includes this first so the
// Windows headers always come in the right order (winsock2 before windows).
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <cstdarg>
#include <string>
#include <vector>
#include <filesystem>

namespace wp {
namespace fs = std::filesystem;

constexpr const char* kAppName = "WinPager";
constexpr const char* kAppVersion = "1.3";

std::wstring Widen(const std::string& utf8);
std::string Narrow(const std::wstring& wide);
std::string FromCodePage(const std::string& bytes, UINT codePage); // to UTF-8
std::string PathToUtf8(const fs::path& p);
fs::path Utf8ToPath(const std::string& s);

std::string Trim(const std::string& s);
std::string ToLower(std::string s);
std::string ToUpper(std::string s);
bool StartsWith(const std::string& s, const std::string& prefix);
bool EndsWithI(const std::string& s, const std::string& suffix);
std::string Fmt(const char* fmt, ...);
std::vector<std::string> Split(const std::string& s, char sep);
std::vector<std::string> WrapText(const std::string& text, size_t width); // hard wrap, keeps empty lines
std::string Fit(const std::string& s, size_t width);                        // cut with '~'
std::string PadRight(const std::string& s, size_t width);

std::string MacToString(const uint8_t* mac);
bool ParseMac(const std::string& s, uint8_t out[6]);
std::string SanitizeText(const uint8_t* p, size_t n); // any bytes -> printable UTF-8

const fs::path& AppDir();                 // folder of WinPager.exe
fs::path AppPath(const std::string& rel); // AppDir() / rel
std::string RelToApp(const fs::path& p);  // "loot\captures\x.pcap" style

int64_t UnixNow();
uint64_t TickMs();
std::string NowStamp();                 // 20261217_135900
std::string ClockText(bool h24);        // 13:59 or 1:59P
std::string TimeOfDay(int64_t unixTime);// 13:59:02
std::string DateTimeText(int64_t unixTime);
std::string AgoText(int64_t seconds);   // 4s, 3m, 2h
std::string HumanBytes(uint64_t bytes);

std::string ReadFileText(const fs::path& p, size_t maxBytes, bool* truncated = nullptr);
bool WriteFileText(const fs::path& p, const std::string& text); // atomic replace
bool AppendFileText(const fs::path& p, const std::string& text);

bool CopyToClipboard(HWND owner, const std::string& utf8);
bool ShellOpen(const std::string& target, const std::string& params = "", int show = SW_SHOWNORMAL);
// --uitest: ShellOpen/ShowInExplorer only pretend (nothing opens outside WinPager).
void SetShellOpenBlocked(bool blocked);
bool ShowInExplorer(const fs::path& p);
bool IsElevated();
std::string WinErrorText(DWORD err);
}
