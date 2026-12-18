// CAPTURE > LINUX VM: how to get monitor mode (2.4 / 5 / 6 GHz) with a USB Wi-Fi
// adapter passed through to a Linux virtual machine, for PCs whose own Wi-Fi card
// can't do monitor mode on Windows. Listening only.
#pragma once
#include <string>
#include <vector>

namespace wp {

struct VmGuideRow {
    char kind = 'T';   // 'H' heading, 'T' text, 'W' warning, 'L' label above a command, 'C' command, ' ' blank
    std::string text;  // what the row shows (one wrapped piece; commands start with "$ ")
    std::string label; // dim note to the right of a command row, or ""
    int cmd = -1;      // index into VmGuideCommands() for every row of a command, else -1
};

// The guide wrapped to `width` characters for the pager screen.
const std::vector<VmGuideRow>& VmGuideRows(size_t width);
// Every command exactly as it is copied to the clipboard.
const std::vector<std::string>& VmGuideCommands();
// The whole guide as a text file (CRLF line ends).
std::string VmGuideText();

} // namespace wp
