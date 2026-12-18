// The CAPTURE > LINUX VM guide. One table feeds the pager tab, the Notepad copy
// and the unit tests. Checked against: airodump-ng's man page (its --band takes
// only a/b/g, so 6 GHz hops with iw in MHz), 6 GHz MHz = 5950 + 5 x channel,
// mt7921u in Linux 5.18 and mt7925u in Linux 6.7, VirtualBox 7 moving USB 3.0
// (xHCI) into the base package.
#include "vm_guide.h"
#include "common.h"
#include <map>

namespace wp {
namespace {

struct Item {
    char kind;
    const char* text;
    const char* label;
};

const Item kGuide[] = {
    {'H', "MONITOR MODE WITH A USB ADAPTER + LINUX VM", ""},
    {'T', "Windows can't put most Wi-Fi cards in monitor mode. A USB Wi-Fi adapter passed through to a Linux "
          "virtual machine can, on 2.4, 5 and 6 GHz, and Wireshark in the VM records what it hears. "
          "Everything here only listens.", ""},
    {'W', "Authorized Testing Only: Keep custom payloads and packet capture restricted to networks and devices "
          "you own or have explicit authorization to test.", ""},
    {'P', "Press A on a command to copy it, then paste it into the Linux terminal with Ctrl+Shift+V.", ""},
    {' ', "", ""},

    {'H', "1. WHAT YOU NEED", ""},
    {'T', "- A USB Wi-Fi adapter whose Linux driver does monitor mode. For 6 GHz:", ""},
    {'T', "- Wi-Fi 6E: MediaTek MT7921AU chip, driver mt7921u, Linux 5.18 or newer (e.g. ALFA AWUS036AXML).", ""},
    {'T', "- Wi-Fi 7: MediaTek MT7925U chip, driver mt7925u, Linux 6.7 or newer (e.g. NETGEAR A9000).", ""},
    {'T', "- VirtualBox 7 or newer (free; USB 3.0 is built in - 6.1 and older need the Extension Pack), or "
          "VMware Workstation Pro (free for personal use). Hyper-V can't pass a USB adapter through.", ""},
    {'T', "- Kali Linux or Ubuntu 24.04 or newer in the VM. Ubuntu also needs:", ""},
    {'C', "sudo apt update && sudo apt install aircrack-ng wireshark", "Ubuntu"},
    {'T', "- A USB 3.0 port (blue, or marked SS) for the adapter.", ""},
    {' ', "", ""},

    {'H', "2. GIVE THE ADAPTER TO THE VM", ""},
    {'T', "With the VM shut down: VM Settings > USB > USB 3.0 (xHCI) controller. Start the VM, then attach the "
          "adapter:", ""},
    {'T', "- VirtualBox: Devices > USB > your adapter (MediaTek, NETGEAR, ALFA...).", ""},
    {'T', "- VMware: VM > Removable Devices > your adapter > Connect (Disconnect from Host).", ""},
    {'T', "Windows can't use the adapter while the VM has it. Check Linux sees it:", ""},
    {'C', "lsusb", "adapter listed?"},
    {'C', "iw dev", "wireless interface?"},
    {' ', "", ""},

    {'H', "3. UNLOCK 6 GHZ", ""},
    {'T', "Linux keeps 6 GHz channels off until a country that allows them is set. Use your own two-letter "
          "country code (US shown):", ""},
    {'C', "sudo iw reg set US", ""},
    {'T', "List the 6 GHz channels (5955-7115 MHz). None should say (disabled):", ""},
    {'C', "iw list | grep -E '\\* (59[5-9]|6[0-9][0-9]|70[0-9]|71[01])[0-9]'", ""},
    {' ', "", ""},

    {'H', "4. MONITOR MODE", ""},
    {'T', "Find the interface name. The commands here use wlan0 - change it if yours differs:", ""},
    {'C', "iw dev", ""},
    {'T', "Stop the services that switch the adapter back. This also cuts the VM's own network until step 9:", ""},
    {'C', "sudo airmon-ng check kill", ""},
    {'C', "sudo ip link set wlan0 down", ""},
    {'C', "sudo iw dev wlan0 set monitor control", ""},
    {'C', "sudo ip link set wlan0 up", ""},
    {'T', "Check that it says type monitor:", ""},
    {'C', "iw dev wlan0 info", ""},
    {'T', "If Wireshark later shows no frames, try plain monitor mode instead:", ""},
    {'C', "sudo ip link set wlan0 down && sudo iw dev wlan0 set type monitor && sudo ip link set wlan0 up", ""},
    {' ', "", ""},

    {'H', "5. TUNE A CHANNEL (IN MHZ)", ""},
    {'T', "6 GHz channel numbers repeat the 2.4 and 5 GHz ones, so set frequencies in MHz. "
          "For 6 GHz, MHz = 5950 + 5 x channel.", ""},
    {'C', "sudo iw dev wlan0 set freq 2437", "2.4 GHz ch 6"},
    {'C', "sudo iw dev wlan0 set freq 5180", "5 GHz ch 36"},
    {'C', "sudo iw dev wlan0 set freq 6135", "6 GHz ch 37"},
    {'T', "Most 6 GHz access points use a Preferred Scanning Channel (PSC) as their main channel: 5, 21, 37 "
          "... 229, one every 80 MHz.", ""},
    {' ', "", ""},

    {'H', "6. CAPTURE IN WIRESHARK", ""},
    {'C', "sudo wireshark", ""},
    {'T', "Double-click wlan0. Wireshark stays on one channel. To sweep channels, run ONE of these hoppers in a "
          "second terminal (Ctrl+C stops it):", ""},
    {'C', "sudo airodump-ng --band abg wlan0", "2.4 + 5 GHz"},
    {'T', "airodump-ng has no 6 GHz band letter, so these loops hop with iw:", ""},
    {'C', "sudo bash -c 'while :; do for f in 5975 6055 6135 6215 6295 6375 6455 6535 6615 6695 6775 6855 6935 "
          "7015 7095; do iw dev wlan0 set freq $f; sleep 0.25; done; done'", "6 GHz PSCs"},
    {'C', "sudo bash -c 'while :; do for f in 2412 2437 2462 5180 5200 5220 5240 5745 5765 5785 5805 5825 5975 "
          "6055 6135 6215 6295 6375 6455 6535 6615 6695 6775 6855 6935 7015 7095; do iw dev wlan0 set freq $f; "
          "sleep 0.25; done; done'", "all 3 bands"},
    {'T', "The last one covers 2.4 GHz channels 1, 6 and 11, 5 GHz 36-48 and 149-165, and the 6 GHz PSCs.", ""},
    {' ', "", ""},

    {'H', "7. WIRESHARK FILTERS", ""},
    {'T', "Paste one into the display filter bar and press Enter. Combine them with && (and) or || (or).", ""},
    {'C', "wlan.fc.type_subtype == 0x08", "beacons"},
    {'C', "wlan.fc.type_subtype == 0x04", "probe requests"},
    {'C', "eapol", "WPA2 handshake"},
    {'C', "wlan.fixed.auth.alg == 3 || eapol", "WPA3 (SAE) handshake"},
    {'C', "wlan.fc.type_subtype == 0x0c || wlan.fc.type_subtype == 0x0a", "deauth / disassoc"},
    {'C', "wlan.addr == aa:bb:cc:dd:ee:ff", "one device (its MAC)"},
    {'C', "wlan_radio.frequency >= 5925", "6 GHz only"},
    {'C', "(wlan.fixed.auth.alg == 3 || eapol) && wlan_radio.frequency >= 5925", "WPA3 on 6 GHz"},
    {' ', "", ""},

    {'H', "8. TROUBLESHOOTING", ""},
    {'T', "iw dev shows nothing - check the USB side first:", ""},
    {'C', "lsusb", ""},
    {'T', "- Adapter not listed: Windows still has it. Attach it from the VM's USB menu (step 2). If VirtualBox "
          "says the device is busy: unplug it, add a USB Device Filter for it (VM Settings > USB > +), start "
          "the VM, then plug it back in.", ""},
    {'T', "- Listed, but no wlan interface: look for driver or firmware errors:", ""},
    {'C', "sudo dmesg | grep -iE 'mt79|usb|firmware|wlan'", ""},
    {'T', "- Missing firmware: install it, then restart the VM.", ""},
    {'C', "sudo apt update && sudo apt install firmware-misc-nonfree", "Kali / Debian"},
    {'C', "sudo apt update && sudo apt install linux-firmware", "Ubuntu"},
    {'T', "- Kernel too old (MT7921AU needs 5.18+, MT7925U needs 6.7+):", ""},
    {'C', "uname -r", ""},
    {'T', "- Use the USB 3.0 (xHCI) controller: Wi-Fi 6E/7 adapters often fail on USB 2.0.", ""},
    {'T', "- Still no 6 GHz channels after iw reg set: update the VM (newer kernel and wireless-regdb) and check "
          "that the adapter is a 6 GHz one.", ""},
    {' ', "", ""},

    {'H', "9. WHEN YOU'RE DONE", ""},
    {'T', "Save the capture in Wireshark (File > Save As) and copy it to Windows through a VirtualBox or VMware "
          "shared folder. Wireshark for Windows opens it.", ""},
    {'T', "Put the adapter back to normal and restore the VM's network:", ""},
    {'C', "sudo ip link set wlan0 down && sudo iw dev wlan0 set type managed && sudo ip link set wlan0 up", ""},
    {'C', "sudo systemctl start NetworkManager", ""},
    {'T', "Detach the adapter in the VM's USB menu to give it back to Windows.", ""},
};

} // namespace

const std::vector<std::string>& VmGuideCommands() {
    static const std::vector<std::string> cmds = [] {
        std::vector<std::string> v;
        for (const Item& it : kGuide)
            if (it.kind == 'C') v.push_back(it.text);
        return v;
    }();
    return cmds;
}

const std::vector<VmGuideRow>& VmGuideRows(size_t width) {
    static std::map<size_t, std::vector<VmGuideRow>> cache;
    auto found = cache.find(width);
    if (found != cache.end()) return found->second;
    std::vector<VmGuideRow> rows;
    int cmd = 0;
    for (const Item& it : kGuide) {
        if (it.kind == ' ') {
            rows.push_back({' ', "", "", -1});
            continue;
        }
        if (it.kind != 'C') { // 'P' = pager-only text, shown like 'T'
            char kind = it.kind == 'P' ? 'T' : it.kind;
            for (const std::string& piece : WrapText(it.text, width)) rows.push_back({kind, piece, "", -1});
            continue;
        }
        std::string label = it.label;
        std::vector<std::string> pieces = WrapText(it.text, width - 2);
        bool sameLine = !label.empty() && pieces.size() == 1 && pieces[0].size() + 2 + 2 + label.size() <= width;
        if (!label.empty() && !sameLine) rows.push_back({'L', label + ":", "", cmd});
        for (size_t i = 0; i < pieces.size(); i++)
            rows.push_back({'C', (i == 0 ? "$ " : "  ") + pieces[i], i == 0 && sameLine ? label : "", cmd});
        cmd++;
    }
    return cache.emplace(width, std::move(rows)).first->second;
}

std::string VmGuideText() {
    std::string out = "WINPAGER - MONITOR MODE WITH A USB ADAPTER + LINUX VM\r\n"
                      "(the same guide as CAPTURE > LINUX VM in WinPager)\r\n";
    for (const Item& it : kGuide) {
        if (it.kind == ' ' || it.kind == 'P') continue;
        if (it.kind == 'H') {
            if (std::string(it.text) == kGuide[0].text) continue;
            out += "\r\n" + std::string(it.text) + "\r\n" + std::string(std::string(it.text).size(), '-') + "\r\n";
            continue;
        }
        if (it.kind == 'C') {
            if (*it.label) out += "  " + std::string(it.label) + ":\r\n";
            out += "    " + std::string(it.text) + "\r\n";
            continue;
        }
        for (const std::string& piece : WrapText(it.text, 78)) out += piece + "\r\n";
    }
    return out;
}

} // namespace wp
