// EXPANSION: modular RF / hardware add-ons for WinPager.
//
// WinPager is a Windows PC program, not a pocket multi-tool, so it has no built-in
// Sub-GHz, RFID/NFC, IR or GPIO radios. What a PC CAN be is the receive-and-analyze
// bench for all of them: plug in a USB SDR, an NFC reader, an IR transceiver or a dev
// board and WinPager recognises it, says what it is and what it can do, and hands off
// to the established tool for that radio. It listens and makes sense of what it hears,
// the same job it already does for Wi-Fi.
//
// Passive-first, like the rest of WinPager: this module detects hardware and drives the
// receive / capture / decode / identify side. Transmitting - replaying a captured signal
// to work someone's device, cloning and emulating an access card, injecting keystrokes -
// is left to the specialist tools you run yourself; WinPager points you at them.
//
// This file is portable (no Windows APIs): the catalog and the USB match are tested in
// test_core. The enumeration of what is actually plugged in lives in expansion_win.cpp.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace wp {

enum class ExpCat {
    SubGhz,   // Sub-GHz SDR: garage/doorbell/weather/TPMS/IoT telemetry
    NfcRfid,  // 125 kHz / 13.56 MHz tags and access cards
    Infrared, // TV / A-C / projector remotes
    DevBoard, // microcontrollers and dev boards (Flipper, ESP32, Pico, Arduino)
    Debug,    // GPIO / JTAG / SWD / logic analysers
    OneWire,  // iButton / 1-Wire contact keys
    Bluetooth // BLE scanners and sniffers
};
const char* ExpCatName(ExpCat c);  // "SUB-GHZ SDR", "RFID / NFC", ...
const char* ExpCatWhat(ExpCat c);  // one line: what the pocket tool does here
const char* ExpCatCan(ExpCat c);   // one line: what WinPager + this hardware can do (receive/analyse)
const char* ExpCatTx(ExpCat c);    // one line: the transmit side, left to your own tools (may be "")

// One kind of add-on WinPager knows by its USB identity.
struct ExpDevice {
    uint16_t vid;
    uint16_t pid;       // with anyPid, matches every product of this vendor
    bool anyPid;
    const char* vendor;
    const char* product;
    ExpCat cat;
    const char* can;    // what WinPager does with it (receive / read / decode / identify)
    const char* tools;  // the outside programs that pair with it
};

const std::vector<ExpDevice>& ExpCatalog();
// The best catalog match for a USB (vendor, product) id: an exact pair first, then a
// vendor-family entry (anyPid), else nullptr.
const ExpDevice* MatchUsbDevice(uint16_t vid, uint16_t pid);

// An outside program WinPager can hand off to, with where to get it.
struct ExpTool {
    const char* name;   // the key used in ExpDevice.tools
    const char* exe;    // what to look for on PATH, "" if it is a GUI with no console name
    const char* desc;
    const char* url;
};
const std::vector<ExpTool>& ExpTools();
const ExpTool* FindTool(const std::string& name);
std::vector<const ExpTool*> ToolsFor(const ExpDevice& d); // the tools named in d.tools, resolved

// A device that is plugged in right now (filled by expansion_win.cpp).
struct ExpFound {
    uint16_t vid = 0, pid = 0;
    std::string idText;   // "0bda:2838"
    std::string name;     // Windows' friendly name, or the catalog product
    std::string comPort;  // "COM5" for a serial board, else empty
    const ExpDevice* known = nullptr;
    ExpCat cat = ExpCat::DevBoard;
};
// Present USB devices that the catalog knows (Windows only; defined in expansion_win.cpp).
// The portable Linux sensor never calls it.
std::vector<ExpFound> ExpScanHardware();

// Launch an outside program by its ExpTool name. ok=false with why when it is not on PATH
// (why then holds the download URL). args are passed through. Windows only.
bool ExpLaunchTool(const std::string& toolName, const std::string& args, std::string& why);

} // namespace wp
