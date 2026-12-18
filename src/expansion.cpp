// EXPANSION catalog and USB match (portable; see expansion.h).
#include "expansion.h"
#include <algorithm>

namespace wp {

const char* ExpCatName(ExpCat c) {
    switch (c) {
    case ExpCat::SubGhz: return "SUB-GHZ SDR";
    case ExpCat::NfcRfid: return "RFID / NFC";
    case ExpCat::Infrared: return "INFRARED";
    case ExpCat::DevBoard: return "DEV BOARDS";
    case ExpCat::Debug: return "GPIO / DEBUG";
    case ExpCat::OneWire: return "iBUTTON / 1-WIRE";
    case ExpCat::Bluetooth: return "BLUETOOTH";
    }
    return "?";
}

const char* ExpCatWhat(ExpCat c) {
    switch (c) {
    case ExpCat::SubGhz: return "Garage doors, doorbells, weather and TPMS sensors, IoT telemetry on 300-928 MHz.";
    case ExpCat::NfcRfid: return "125 kHz and 13.56 MHz tags: access cards, key fobs, hotel keys, transit passes.";
    case ExpCat::Infrared: return "Remote controls for TVs, air conditioners and projectors.";
    case ExpCat::DevBoard: return "Microcontrollers that run their own radios and scripts (Flipper, ESP32, Pico).";
    case ExpCat::Debug: return "18-pin-style GPIO: flash firmware, debug circuits, read a bus with a logic analyser.";
    case ExpCat::OneWire: return "1-Wire contact keys (iButton), common on apartment-building doors.";
    case ExpCat::Bluetooth: return "Bluetooth and BLE: find and read nearby devices and beacons.";
    }
    return "";
}

const char* ExpCatCan(ExpCat c) {
    switch (c) {
    case ExpCat::SubGhz: return "Receive and waterfall the band, decode sensor/telemetry frames, identify a protocol.";
    case ExpCat::NfcRfid: return "Read a tag's UID, type and sector layout; identify the card technology.";
    case ExpCat::Infrared: return "Learn an IR code off the air and name its protocol (NEC, RC5, SIRC...).";
    case ExpCat::DevBoard: return "Open the serial console, flash and read firmware, watch its output.";
    case ExpCat::Debug: return "Capture logic lines, talk SWD/JTAG, dump or program a flash chip.";
    case ExpCat::OneWire: return "Read a contact key's serial number and family code.";
    case ExpCat::Bluetooth: return "Scan for devices and beacons and read what they advertise.";
    }
    return "";
}

const char* ExpCatTx(ExpCat c) {
    switch (c) {
    case ExpCat::SubGhz: return "Transmitting a signal: your own SDR tool (URH, hackrf_transfer).";
    case ExpCat::NfcRfid: return "Writing or emulating a card: the Proxmark / libnfc client yourself.";
    case ExpCat::Infrared: return "Sending a learned code: WinLIRC's own send command.";
    case ExpCat::DevBoard: return "";
    case ExpCat::Debug: return "";
    case ExpCat::OneWire: return "";
    case ExpCat::Bluetooth: return "";
    }
    return "";
}

// Common real add-ons, by USB vendor:product. anyPid = a whole vendor family (serial boards
// ship many product ids). Capabilities are the receive / read / identify side.
const std::vector<ExpDevice>& ExpCatalog() {
    static const std::vector<ExpDevice> kCat = {
        // --- Sub-GHz / wideband SDR ---
        {0x0bda, 0x2838, false, "Realtek", "RTL-SDR (RTL2838)", ExpCat::SubGhz,
         "Receive 24-1766 MHz, waterfall, decode 433/868/915 MHz sensors.", "rtl_433|gqrx|sdrsharp|urh"},
        {0x0bda, 0x2832, false, "Realtek", "RTL-SDR (RTL2832U)", ExpCat::SubGhz,
         "Receive, waterfall, decode sensor and telemetry frames.", "rtl_433|gqrx|sdrsharp|urh"},
        {0x1d50, 0x6089, false, "Great Scott Gadgets", "HackRF One", ExpCat::SubGhz,
         "Receive 1 MHz-6 GHz, record IQ, analyse captured bursts.", "gqrx|sdrangel|urh|hackrf"},
        {0x1d50, 0x60a1, false, "Airspy", "Airspy R2 / Mini", ExpCat::SubGhz,
         "Wideband receive and spectrum survey.", "sdrsharp|gqrx|sdrangel"},
        {0x1d50, 0x6108, false, "Myriad-RF", "LimeSDR Mini", ExpCat::SubGhz,
         "Receive and record across the sub-GHz and 2.4 GHz bands.", "sdrangel|gqrx|urh"},
        {0x0403, 0x6014, false, "FTDI", "nooelec / FT232H SDR front end", ExpCat::SubGhz,
         "Receive front end for an SDR host program.", "gqrx|sdrsharp"},
        // --- RFID / NFC ---
        {0x072f, 0x2200, false, "ACS", "ACR122U NFC reader", ExpCat::NfcRfid,
         "Read 13.56 MHz tag UID, type and sectors; identify the card.", "libnfc|pcsc"},
        {0x072f, 0x90cc, false, "ACS", "ACR1252U NFC reader", ExpCat::NfcRfid,
         "Read NFC tag UID and NDEF; identify the card technology.", "libnfc|pcsc"},
        {0x04e6, 0x5591, false, "SCM", "SCL3711 NFC reader", ExpCat::NfcRfid,
         "Read 13.56 MHz tags and identify the technology.", "libnfc"},
        {0x9ac4, 0x4b8f, false, "Proxmark", "Proxmark3 RDV4", ExpCat::NfcRfid,
         "Read and research 125 kHz and 13.56 MHz cards.", "proxmark"},
        {0x2d2d, 0x504d, false, "Proxmark", "Proxmark3 (community)", ExpCat::NfcRfid,
         "Read and research LF and HF cards.", "proxmark"},
        // --- Infrared ---
        {0x20a0, 0x0006, false, "FLIRC", "FLIRC USB (IR receiver)", ExpCat::Infrared,
         "Learn an IR code and name its protocol.", "winlirc"},
        {0x1781, 0x0938, false, "IguanaWorks", "IguanaIR USB transceiver", ExpCat::Infrared,
         "Learn and decode IR codes off the air.", "winlirc|lirc"},
        // --- Microcontrollers / dev boards ---
        {0x0483, 0x5740, false, "STMicroelectronics", "Flipper Zero (serial)", ExpCat::DevBoard,
         "Open its serial CLI, read logs and saved captures.", "putty|flipper"},
        {0x2e8a, 0x000a, false, "Raspberry Pi", "Pico (serial)", ExpCat::DevBoard,
         "Serial console; flash via the BOOTSEL drive or picotool.", "putty|picotool"},
        {0x2e8a, 0x0003, false, "Raspberry Pi", "Pico (BOOTSEL)", ExpCat::DevBoard,
         "Firmware bootloader: drop a .uf2 or use picotool.", "picotool"},
        {0x2341, 0x0000, true, "Arduino", "Arduino board", ExpCat::DevBoard,
         "Serial console; flash sketches with avrdude / arduino-cli.", "arduino|avrdude|putty"},
        {0x10c4, 0xea60, false, "Silicon Labs", "CP2102 USB-serial (ESP32 etc.)", ExpCat::DevBoard,
         "Serial console for ESP32/ESP8266; flash with esptool.", "esptool|putty"},
        {0x1a86, 0x7523, false, "WCH", "CH340 USB-serial (ESP / clones)", ExpCat::DevBoard,
         "Serial console; flash with esptool / avrdude.", "esptool|avrdude|putty"},
        {0x303a, 0x0000, true, "Espressif", "ESP32-S/C (native USB)", ExpCat::DevBoard,
         "Serial console and JTAG; flash with esptool.", "esptool|putty"},
        // --- GPIO / JTAG / logic ---
        {0x0403, 0x6010, false, "FTDI", "FT2232H (JTAG / MPSSE)", ExpCat::Debug,
         "SWD/JTAG, SPI/I2C sniff, flash chip read.", "openocd|sigrok"},
        {0x0403, 0x6001, false, "FTDI", "FT232 (Bus Pirate / serial)", ExpCat::Debug,
         "Talk to a bus or a Bus Pirate over serial.", "sigrok|putty"},
        {0x1366, 0x0000, true, "SEGGER", "J-Link debug probe", ExpCat::Debug,
         "SWD/JTAG debug and flash programming.", "openocd"},
        {0x0925, 0x3881, false, "Saleae", "Logic analyser", ExpCat::Debug,
         "Capture logic lines and decode a protocol.", "sigrok"},
        // --- iButton / 1-Wire ---
        {0x04fa, 0x2490, false, "Maxim/Dallas", "DS9490 1-Wire (iButton)", ExpCat::OneWire,
         "Read a contact key's serial number and family code.", "onewire"},
        // --- Bluetooth ---
        {0x1d50, 0x6002, false, "Great Scott Gadgets", "Ubertooth One", ExpCat::Bluetooth,
         "Sniff BLE advertising and survey the 2.4 GHz band.", "ubertooth"},
        {0x0a12, 0x0001, false, "Cambridge Silicon Radio", "CSR Bluetooth dongle", ExpCat::Bluetooth,
         "Scan for Bluetooth devices and read what they advertise.", "btscan"},
    };
    return kCat;
}

const ExpDevice* MatchUsbDevice(uint16_t vid, uint16_t pid) {
    const ExpDevice* family = nullptr;
    for (const ExpDevice& d : ExpCatalog()) {
        if (d.vid != vid) continue;
        if (!d.anyPid && d.pid == pid) return &d; // exact wins
        if (d.anyPid && !family) family = &d;
    }
    return family;
}

const std::vector<ExpTool>& ExpTools() {
    static const std::vector<ExpTool> kTools = {
        {"rtl_433", "rtl_433", "Decode 433/868/915 MHz sensors and IoT telemetry", "https://github.com/merbanan/rtl_433"},
        {"gqrx", "gqrx", "Live SDR spectrum and demodulation", "https://gqrx.dk"},
        {"sdrsharp", "", "SDR# spectrum and demodulation", "https://airspy.com/download"},
        {"sdrangel", "sdrangel", "Multi-mode SDR receiver and analyser", "https://www.sdrangel.org"},
        {"urh", "urh", "Universal Radio Hacker: inspect and label captured signals", "https://github.com/jopohl/urh"},
        {"hackrf", "hackrf_transfer", "HackRF command-line receive/record", "https://github.com/greatscottgadgets/hackrf"},
        {"libnfc", "nfc-list", "Read NFC tag UID and type (nfc-list)", "https://github.com/nfc-tools/libnfc"},
        {"pcsc", "", "Windows smart-card (PC/SC) service for the reader", "https://learn.microsoft.com/windows/win32/secauthn/smart-card-service"},
        {"proxmark", "pm3", "Proxmark3 client for LF/HF card research", "https://github.com/RfidResearchGroup/proxmark3"},
        {"winlirc", "", "WinLIRC: learn and decode IR codes", "https://sourceforge.net/projects/winlirc"},
        {"lirc", "", "LIRC IR tools", "https://www.lirc.org"},
        {"esptool", "esptool", "Flash and read ESP32 / ESP8266 firmware", "https://github.com/espressif/esptool"},
        {"avrdude", "avrdude", "Flash and read AVR / Arduino firmware", "https://github.com/avrdudes/avrdude"},
        {"arduino", "arduino-cli", "arduino-cli: build and upload sketches", "https://arduino.github.io/arduino-cli"},
        {"picotool", "picotool", "Inspect and flash a Raspberry Pi Pico", "https://github.com/raspberrypi/picotool"},
        {"openocd", "openocd", "On-chip debug: SWD/JTAG and flash", "https://openocd.org"},
        {"sigrok", "sigrok-cli", "Logic capture and protocol decode (PulseView)", "https://sigrok.org"},
        {"putty", "putty", "PuTTY serial terminal", "https://www.putty.org"},
        {"flipper", "", "qFlipper desktop app", "https://flipperzero.one/update"},
        {"ubertooth", "ubertooth-scan", "Ubertooth BLE / 2.4 GHz tools", "https://github.com/greatscottgadgets/ubertooth"},
        {"onewire", "", "A 1-Wire reader program (OneWireViewer)", "https://www.analog.com/1-wire"},
        {"btscan", "", "Windows Bluetooth settings scan", ""},
    };
    return kTools;
}

const ExpTool* FindTool(const std::string& name) {
    for (const ExpTool& t : ExpTools())
        if (name == t.name) return &t;
    return nullptr;
}

std::vector<const ExpTool*> ToolsFor(const ExpDevice& d) {
    std::vector<const ExpTool*> out;
    std::string s = d.tools, one;
    size_t i = 0;
    while (i <= s.size()) {
        if (i == s.size() || s[i] == '|') {
            if (!one.empty()) {
                if (const ExpTool* t = FindTool(one)) out.push_back(t);
                one.clear();
            }
        } else {
            one.push_back(s[i]);
        }
        i++;
    }
    return out;
}

} // namespace wp
