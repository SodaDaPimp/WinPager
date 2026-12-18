# WinPager

### A pager-style Wi-Fi toolkit for Windows. **Created by SodaDaPimp**

WinPager puts a little handheld "pager" on your Windows desktop. It has a glowing LCD, a D-pad, A/B buttons, LEDs and a buzzer. You use it to see the Wi-Fi around you, watch an access point's signal live, capture packets, run Lua payloads and keep everything you find in a loot folder.

**Version 1.3** · Windows 10 / 11 (64-bit) · one portable .exe, nothing to install · **Created by SodaDaPimp** · Copyright 2026

> **Authorized Testing Only:** Keep custom payloads and packet capture restricted to networks and devices you own or have explicit authorization to test.

WinPager **only listens**. It scans, captures and logs. It never attacks, jams or pretends to be a network: there is no deauth and no rogue access point.
WinPager is **not made by or affiliated with Hak5**.

![WinPager dashboard](pictures/01_dashboard.png)

---

## Download

**[Download WinPager 1.3 from Releases](https://github.com/SodaDaPimp/WinPager/releases/latest)**. Get **`WinPager 1.3 - Public Release.zip`**: it is the ready-to-run program with no source code. The same zip is also at the top of this repository.

1. Right-click the zip and choose **Extract All**. Open the **WinPager 1.3** folder and keep everything in it together.
2. Double-click **WinPager.exe**.
   The exe is not code-signed, so Windows may say *"Windows protected your PC"*. Click **More info**, then **Run anyway**.
3. Turn on **Wi-Fi** and **Location** in Windows. Windows 11 only shows nearby networks to programs when *Settings > Privacy & security > Location* has **Location services** and **Let desktop apps access your location** both on.
4. Open **RECON** on the pager to see the networks around you.
5. Optional: install **[Npcap](https://npcap.com)** (free) for **CAPTURE**. While installing it, tick *"Support raw 802.11 traffic (and monitor mode)"*.

Everything about every screen and button is in **[HOW TO USE WINPAGER.txt](HOW%20TO%20USE%20WINPAGER.txt)**, which is also inside the zip.

---

## What it does

| | |
|:---:|:---:|
| ![Recon](pictures/02_recon.png) | ![Access point](pictures/03_access_point.png) |
| **RECON**: every nearby access point, with its signal, channel, security (including the key type, such as PSK+SAE), vendor, band (2.4 / 5 / 6 GHz) and Wi-Fi generation. Save a scan as CSV or JSON. | **ACCESS POINT**: everything about one network, with a live signal graph that rescans every second while it is open. |
| ![Signal](pictures/04_signal.png) | ![Channels](pictures/05_channels.png) |
| **SIGNAL**: a big live graph with now / min / max / average. Walk around to find where an AP is. | **CHANNELS**: how crowded each channel is, and the best 2.4 GHz channel. |
| ![Open network alert](pictures/06_open_network_alert.png) | ![Alerts](pictures/15_alerts.png) |
| **ALERTS** for new networks, open networks and networks on your watchlist. With CAPTURE you also get alerts for probing phones, WPA handshakes and deauth floods. | Every alert is listed and logged. Alert payloads can run by themselves when an alert fires. |
| ![Payloads](pictures/07_payloads.png) | ![Snake](pictures/08_snake.png) |
| **PAYLOADS**: Lua, PowerShell and batch scripts, with 21 samples included. | Payloads can draw their own screen and read the buttons. Snake is one of the samples. |
| ![Recon payload](pictures/09_recon_payload.png) | ![Loot](pictures/14_loot.png) |
| **RECON payloads** run against one access point you pick (TARGET_SSID, TARGET_BSSID ...). | **LOOT**: scans, payload reports, alert logs and .pcap captures, all browsable on the pager. |
| ![Capture setup](pictures/10_capture_setup.png) | ![Capture live](pictures/11_capture_live.png) |
| **CAPTURE** (with Npcap): pick an adapter. WinPager asks the driver whether it can do monitor mode before you start. | Live counters: packets, bytes, ARP, IPv4/IPv6, TCP, UDP, DNS, ICMP, the rate, and the .pcap file in loot. |
| ![Frames](pictures/12_capture_frames.png) | ![Linux VM](pictures/13_linux_vm.png) |
| **FRAMES**: beacons, probes, deauths and EAPOL in monitor mode, or ARP, DNS questions and new connections in normal mode. | **LINUX VM**: a step-by-step guide to 2.4 / 5 / 6 GHz monitor mode with a USB adapter passed through to a Linux VM. A on any command copies it. |
| ![Settings](pictures/16_settings.png) | ![Lock](pictures/17_lock.png) |
| **SETTINGS**: themes, screen size, brightness, scanlines, sound, scan interval, alerts, tray, hotkey. | **PIN LOCK**: a 4-digit PIN that is asked at start and after LOCK. |
| ![Amber theme](pictures/19_theme_amber.png) | ![Cyan theme](pictures/20_theme_cyan.png) |
| **Amber Phosphor** theme | **Cyberpunk Cyan** theme |

![Power menu](pictures/18_power_menu.png)

*Tap POWER twice for SCREEN OFF, LOCK, LOCK BUTTONS, STATS FOR NERDS and SHUT DOWN.*

> **About these pictures:** they were taken with `WinPager.exe --demo`, which fills every screen with made-up networks, adapters and traffic. They show no real Wi-Fi names, addresses or locations.

---

## Buttons

| Pager button | Keyboard / mouse |
|---|---|
| D-pad | Arrow keys, mouse wheel, or click the D-pad |
| **A** (green), OK | A, Enter or Space |
| **B** (red), back | B, Esc or Backspace |
| POWER | P: tap for screen off/on, tap twice for the power menu |
| Save / rescan | C = save CSV, J = save JSON, R = rescan (on RECON and on an access point) |
| Payloads | R = reload the lists, E = open the payload in an editor (never runs it) |
| Show / hide | **Ctrl+Shift+P** from any program |
| Mouse | Click a row to select it, click again to open. Drag the case to move the pager. |
| Xbox controller | D-pad, A, B, START = power |

`_` hides the pager to the tray (or the taskbar, your choice). While it is hidden, alerts show as Windows notifications.

---

## CAPTURE and monitor mode

CAPTURE records packets to a `.pcap` file (open it in Wireshark) and decodes them live. It needs the free **Npcap** driver.

* **Monitor mode** lets you see other devices' Wi-Fi frames: beacons, probe requests, handshakes. It only works if your Wi-Fi adapter's **driver** supports it, and many built-in laptop and desktop cards don't. WinPager asks the driver and shows **MONITOR MODE: NOT SUPPORTED** instead of failing. To check a card yourself, run `netsh wlan show wirelesscapabilities` and look for *Network monitor mode: Supported*.
* **Without monitor mode**, CAPTURE records this PC's own traffic: ARP, DNS and new connections. Pick the adapter you are online with (often Ethernet).
* **No monitor mode on your card?** The **LINUX VM** tab walks you through passing a USB Wi-Fi adapter (for example a MediaTek MT7921AU or MT7925U) to a Linux virtual machine in VirtualBox 7+ or VMware, and capturing on 2.4, 5 and 6 GHz with Wireshark there. It covers the regulatory domain, monitor mode, channels in MHz, channel hopping, Wireshark filters and troubleshooting.

---

## WIDS — wireless intrusion detection

**ALERTS ▸ WIDS** is a passive Wireless Intrusion Detection System. It **only listens** — it never deauthenticates anyone and never stands up a fake access point. It watches RECON's scans all the time, and (in monitor mode) CAPTURE's 802.11 frames, and raises findings:

* **Rogue AP** — one of your trusted network names broadcast from an address that isn't yours (an evil twin).
* **Deauth / disassoc flood** — a burst of deauth frames, the classic kick-off attack.
* **Spoofed-signal AP** — an AP whose signal strength jumps in a way a real one's wouldn't.
* **Weak AP** — OPEN, WEP or WPA1 access points nearby.
* **Unknown AP** (strict mode) — any access point not on your trusted list.
* **Wrong channel / band** — a trusted AP showing up on a frequency it shouldn't.
* **PMF audit** — 802.11w Protected Management Frames missing, off or optional on your own networks.
* **Probe leak** — a device nearby calling out for your network by name.

**ALERTS ▸ TRUSTED** is your list of networks (a trusted name from any other address is a rogue AP). **ALERTS ▸ PCAP** checks a saved `.pcap`/`.pcapng` against every rule, or runs a built-in sample of made-up attacks. Findings are written one JSON line at a time to `loot\wids\wids.json`, ready for a SIEM — the **[tools/wids](tools/wids)** folder has Wazuh rules, an optional webhook, and a matching Linux sensor that runs the same engine over libpcap. Tune everything in **SETTINGS ▸ WIDS**.

## EXPANSION — modular RF and hardware

A pocket multi-tool packs a Sub-GHz radio, RFID/NFC, IR, GPIO and more into one device. WinPager is a PC, so instead it becomes the **receive-and-analyse bench** for the same radios once you plug in the hardware over USB. **CAPTURE ▸ EXPANSION** detects what's connected and lists every module it knows:

* **Sub-GHz SDR** — RTL-SDR, HackRF, Airspy, LimeSDR → rtl_433, gqrx, SDR#, Universal Radio Hacker
* **RFID / NFC** — ACR122U, PN532, Proxmark3 → libnfc, the Proxmark client
* **Infrared** — USB IR transceivers → WinLIRC
* **Dev boards** — Flipper Zero, ESP32, Raspberry Pi Pico, Arduino → esptool, picotool, a serial terminal
* **GPIO / JTAG** — FT2232, J-Link, Saleae-style logic analysers → OpenOCD, sigrok
* **Bluetooth** — Ubertooth and BT adapters

Press **A** on a module to launch the tool that pairs with it, or get a link to download it. Like the rest of WinPager, EXPANSION only drives the **receive / read / decode / identify** side — transmitting a captured signal, cloning a card or injecting keystrokes is left to those specialist tools, run by you.

---

## Payloads

Put scripts in the `payloads` folder next to WinPager.exe, then press **R** on PAYLOADS:

| Folder | Runs |
|---|---|
| `payloads\user\<category>\` | from PAYLOADS > USER |
| `payloads\recon\` | against one access point (TARGET_SSID, TARGET_BSSID, TARGET_CHANNEL ...) |
| `payloads\alerts\` | by themselves when an alert fires (ALERT_EVENT, ALERT_DETAIL ...) |

* **.lua** runs inside WinPager with the `pager.*` functions: `scan`, `get_aps`, `get_frames`, `get_clients`, `alert`, `confirm`, `text_picker`, `pick`, `spinner`, `led`, `beep`, `ringtone`, `vibrate`, `draw`, `get_key`, `fill`, `ping`, `resolve`, `run`, `get_gps`, `save_loot` and more.
* **.ps1** and **.bat / .cmd** run hidden, and their output shows on the pager.
* 21 sample payloads are included: Open Network Finder, Channel Recommender, Site Survey to CSV, WiGLE Wardrive, LAN Neighbors, Network Thermometer, Target AP Profile, SignalFence, Snake, Noise Maker, Flashlight and more.
* **Hak5 Pager payloads:** drag a `payload.sh`, or a whole folder of them, onto **Convert Pager Payloads.bat**. `convert_payload.ps1` turns the bash/DuckyScript into WinPager Lua and compiles each result to check it. Lines that would transmit or change a network (deauth, rogue APs, PineAP and so on) are **not** converted. They stay in the file as comments.

The full `pager.*` reference is in [HOW TO USE WINPAGER.txt](HOW%20TO%20USE%20WINPAGER.txt), section 5.

---

## Command line

| Option | What it does |
|---|---|
| `--demo` | Made-up networks, adapters, packets and location, so you can try every screen without Wi-Fi. It runs beside your normal pager and never saves settings. |
| `--selftest` | Checks everything with no window and writes `selftest.txt` (exit code 0 means everything passed). |
| `--check-lua a.lua ...` | Compiles Lua payloads without running them. |
| `--uitest script.txt` | Presses buttons from a script in a hidden pager and saves a picture of every screen (see `tools\`). |
| `--instance NAME` | Runs a second, separate pager. |

---

## Building from source

The full source code is in this repository and in the release's source code zip.

* **Needs:** CMake, Ninja and a C++17 compiler. The easiest way to get all three is `winget install BrechtSanders.WinLibs.POSIX.UCRT`. Visual Studio 2022 with *Desktop development with C++* also works.
* **Build, test and copy to Desktop\WIN PAGER:** double-click `Build WinPager.bat`. Use `Build WinPager.bat msvc` for Visual Studio.
* **Public release zip:** `powershell -ExecutionPolicy Bypass -File .\package.ps1` builds, runs the unit tests, checks the payload converter and writes `dist\WinPager 1.3 - Public Release.zip`.
* **By hand:** `cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release`, then `ninja -C build`, then `build\test_core.exe`.

| Folder | What is in it |
|---|---|
| `src/` | WinPager: Dear ImGui + Direct3D 11 window, wlanapi scanning, Npcap capture (loaded at run time), 802.11 / Ethernet decoding, Lua payload runner, alerts, PIN lock, demo mode |
| `tests/` | `test_core`, which checks the parsers, the pcap writer, config, exports, the Linux VM guide and the demo data |
| `tools/` | The payload converter and the UI test scripts that take the pictures |
| `third_party/` | Dear ImGui 1.93.1 and Lua 5.4.9 (MIT, see [THIRD-PARTY NOTICES.txt](THIRD-PARTY%20NOTICES.txt)) |
| `assets/` | `oui.txt`, Wireshark's MAC vendor list |

The result is one self-contained `WinPager.exe`. It needs no Visual C++ runtime and no MinGW DLLs.

---

## Credits

**WinPager was created by [SodaDaPimp](https://github.com/SodaDaPimp).** Copyright 2026 SodaDaPimp.

* Styled after a handheld Wi-Fi pager. Not made by or affiliated with Hak5; "WiFi Pineapple" is Hak5's trademark.
* Built with [Dear ImGui](https://github.com/ocornut/imgui) and [Lua](https://www.lua.org) (MIT licences), the [Wireshark](https://www.wireshark.org) vendor list, and [Npcap](https://npcap.com) for capture, which you install yourself.

> **Authorized Testing Only:** Keep custom payloads and packet capture restricted to networks and devices you own or have explicit authorization to test.
