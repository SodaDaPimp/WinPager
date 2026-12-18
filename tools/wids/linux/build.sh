#!/bin/sh
# Build the WinPager WIDS Linux sensor. Needs: g++ (C++17), libpcap-dev.
#   Debian/Ubuntu:  sudo apt install g++ libpcap-dev
#   Fedora:         sudo dnf install gcc-c++ libpcap-devel
set -e
cd "$(dirname "$0")"
g++ -std=c++17 -O2 -Wall -Wextra -o winpager-wids \
    sensor_main.cpp ../../../src/wids.cpp ../../../src/wifi_parse.cpp \
    -lpcap
echo "built ./winpager-wids"
echo "try:  ./winpager-wids --selftest"
