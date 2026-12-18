// --demo: made-up access points and network traffic, so every screen can be shown
// (the README pictures, or a try-out on a PC without Wi-Fi) without anyone's real
// network names, addresses or location. No Windows calls: test_core checks the
// packets parse like real ones.
#pragma once
#include "recon_types.h"
#include <cstdint>
#include <vector>

namespace wp {

// The access points one demo "scan" finds. scanNo counts from 1; one guest network
// shows up from the third scan on, so NEW / OPEN NETWORK alerts can be seen, and an
// open "evil twin" of HOME-NETWORK from the sixth, for WIDS (WidsSampleTrusted() trusts
// the real HOME-NETWORK addresses).
std::vector<ApInfo> DemoAps(int scanNo, int64_t now);

// Packet number n of the demo capture: an Ethernet frame (DLT 1) of a made-up PC's
// own traffic - ARP, DNS questions and answers, TCP, QUIC, pings and IPv6 mDNS.
// Every address is made up (192.168.1.x, documentation ranges, example names).
std::vector<uint8_t> DemoPacket(uint64_t n);

} // namespace wp
