WinPager WIDS - SIEM and Linux extras
=====================================

WinPager has a built-in Wireless Intrusion Detection System. It only LISTENS: it watches
Wi-Fi scans and (in monitor mode) 802.11 management frames, and raises findings such as a
rogue AP on your network's name, a deauth flood, a spoofed signal, a weak (OPEN/WEP/WPA1)
AP, an unknown AP in strict mode, a channel/band mismatch, and 802.11w PMF problems. It
never transmits, never deauths, never stands up a fake AP.

In WinPager itself:
  ALERTS > WIDS      the findings
  ALERTS > TRUSTED   your network list (a trusted name from any other address = ROGUE AP)
  ALERTS > PCAP      check a saved capture, or the built-in made-up-attacks sample
  SETTINGS > WIDS    turn parts on/off, flood thresholds, logging, channel hop
WinPager writes one JSON finding per line to  loot\wids\wids.json .

This folder adds two things on top of that:

1. wazuh\  - send findings to a Wazuh SIEM
   - winpager_wids_rules.xml  rules 100500-100509 (one per finding type)
   - ossec-localfile.xml      the <localfile> block that tails wids.json / the Linux log
   - ..\wids-webhook.py       optional: forward Wazuh alerts to a Slack/Teams/HTTP webhook
                              (it refuses to run unless YOU give it a URL - no default endpoint)
   Setup: drop the rules file in the manager's ruleset, add the localfile block to the
   agent's ossec.conf (fix the path), restart both.

2. linux\  - a headless Linux sensor that runs the SAME engine over libpcap
   - sensor_main.cpp, build.sh, winpager-wids.service
   Build:  cd linux && ./build.sh         (needs g++ and libpcap-dev)
   Try:    ./winpager-wids --selftest     (runs the built-in sample: expect 16 findings)
   Run:    sudo ./winpager-wids -i wlan0mon -t trusted.txt -o wids.ndjson --hop
   SIGHUP reloads the trusted list; see winpager-wids.service for a systemd setup.

Trusted-list format (same in WinPager and the Linux sensor), one network per line:
     a0:40:a0:5c:21:7d   Home-Network
     b4:fb:e4:62:a8:1*   OfficeNet            (wildcard: a whole MAC prefix)
     a0:40:a0:5c:21:7e   freq=5180  Home-5G   (optional: lock it to these MHz)
Lines starting with # are comments. See trusted.example.txt.

Authorized Testing Only: Keep custom payloads and packet capture restricted to networks
and devices you own or have explicit authorization to test.

WinPager is created by SodaDaPimp. Not affiliated with Hak5, Flipper Devices or Wazuh.
