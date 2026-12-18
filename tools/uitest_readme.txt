# WinPager README pictures, all from made-up data (--demo: no real networks, addresses or location).
# Run from a scratch copy:
#   WinPager.exe --demo --uitest uitest_readme.txt          -> uitest\*.png
# with a config.ini next to it holding  alertNewAp=0  alertOpenAp=1  alertWatch=0  alertWids=0
# (one OPEN NETWORK alert pops up on purpose, on the third scan).
# Theme pictures: run uitest_readme_theme.txt with theme=1 (amber) and theme=2 (cyan) in config.ini.

wait 2500

# ---- RECON: scan 1 when it opens, then R twice; scan 3 finds the open "Guest-Lounge" network
keys right*2,a
wait 2500
keys r
wait 2500
keys r
wait 3000
shot 06_open_network_alert
keys b
wait 800
shot 02_recon

# one access point (the 6 GHz Wi-Fi 7 one): INFO with its live graph, then SIGNAL
keys down*2,a
wait 12000
shot 03_access_point
keys right
wait 200
shot 04_signal

# ACTIONS > RUN A RECON PAYLOAD > Target AP Profile
keys right
wait 200
keys down,a
wait 300
keys down*4,a
wait 300
keys a
wait 3000
shot 09_recon_payload

# PAYLOADS > USER list, then the Snake game (a payload that draws its own screen)
keys b
keys right,right
wait 300
shot 07_payloads
keys down*6,a
wait 300
keys a
wait 1700
shot 08_snake
keys b
wait 600
keys b,b,b
wait 800

# RECON > CHANNELS
keys right
wait 300
shot 05_channels
keys b
wait 300

# ---- CAPTURE (tile 3): SETUP, start (made-up traffic), LIVE, FRAMES, LINUX VM; it keeps running
keys right,a
wait 800
shot 10_capture_setup
keys a
wait 7000
shot 11_capture_live
keys right
wait 300
shot 12_capture_frames
keys right
wait 300
shot 13_linux_vm

# ---- the dashboard while the capture runs
keys b
wait 600
shot 01_dashboard

# ---- LOOT (tile 4)
keys right,a
wait 400
shot 14_loot
keys b

# ---- ALERTS (tile 0): the OPEN NETWORK alert from RECON
keys left*4,a
wait 300
shot 15_alerts
keys b

# ---- SETTINGS (tile 5): DISPLAY section
keys left,a
wait 300
keys down
wait 200
shot 16_settings

# PIN lock: set 1234, lock, picture, unlock, remove
keys down*5,right
keys a
wait 200
text 1234
wait 300
text 1234
wait 600
keys down*2,a
wait 400
shot 17_lock
text 1234
wait 600
keys up,a
text 1234
wait 600

# ---- the POWER menu (double tap P on the dashboard)
keys b,b
wait 600
keys p,p
wait 300
shot 18_power_menu
keys b
wait 300
