<#
.SYNOPSIS
    Converts Hak5 WiFi Pineapple Pager payloads (payload.sh) into WinPager Lua payloads.

.DESCRIPTION
    Give it one payload.sh, or a folder (for example a downloaded copy of the Pager
    payload library). Each payload becomes a .lua file in WinPager's payloads folder,
    in user\, recon\ or alerts\ and the right category, ready for PAYLOADS (press R).

    What converts:
      - the Pager's DuckyScript commands: LOG (with or without a colour), ALERT,
        ERROR_DIALOG, PROMPT, CONFIRMATION_DIALOG, TEXT/NUMBER/IP/MAC_PICKER,
        LIST_PICKER, START_SPINNER/STOP_SPINNER, WAIT_FOR_BUTTON_PRESS,
        WAIT_FOR_INPUT, LED, RINGTONE, VIBRATE
      - bash: variables and ${...} forms, $( ), $(( )) maths, if/elif/else,
        [ ] / [[ ]] / (( )) tests, && and ||, while/until/for (also C-style),
        case, functions and their $1 $2, break/continue/return/exit, echo, printf,
        sleep, read, date, cat, ping, simple arrays
      - recon variables ($_RECON_SELECTED_AP_SSID, ... and the older $TARGET_*) and
        alert variables ($_ALERT_HANDSHAKE_SUMMARY, ...) map to WinPager's own
      - /root/loot/... paths go to the payload's loot folder

    What does not: Linux tools (iw, airodump-ng, grep, awk, curl ...) and anything
    that transmits or changes networks (deauth, rogue APs, PineAP, DNS spoofing ...).
    WinPager only listens. Those lines are kept as "-- [PORT-TODO]" comments and
    counted in the report. "-- [PORT-CHECK]" marks lines converted on an assumption.

    Every .lua it writes is compiled by WinPager.exe --check-lua (not run), so the
    report also says whether each one will load.

.PARAMETER Path
    A payload.sh file, or a folder to search. In a folder only files named payload.sh
    are converted (other .sh files there are usually helpers); if there are none,
    every .sh file is.

.PARAMETER Tier
    auto (default): from the folder (library\user\<category>\..., library\recon\...,
    library\alerts\<event>\...) or, failing that, from the variables the script uses.
    Or force user, recon or alerts.

.PARAMETER OutDir
    The payloads folder to write into. Default: payloads\ next to WinPager.exe (this
    script's folder, or the current folder).

.PARAMETER Force
    Overwrite a .lua that this converter did not make. Its own earlier output is
    always replaced.

.PARAMETER OpenAfter
    Open the result in Notepad (when one file was converted).

.EXAMPLE
    .\convert_payload.ps1 .\downloads\number_guesser\payload.sh

.EXAMPLE
    .\convert_payload.ps1 -Path .\wifipineapplepager-payloads\library

.NOTES
    WinPager - Created by SodaDaPimp - Copyright 2026. Not affiliated with Hak5.
    Authorized Testing Only: Keep custom payloads and packet capture restricted to
    networks and devices you own or have explicit authorization to test.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [Alias('InputSh')]
    [string]$Path,

    [ValidateSet('auto', 'user', 'recon', 'alerts')]
    [string]$Tier = 'auto',

    [string]$OutDir,

    [switch]$Force,

    [switch]$OpenAfter,

    [switch]$NoCheck
)

$ErrorActionPreference = 'Stop'
$Marker = 'Converted from a Hak5 Pager payload.sh by convert_payload.ps1'

# ---------------------------------------------------------------- tables

function New-OrdinalSet([string[]]$items) {
    $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($i in $items) { [void]$s.Add($i) }
    return , $s
}

# Lua words and names a bash variable must not take over (they get a v_ prefix).
$Reserved = New-OrdinalSet @(
    'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function', 'goto', 'if', 'in',
    'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while',
    '_G', '_VERSION', 'assert', 'collectgarbage', 'dofile', 'error', 'getmetatable', 'ipairs', 'load',
    'loadfile', 'next', 'pairs', 'pcall', 'print', 'rawequal', 'rawget', 'rawlen', 'rawset', 'require',
    'select', 'setmetatable', 'tonumber', 'tostring', 'type', 'xpcall', 'coroutine', 'debug', 'io',
    'math', 'os', 'package', 'string', 'table', 'utf8', 'pager', 'target', 'alert', 'sh', 'sh_args',
    'main', 'ok', 'err', 'LOG', 'ALERT', 'PROMPT', 'CONFIRMATION_DIALOG', 'TEXT_PICKER', 'LIST_PICKER',
    'RINGTONE', 'VIBRATE', 'LED', 'SPINNER', 'SPINNER_STOP', 'SLEEP')

# Pager variables -> WinPager Lua (each gives a string)
$VarMap = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
$VarMap['_RECON_SELECTED_AP_SSID'] = 'sh.s(TARGET_SSID)'
$VarMap['_RECON_SELECTED_AP_BEACONED_SSID'] = 'sh.s(TARGET_SSID)'
$VarMap['_RECON_SELECTED_AP_BEACONED_SSIDS'] = 'sh.s(TARGET_SSID)'
$VarMap['_RECON_SELECTED_AP_BSSID'] = 'sh.s(TARGET_BSSID)'
$VarMap['_RECON_SELECTED_AP_MAC_ADDRESS'] = 'sh.s(TARGET_BSSID)'
$VarMap['_RECON_SELECTED_AP_OUI'] = 'sh.s(TARGET_BSSID):sub(1, 8)'
$VarMap['_RECON_SELECTED_AP_CHANNEL'] = 'sh.s(TARGET_CHANNEL)'
$VarMap['_RECON_SELECTED_AP_FREQ'] = 'sh.s(TARGET_FREQ)'
$VarMap['_RECON_SELECTED_AP_RSSI'] = 'sh.s(TARGET_RSSI)'
$VarMap['_RECON_SELECTED_AP_ENCRYPTION_TYPE'] = 'sh.s(TARGET_AUTH)'
$VarMap['_RECON_SELECTED_AP_HIDDEN'] = 'sh.s(target and target.hidden)'
$VarMap['_RECON_SELECTED_AP_CLIENT_COUNT'] = 'sh.s(target and target.stations)'
$VarMap['_RECON_SELECTED_AP_TIMESTAMP'] = 'sh.s(target and target.last_seen)'
$VarMap['_ALERT'] = 'sh.s(_ALERT)'
$VarMap['_ALERT_DENIAL_MESSAGE'] = 'sh.s(ALERT_DETAIL)'
$VarMap['_ALERT_DENIAL_SOURCE_MAC_ADDRESS'] = 'sh.s(alert and alert.source_mac)'
$VarMap['_ALERT_DENIAL_DESTINATION_MAC_ADDRESS'] = 'sh.s(alert and alert.destination_mac)'
$VarMap['_ALERT_DENIAL_AP_MAC_ADDRESS'] = 'sh.s(alert and alert.ap_mac)'
$VarMap['_ALERT_HANDSHAKE_AP_MAC_ADDRESS'] = 'sh.s(alert and alert.ap_mac)'
$VarMap['_ALERT_HANDSHAKE_CLIENT_MAC_ADDRESS'] = 'sh.s(alert and alert.client_mac)'
$VarMap['_ALERT_HANDSHAKE_PCAP_PATH'] = 'sh.s(alert and alert.pcap)'
$VarMap['_ALERT_CLIENT_CONNECTED_SSID'] = 'sh.s(alert and alert.ssid)'
$VarMap['_ALERT_CLIENT_CONNECTED_CLIENT_MAC_ADDRESS'] = 'sh.s(alert and alert.mac)'
$VarMap['_PAYLOAD_HOME'] = 'sh.home'
$VarMap['PAYLOAD_HOME'] = 'sh.home'
$VarMap['HOME'] = 'sh.s(os.getenv("USERPROFILE"))'
$VarMap['USER'] = 'sh.s(os.getenv("USERNAME"))'
$VarMap['HOSTNAME'] = 'sh.s(os.getenv("COMPUTERNAME"))'
$VarMap['RANDOM'] = 'tostring(math.random(0, 32767))'
# mapped on an assumption, so the line gets a PORT-CHECK note
$VarCheck = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
$VarCheck['_RECON_SELECTED_AP_PACKETS'] = @('sh.s(target and target.times_seen)', 'WinPager counts how often the AP was seen, not packets')
$VarCheck['_ALERT_DENIAL_CLIENT_MAC_ADDRESS'] = @('sh.s(alert and alert.destination_mac)', 'WinPager reports the deauth destination as the client')
$VarCheck['_ALERT_HANDSHAKE_TYPE'] = @('"eapol"', 'WinPager only detects EAPOL handshakes')

# Pager commands WinPager does not have. Value: why.
$NotHere = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
foreach ($c in @('DEAUTH_CLIENT', 'PINEAPPLE_MIMIC_ENABLE', 'PINEAPPLE_MIMIC_DISABLE', 'WIFI_OPEN_AP', 'WIFI_OPEN_AP_CLEAR',
        'WIFI_OPEN_AP_DISABLE', 'WIFI_OPEN_AP_HIDE', 'WIFI_WPA_AP', 'WIFI_WPA_AP_CLEAR', 'WIFI_WPA_AP_DISABLE', 'WIFI_WPA_AP_HIDE',
        'PINEAPPLE_SSID_POOL_ADD', 'PINEAPPLE_SSID_POOL_ADD_FILE', 'PINEAPPLE_SSID_POOL_CLEAR', 'PINEAPPLE_SSID_POOL_COLLECT_START',
        'PINEAPPLE_SSID_POOL_COLLECT_STOP', 'PINEAPPLE_SSID_POOL_DELETE', 'PINEAPPLE_SSID_POOL_LIST', 'PINEAPPLE_SSID_POOL_START',
        'PINEAPPLE_SSID_POOL_STOP', 'DNSSPOOF_ADD_HOST', 'DNSSPOOF_CLEAR', 'DNSSPOOF_DEL_HOST', 'DNSSPOOF_DISABLE', 'DNSSPOOF_ENABLE',
        'WIFI_MGMT_AP', 'WIFI_MGMT_AP_CLEAR', 'WIFI_MGMT_AP_DISABLE', 'WIFI_MGMT_AP_HIDE')) {
    $NotHere[$c] = 'WinPager only listens - it never transmits, attacks or runs access points'
}
foreach ($c in @('WIFI_CONNECT', 'WIFI_DISCONNECT', 'WIFI_CLEAR', 'WIFI_WAIT', 'SYSTEM_DNS', 'INSTALL_FIRMWARE',
        'AUTOSSH_ADD_PORT', 'AUTOSSH_CLEAR', 'AUTOSSH_CONFIGURE', 'AUTOSSH_DISABLE', 'AUTOSSH_ENABLE', 'SSH_ADD_KNOWN_HOST',
        'OPENVPN_CONFIGURE', 'OPENVPN_DISABLE', 'OPENVPN_ENABLE', 'WIREGUARD_CONFIGURE', 'WIREGUARD_DISABLE', 'WIREGUARD_ENABLE')) {
    $NotHere[$c] = 'WinPager does not change Windows network, VPN or system settings'
}
foreach ($c in @('PINEAPPLE_DEVICE_FILTER_ADD', 'PINEAPPLE_DEVICE_FILTER_ADD_FILE', 'PINEAPPLE_DEVICE_FILTER_CLEAR',
        'PINEAPPLE_DEVICE_FILTER_DEL', 'PINEAPPLE_DEVICE_FILTER_LIST', 'PINEAPPLE_DEVICE_FILTER_MODE', 'PINEAPPLE_NETWORK_FILTER_ADD',
        'PINEAPPLE_NETWORK_FILTER_ADD_FILE', 'PINEAPPLE_NETWORK_FILTER_CLEAR', 'PINEAPPLE_NETWORK_FILTER_DEL',
        'PINEAPPLE_NETWORK_FILTER_LIST', 'PINEAPPLE_NETWORK_FILTER_MODE', 'PINEAPPLE_SET_BANDS', 'PINEAPPLE_LOOT_ARCHIVE',
        'PINEAPPLE_EXAMINE_BSSID', 'PINEAPPLE_EXAMINE_CHANNEL', 'PINEAPPLE_EXAMINE_RESET', 'GPS_CONFIGURE', 'GPS_LIST',
        'FIND_CLIENT_IP', 'CONFIGURATION', 'PAYLOAD_GET_CONFIG', 'PAYLOAD_SET_CONFIG', 'PAYLOAD_DEL_CONFIG',
        'DISABLE_DISPLAY', 'ENABLE_DISPLAY', 'DPADLED_CONFIG', 'BATTERY_CHARGING', 'BATTERY_PERCENT')) {
    $NotHere[$c] = 'no WinPager equivalent'
}
foreach ($c in @('WIGLE_LOGIN', 'WIGLE_LOGOUT', 'WIGLE_START', 'WIGLE_STOP', 'WIGLE_UPLOAD')) {
    $NotHere[$c] = 'use WinPager''s own "WiGLE Wardrive" payload (PAYLOADS > USER > RECON) and upload the CSV at wigle.net'
}
$NotHere['WIFI_PCAP_START'] = 'use WinPager''s CAPTURE screen (needs Npcap)'
$NotHere['WIFI_PCAP_STOP'] = 'use WinPager''s CAPTURE screen (needs Npcap)'

$LogColours = New-OrdinalSet @('red', 'green', 'blue', 'yellow', 'cyan', 'magenta', 'white', 'black', 'orange',
    'purple', 'pink', 'grey', 'gray', 'amber')

# ---------------------------------------------------------------- per-file state

function Reset-State {
    $script:Body = New-Object System.Collections.Generic.List[string]
    $script:Stack = New-Object System.Collections.ArrayList
    $script:Notes = New-Object System.Collections.Generic.List[string]
    $script:TodoCount = 0
    $script:CheckCount = 0
    $script:LabelN = 0
    $script:CaseN = 0
    $script:Funcs = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    $script:CheckedOnce = New-OrdinalSet @()
    $script:PipeSrc = $null
}

function Add-Todo([string]$why) { $script:TodoCount++; $script:Notes.Add("-- [PORT-TODO] $why") }
function Add-Check([string]$why, [string]$key) {
    if ($key) { if ($script:CheckedOnce.Contains($key)) { return }; [void]$script:CheckedOnce.Add($key) }
    $script:CheckCount++; $script:Notes.Add("-- [PORT-CHECK] $why")
}

function Get-Indent([int]$offset = 0) { return '  ' * [Math]::Max(1, $script:Stack.Count + 1 + $offset) }
function Write-Notes([int]$offset = 0) {
    foreach ($n in $script:Notes) { $script:Body.Add((Get-Indent $offset) + $n) }
    $script:Notes.Clear()
}
function Emit([string]$code, [int]$offset = 0) {
    Write-Notes $offset
    $script:Body.Add((Get-Indent $offset) + $code)
}
function Emit-Comment([string]$text) {
    $script:Body.Add((Get-Indent) + '-- ' + $text.Replace("`n", ' / '))
}
function Show-Line($tokens) {
    $parts = foreach ($t in $tokens) { if ($t.K -eq 'arith') { '((' + $t.V + '))' } else { $t.V } }
    return (($parts -join ' ') -replace "`r?`n", ' / ')
}

# ---------------------------------------------------------------- Lua text

function ConvertTo-LuaString([string]$s) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $s.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($ch -eq '"') { [void]$sb.Append('\"') }
        elseif ($code -eq 10) { [void]$sb.Append('\n') }
        elseif ($code -eq 13) { [void]$sb.Append('\r') }
        elseif ($code -eq 9) { [void]$sb.Append('\t') }
        elseif ($code -lt 32) { [void]$sb.Append('\' + $code.ToString('000')) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Get-LuaName([string]$name) {
    $n = $name -replace '[^A-Za-z0-9_]', '_'
    if ($n -match '^[0-9]') { $n = 'v_' + $n }
    if ($Reserved.Contains($n)) { $n = 'v_' + $n }
    return $n
}

# ---------------------------------------------------------------- scanning helpers

# $i is just after an opening double quote; returns the index after the closing one, or -1.
function Skip-DoubleQuoted([string]$s, [int]$i) {
    while ($i -lt $s.Length) {
        $c = $s[$i]
        if ($c -eq '\') { $i += 2; continue }
        if ($c -eq '"') { return $i + 1 }
        if ($c -eq '$' -and $i + 1 -lt $s.Length -and $s[$i + 1] -eq '(') {
            $j = Find-Close $s ($i + 2) 1
            if ($j -lt 0) { return -1 }
            $i = $j + 1; continue
        }
        if ($c -eq '`') {
            $j = $s.IndexOf('`', $i + 1)
            if ($j -lt 0) { return -1 }
            $i = $j + 1; continue
        }
        $i++
    }
    return -1
}

# $i is after $depth opening parentheses; returns the index of the ) that closes them, or -1.
function Find-Close([string]$s, [int]$i, [int]$depth) {
    while ($i -lt $s.Length) {
        $c = $s[$i]
        if ($c -eq '\') { $i += 2; continue }
        if ($c -eq "'") {
            $j = $s.IndexOf("'", $i + 1)
            if ($j -lt 0) { return -1 }
            $i = $j + 1; continue
        }
        if ($c -eq '"') {
            $i = Skip-DoubleQuoted $s ($i + 1)
            if ($i -lt 0) { return -1 }
            continue
        }
        if ($c -eq '(') { $depth++ }
        elseif ($c -eq ')') { $depth--; if ($depth -eq 0) { return $i } }
        $i++
    }
    return -1
}

# Is a physical line complete? 'ok', 'cont' (ends with \), 'open' (quote or $( still open)
function Get-LineState([string]$s) {
    $i = 0; $depth = 0; $atStart = $true
    while ($i -lt $s.Length) {
        $c = $s[$i]
        if ($c -eq '#' -and $atStart) { return 'ok' }
        if ($c -eq ' ' -or $c -eq "`t" -or $c -eq ';' -or $c -eq '|' -or $c -eq '&') { $atStart = $true; $i++; continue }
        $atStart = $false
        if ($c -eq '\') {
            if ($i + 1 -ge $s.Length) { return 'cont' }
            $i += 2; continue
        }
        if ($c -eq "'") {
            $j = $s.IndexOf("'", $i + 1)
            if ($j -lt 0) { return 'open' }
            $i = $j + 1; continue
        }
        if ($c -eq '"') {
            $j = Skip-DoubleQuoted $s ($i + 1)
            if ($j -lt 0) { return 'open' }
            $i = $j; continue
        }
        if ($c -eq '`') {
            $j = $s.IndexOf('`', $i + 1)
            if ($j -lt 0) { return 'open' }
            $i = $j + 1; continue
        }
        if ($c -eq '$' -and $i + 1 -lt $s.Length -and $s[$i + 1] -eq '(') { $depth++; $i += 2; $atStart = $true; continue }
        if ($c -eq '(') { $depth++; $atStart = $true }
        elseif ($c -eq ')') { $depth-- }
        $i++
    }
    if ($depth -gt 0) { return 'open' }
    return 'ok'
}

# Physical lines -> logical lines (quotes and $( ) may span lines; \ continues; heredocs collected)
function Get-LogicalLines([string[]]$phys) {
    $out = New-Object System.Collections.Generic.List[object]
    $i = 0
    while ($i -lt $phys.Count) {
        $start = $i + 1
        $text = $phys[$i]; $i++
        while ($i -lt $phys.Count) {
            $st = Get-LineState $text
            if ($st -eq 'ok') { break }
            if ($st -eq 'cont') { $text = $text.Substring(0, $text.Length - 1) + $phys[$i] }
            else { $text = $text + "`n" + $phys[$i] }
            $i++
        }
        $heredoc = $null
        $m = [regex]::Match($text, '<<(-?)\s*([''"]?)([A-Za-z_][A-Za-z0-9_]*)\2')
        if ($m.Success -and $text -notmatch '<<<') {
            $before = $text.Substring(0, $m.Index)
            $quotes = ([regex]::Matches($before, '"')).Count + ([regex]::Matches($before, "'")).Count
            if ($quotes % 2 -eq 0) {
                $delim = $m.Groups[3].Value
                $lines = New-Object System.Collections.Generic.List[string]
                while ($i -lt $phys.Count) {
                    $l = $phys[$i]; $i++
                    $cmp = if ($m.Groups[1].Value -eq '-') { $l.Trim() } else { $l.TrimEnd() }
                    if ($cmp -ceq $delim) { break }
                    $lines.Add($l)
                }
                $heredoc = $lines
            }
        }
        $out.Add([pscustomobject]@{ Text = $text; Line = $start; Heredoc = $heredoc })
    }
    return , $out
}

# ---------------------------------------------------------------- tokens

function New-Tok([string]$k, [string]$v) { return [pscustomobject]@{ K = $k; V = $v } }

function Get-Tokens([string]$s) {
    $toks = New-Object System.Collections.Generic.List[object]
    $i = 0; $n = $s.Length
    while ($i -lt $n) {
        $c = $s[$i]
        if ($c -eq ' ' -or $c -eq "`t" -or $c -eq "`r") { $i++; continue }
        if ($c -eq "`n") { $toks.Add((New-Tok 'op' ';')); $i++; continue }
        if ($c -eq '#') { $toks.Add((New-Tok 'comment' $s.Substring($i + 1).Trim())); break }
        if ($c -eq '(' -and $i + 1 -lt $n -and $s[$i + 1] -eq '(') {
            $j = Find-Close $s ($i + 2) 2
            if ($j -gt 0) {
                $toks.Add((New-Tok 'arith' $s.Substring($i + 2, $j - 1 - ($i + 2))))
                $i = $j + 1; continue
            }
        }
        $two = if ($i + 1 -lt $n) { $s.Substring($i, 2) } else { '' }
        if ($two -eq ';;' -or $two -eq '&&' -or $two -eq '||') { $toks.Add((New-Tok 'op' $two)); $i += 2; continue }
        if ($two -eq '&>') { $toks.Add((New-Tok 'redir' '&>')); $i += 2; continue }
        if ($c -eq '>' -or $c -eq '<') {
            $m = [regex]::Match($s.Substring($i), '^(>>|>&\d|>|<<<|<<-?|<&\d|<)')
            $toks.Add((New-Tok 'redir' $m.Value)); $i += $m.Length; continue
        }
        if ($c -eq ';' -or $c -eq '|' -or $c -eq '&' -or $c -eq '(' -or $c -eq ')') { $toks.Add((New-Tok 'op' ([string]$c))); $i++; continue }
        # a digit-only word right before > or < is a file-descriptor redirection (2>&1, 2>/dev/null)
        $m = [regex]::Match($s.Substring($i), '^\d+(>>|>&\d|>|<)')
        if ($m.Success) { $toks.Add((New-Tok 'redir' $m.Value)); $i += $m.Length; continue }
        # a word
        $j = $i
        while ($j -lt $n) {
            $d = $s[$j]
            if ($d -eq ' ' -or $d -eq "`t" -or $d -eq "`r" -or $d -eq "`n" -or $d -eq ';' -or $d -eq '&' -or $d -eq '|' -or
                $d -eq '(' -or $d -eq ')' -or $d -eq '<' -or $d -eq '>') { break }
            if ($d -eq '\') { $j += 2; continue }
            if ($d -eq "'") { $k = $s.IndexOf("'", $j + 1); $j = if ($k -lt 0) { $n } else { $k + 1 }; continue }
            if ($d -eq '"') { $k = Skip-DoubleQuoted $s ($j + 1); $j = if ($k -lt 0) { $n } else { $k }; continue }
            if ($d -eq '`') { $k = $s.IndexOf('`', $j + 1); $j = if ($k -lt 0) { $n } else { $k + 1 }; continue }
            if ($d -eq '$' -and $j + 1 -lt $n -and $s[$j + 1] -eq '(') {
                $k = Find-Close $s ($j + 2) 1; $j = if ($k -lt 0) { $n } else { $k + 1 }; continue
            }
            if ($d -eq '$' -and $j + 1 -lt $n -and $s[$j + 1] -eq '{') {
                $k = $s.IndexOf('}', $j + 2); $j = if ($k -lt 0) { $n } else { $k + 1 }; continue
            }
            $j++
        }
        if ($j -gt $n) { $j = $n }
        $toks.Add((New-Tok 'w' $s.Substring($i, $j - $i)))
        $i = $j
    }
    return , $toks
}

# ---------------------------------------------------------------- words -> Lua expressions

function Join-Parts($parts) {
    if ($parts.Count -eq 0) { return '""' }
    return ($parts -join ' .. ')
}

# A bash word -> a Lua expression giving a string.
# -Pattern: for [[ == ]] and case patterns, quoted characters are escaped with \ so they match literally.
function Convert-Word([string]$w, [switch]$Pattern) {
    $parts = New-Object System.Collections.Generic.List[string]
    $lit = New-Object System.Text.StringBuilder
    $i = 0; $n = $w.Length; $inDQ = $false
    while ($i -lt $n) {
        $c = $w[$i]
        if (-not $inDQ -and $c -eq "'") {
            $j = $w.IndexOf("'", $i + 1); if ($j -lt 0) { $j = $n }
            $body = $w.Substring($i + 1, [Math]::Max(0, $j - $i - 1))
            if ($Pattern) { $body = ($body.ToCharArray() | ForEach-Object { '\' + $_ }) -join '' }
            [void]$lit.Append($body)
            $i = $j + 1; continue
        }
        if ($c -eq '"') { $inDQ = -not $inDQ; $i++; continue }
        if ($c -eq '\') {
            if ($i + 1 -lt $n) {
                $d = $w[$i + 1]
                if ($inDQ -and ('$"\`' + "`n").IndexOf($d) -lt 0) { [void]$lit.Append('\'); if ($Pattern) { [void]$lit.Append('\') } }
                elseif ($Pattern) { [void]$lit.Append('\') }
                if ($d -ne "`n") { [void]$lit.Append($d) }
                $i += 2; continue
            }
            $i++; continue
        }
        if ($c -eq '$' -and $i + 1 -lt $n) {
            $r = Convert-Dollar $w $i
            if ($null -ne $r) {
                if ($lit.Length -gt 0) { $parts.Add((ConvertTo-LuaString $lit.ToString())); [void]$lit.Clear() }
                $parts.Add($r[0]); $i = $r[1]; continue
            }
        }
        if ($c -eq '`') {
            $j = $w.IndexOf('`', $i + 1); if ($j -lt 0) { $j = $n }
            if ($lit.Length -gt 0) { $parts.Add((ConvertTo-LuaString $lit.ToString())); [void]$lit.Clear() }
            $parts.Add((Convert-CmdSubst $w.Substring($i + 1, $j - $i - 1)))
            $i = $j + 1; continue
        }
        if ($Pattern -and $inDQ) { [void]$lit.Append('\') }
        [void]$lit.Append($c); $i++
    }
    if ($lit.Length -gt 0) { $parts.Add((ConvertTo-LuaString $lit.ToString())) }
    return (Join-Parts $parts)
}

# $w[$i] is '$'. Returns @(luaExpr, nextIndex) or $null when it is a plain $.
function Convert-Dollar([string]$w, [int]$i) {
    $n = $w.Length
    $d = $w[$i + 1]
    if ($d -eq '(' -and $i + 2 -lt $n -and $w[$i + 2] -eq '(') {
        $j = Find-Close $w ($i + 3) 2
        if ($j -gt 0) {
            $a = Convert-Arith $w.Substring($i + 3, $j - 1 - ($i + 3))
            $e = if ($a.Bool) { 'sh.s(sh.b(' + $a.Expr + '))' } else { 'sh.s(' + $a.Expr + ')' }
            return @($e, ($j + 1))
        }
    }
    if ($d -eq '(') {
        $j = Find-Close $w ($i + 2) 1
        if ($j -lt 0) { $j = $n }
        return @((Convert-CmdSubst $w.Substring($i + 2, $j - ($i + 2))), ($j + 1))
    }
    if ($d -eq '{') {
        $j = $w.IndexOf('}', $i + 2); if ($j -lt 0) { $j = $n }
        return @((Convert-Brace $w.Substring($i + 2, $j - ($i + 2))), ($j + 1))
    }
    $m = [regex]::Match($w.Substring($i + 1), '^[A-Za-z_][A-Za-z0-9_]*')
    if ($m.Success) { return @((Get-VarExpr $m.Value), ($i + 1 + $m.Length)) }
    if ($d -match '[0-9]') { return @(('sh.s(sh_args[' + $d + '])'), ($i + 2)) }
    switch -CaseSensitive ([string]$d) {
        '#' { return @('tostring(#sh_args)', ($i + 2)) }
        '@' { return @('table.concat(sh_args, " ")', ($i + 2)) }
        '*' { return @('table.concat(sh_args, " ")', ($i + 2)) }
        '?' { return @('tostring(sh.rc)', ($i + 2)) }
        '$' { return @('"0"', ($i + 2)) }
        '!' { return @('"0"', ($i + 2)) }
    }
    return $null
}

function Get-VarExpr([string]$name) {
    if ($VarMap.ContainsKey($name)) { return $VarMap[$name] }
    if ($VarCheck.ContainsKey($name)) {
        $v = $VarCheck[$name]
        Add-Check "`$$name -> $($v[1])" $name
        return $v[0]
    }
    if ($name -match '^_RECON_SELECTED_CLIENT_') {
        Add-Todo "`$$name is empty: WinPager's recon payloads are aimed at access points, not clients"
        return '""'
    }
    if ($name -match '^_RECON_SELECTED_AP_') {
        Add-Todo "`$$name is empty: WinPager does not collect that for an access point"
        return '""'
    }
    if ($name -match '^_ALERT_[A-Z_]*SUMMARY$') { return 'sh.s(ALERT_SUMMARY)' }
    if ($name -match '^_ALERT_') {
        Add-Todo "`$$name is empty: WinPager's alerts do not carry it"
        return '""'
    }
    return 'sh.s(' + (Get-LuaName $name) + ')'
}

# ${...}
function Convert-Brace([string]$inner) {
    if ($inner -match '^#([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]$') { return 'tostring(#(' + (Get-LuaName $Matches[1]) + ' or {}))' }
    if ($inner -match '^#([A-Za-z_][A-Za-z0-9_]*)$') { return 'tostring(#' + (Get-VarExpr $Matches[1]) + ')' }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]$') { return 'table.concat(' + (Get-LuaName $Matches[1]) + ' or {}, " ")' }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*)\[(.+)\]$') {
        $idx = (Convert-Arith $Matches[2]).Expr
        return 'sh.s((' + (Get-LuaName $Matches[1]) + ' or {})[' + $idx + ' + 1])'
    }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*|[0-9])$') {
        if ($Matches[1] -match '^[0-9]$') { return 'sh.s(sh_args[' + $Matches[1] + '])' }
        return (Get-VarExpr $Matches[1])
    }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*|[0-9]):?([-=?])(.*)$') {
        $v = if ($Matches[1] -match '^[0-9]$') { 'sh_args[' + $Matches[1] + ']' } else { $x = Get-VarExpr $Matches[1]; $x }
        $def = Convert-Word $Matches[3]
        if ($Matches[2] -eq '=') { Add-Check "`${$inner}: the default is used but not stored back into the variable" }
        return 'sh.def(' + $v + ', ' + $def + ')'
    }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*):\+(.*)$') {
        return '(sh.s(' + (Get-LuaName $Matches[1]) + ') ~= "" and ' + (Convert-Word $Matches[2]) + ' or "")'
    }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*):(-?\d+)(?::(\d+))?$') {
        $v = Get-VarExpr $Matches[1]
        $off = [int]$Matches[2]
        if ($Matches[3]) { return $v + ':sub(' + ($off + 1) + ', ' + ($off + [int]$Matches[3]) + ')' }
        return $v + ':sub(' + ($off + 1) + ')'
    }
    if ($inner -match '(?s)^([A-Za-z_][A-Za-z0-9_]*)(##|#|%%|%)(.*)$') {
        $fromEnd = if ($Matches[2].StartsWith('%')) { 'true' } else { 'false' }
        $longest = if ($Matches[2].Length -eq 2) { 'true' } else { 'false' }
        return 'sh.cut(' + (Get-VarExpr $Matches[1]) + ', ' + (Convert-Word $Matches[3] -Pattern) + ", $fromEnd, $longest)"
    }
    if ($inner -match '(?s)^([A-Za-z_][A-Za-z0-9_]*)(//|/)([^/]*)(?:/(.*))?$') {
        $all = if ($Matches[2] -eq '//') { 'true' } else { 'false' }
        $rep = if ($Matches[4]) { Convert-Word $Matches[4] } else { '""' }
        return 'sh.replace(' + (Get-VarExpr $Matches[1]) + ', ' + (Convert-Word $Matches[3] -Pattern) + ', ' + $rep + ", $all)"
    }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*)\^\^$') { return (Get-VarExpr $Matches[1]) + ':upper()' }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*),,$') { return (Get-VarExpr $Matches[1]) + ':lower()' }
    if ($inner -match '^([A-Za-z_][A-Za-z0-9_]*)') {
        Add-Todo "`${$inner} (pattern removal / replacement) was not converted; the plain value is used"
        return (Get-VarExpr $Matches[1])
    }
    Add-Todo "`${$inner} was not converted"
    return '""'
}

# $(( )) and (( )) -> @{Expr; Bool}
function Convert-Arith([string]$expr) {
    # cond ? a : b (one level)
    $qm = $expr.IndexOf('?')
    if ($qm -gt 0) {
        $colon = $expr.IndexOf(':', $qm)
        if ($colon -gt $qm -and $expr.IndexOf('?', $qm + 1) -lt 0) {
            $a1 = Convert-Arith $expr.Substring(0, $qm)
            $b1 = Convert-Arith $expr.Substring($qm + 1, $colon - $qm - 1)
            $c1 = Convert-Arith $expr.Substring($colon + 1)
            $cond = if ($a1.Bool) { $a1.Expr } else { '(' + $a1.Expr + ') ~= 0' }
            $bx = if ($b1.Bool) { 'sh.b(' + $b1.Expr + ')' } else { $b1.Expr }
            $cx = if ($c1.Bool) { 'sh.b(' + $c1.Expr + ')' } else { $c1.Expr }
            return @{ Expr = "(($cond) and ($bx) or ($cx))"; Bool = $false }
        }
    }
    $pat = '(?<ws>\s+)|(?<num>0[xX][0-9a-fA-F]+|\d+)|(?<pos>\$\d)|(?<var>\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|[A-Za-z_][A-Za-z0-9_]*)|(?<op>\*\*|<=|>=|==|!=|&&|\|\||<<|>>|\+\+|--|[-+*/%]=|[-+*/%()<>!?:&|^~=,])|(?<bad>.)'
    $out = New-Object System.Collections.Generic.List[string]
    $bool = $false; $bad = $false
    $ms = [regex]::Matches($expr, $pat)
    for ($k = 0; $k -lt $ms.Count; $k++) {
        $m = $ms[$k]
        if ($m.Groups['ws'].Success) { continue }
        if ($m.Groups['num'].Success) { $out.Add($m.Value); continue }
        if ($m.Groups['pos'].Success) { $out.Add('sh.n(sh_args[' + $m.Value.Substring(1) + '])'); continue }
        if ($m.Groups['var'].Success) {
            $name = $m.Value.TrimStart('$').TrimStart('{').TrimEnd('}')
            if ($name -ceq 'RANDOM') { $out.Add('math.random(0, 32767)') }
            elseif ($VarMap.ContainsKey($name) -or $name -match '^_(RECON|ALERT)') { $out.Add('sh.n(' + (Get-VarExpr $name) + ')') }
            else { $out.Add('sh.n(' + (Get-LuaName $name) + ')') }
            continue
        }
        if ($m.Groups['op'].Success) {
            switch -CaseSensitive ($m.Value) {
                '/' { $out.Add('//') }
                '**' { $out.Add('^') }
                '!=' { $out.Add('~='); $bool = $true }
                '==' { $out.Add('=='); $bool = $true }
                '<' { $out.Add('<'); $bool = $true }
                '>' { $out.Add('>'); $bool = $true }
                '<=' { $out.Add('<='); $bool = $true }
                '>=' { $out.Add('>='); $bool = $true }
                '&&' { $out.Add('and'); $bool = $true }
                '||' { $out.Add('or'); $bool = $true }
                '!' { $out.Add('0 =='); $bool = $true }
                '^' { $out.Add('~') }
                { $_ -in @('?', ':', '=', '++', '--', '+=', '-=', '*=', '/=', '%=', ',') } { $bad = $true; $out.Add($_) }
                default { $out.Add($m.Value) }
            }
            continue
        }
        $bad = $true
    }
    if ($bad -or $out.Count -eq 0) {
        Add-Todo "arithmetic `$(( $expr )) was not converted (0 is used)"
        return @{ Expr = '0'; Bool = $false }
    }
    return @{ Expr = ($out -join ' '); Bool = $bool }
}

# $(command) -> a Lua expression giving the command's output
function Convert-CmdSubst([string]$cmd) {
    $toks = Remove-Redirs (Get-Tokens $cmd)
    $words = @($toks | Where-Object { $_.K -eq 'w' })
    $other = @($toks | Where-Object { $_.K -ne 'w' -and $_.K -ne 'redir' -and $_.K -ne 'comment' })
    $redirs = @($toks | Where-Object { $_.K -eq 'redir' })
    if ($words.Count -eq 0) { return '""' }
    if ($other.Count -gt 0) {
        Add-Todo "`$($($cmd.Trim())) (a pipeline / several commands) was not converted; an empty string is used"
        return '""'
    }
    $name = $words[0].V -replace '^/(usr/)?s?bin/', ''
    $cargs = @($words | Select-Object -Skip 1)
    $argx = @($cargs | ForEach-Object { Convert-Word $_.V })
    switch -CaseSensitive ($name) {
        'CONFIRMATION_DIALOG' { return 'sh.confirm(' + ($argx -join ', ') + ')' }
        { $_ -in @('TEXT_PICKER', 'NUMBER_PICKER', 'IP_PICKER', 'MAC_PICKER') } {
            $kind = $name.Substring(0, $name.IndexOf('_'))
            $p = if ($argx.Count -ge 1) { $argx[0] } else { '""' }
            $d = if ($argx.Count -ge 2) { $argx[1] } else { '""' }
            return "sh.pick(`"$kind`", $p, $d)"
        }
        'LIST_PICKER' {
            Add-Check 'LIST_PICKER: assumed to take the prompt, then one argument per choice' 'LIST_PICKER'
            return 'sh.list(' + ($argx -join ', ') + ')'
        }
        { $_ -in @('START_SPINNER', 'SPINNER') } { return 'sh.spin_start(' + ($argx -join ', ') + ')' }
        'WAIT_FOR_INPUT' { return 'sh.wait_input()' }
        'WAIT_FOR_BUTTON_PRESS' { return 'sh.wait_button(' + ($argx -join ', ') + ')' }
        'GPS_GET' {
            Add-Check 'GPS_GET: gives "latitude longitude altitude" from Windows Location; the Pager''s format may differ' 'GPS_GET'
            return 'sh.gps()'
        }
        'echo' {
            $e = $false; $rest = New-Object System.Collections.Generic.List[string]
            for ($k = 0; $k -lt $cargs.Count; $k++) {
                if ($rest.Count -eq 0 -and $cargs[$k].V -match '^-[neE]+$') { if ($cargs[$k].V.Contains('e')) { $e = $true }; continue }
                $rest.Add($argx[$k])
            }
            $x = if ($rest.Count -eq 0) { '""' } elseif ($rest.Count -eq 1) { $rest[0] } else { 'sh.join(' + ($rest -join ', ') + ')' }
            if ($e) { $x = 'sh.unesc(' + $x + ')' }
            return $x
        }
        'printf' { return 'sh.printf(' + ($argx -join ', ') + ')' }
        'date' {
            $fmt = @($cargs | Where-Object { $_.V -match '^[''"]?\+' })
            if ($fmt.Count -gt 0) { return 'sh.date(' + (Convert-Word $fmt[0].V) + ')' }
            return 'sh.date("")'
        }
        'cat' { if ($argx.Count -ge 1) { return 'sh.cat(' + $argx[0] + ')' } }
        'basename' { if ($argx.Count -ge 1) { return 'sh.basename(' + $argx[0] + ')' } }
        'dirname' { if ($argx.Count -ge 1) { return 'sh.dirname(' + $argx[0] + ')' } }
        'seq' { return 'sh.seq(' + ($argx -join ', ') + ')' }
        'whoami' { return 'sh.s(os.getenv("USERNAME"))' }
        'hostname' { return 'sh.s(os.getenv("COMPUTERNAME"))' }
        'pwd' { return 'sh.home' }
    }
    if ($script:Funcs.ContainsKey($name)) {
        return 'sh.capture(' + (@($script:Funcs[$name]) + $argx -join ', ') + ')'
    }
    if ($NotHere.ContainsKey($name)) { Add-Todo "$name - $($NotHere[$name]); an empty string is used"; return '""' }
    Add-Todo "`$($($cmd.Trim())) was not converted (Linux command); an empty string is used - pager.run() can run Windows commands"
    return '""'
}

# ---------------------------------------------------------------- tests and conditions

function Test-Wrapped([string]$e, [int]$open) {
    # is the ( at $open closed by the last character of $e?
    $d = 0
    for ($k = $open; $k -lt $e.Length; $k++) {
        if ($e[$k] -eq '"') { $k++; while ($k -lt $e.Length -and $e[$k] -ne '"') { if ($e[$k] -eq '\') { $k++ }; $k++ }; continue }
        if ($e[$k] -eq '(') { $d++ } elseif ($e[$k] -eq ')') { $d--; if ($d -eq 0) { return ($k -eq $e.Length - 1) } }
    }
    return $false
}
# drops > file, 2>&1, < file ... (and the file names) from a token list
function Remove-Redirs($toks) {
    $out = New-Object System.Collections.Generic.List[object]
    $arr = @(foreach ($x in $toks) { $x }) # (not @($toks): Windows PowerShell 5.1 fails on a List there)
    for ($k = 0; $k -lt $arr.Count; $k++) {
        $t = $arr[$k]
        if ($t.K -eq 'redir') {
            if ($t.V -notmatch '&\d$' -and $k + 1 -lt $arr.Count -and $arr[$k + 1].K -eq 'w') { $k++ }
            continue
        }
        $out.Add($t)
    }
    return , $out.ToArray()
}

function Get-NumExpr([string]$wordExpr) {
    if ($wordExpr -match '^sh\.s\((.*)\)$' -and (Test-Wrapped $wordExpr 4)) { return 'sh.n(' + $Matches[1] + ')' }
    if ($wordExpr -match '^"(-?\d+)"$') { return $Matches[1] }
    return 'sh.n(' + $wordExpr + ')'
}

# Recursive-descent parser for [ ] / [[ ]] / test. Items are tokens.
function Convert-Test($items, [bool]$double) {
    $script:TI = 0
    $script:TItems = @($items)
    $script:TDouble = $double
    if ($script:TItems.Count -eq 0) { return 'false' }
    $e = Read-TestOr
    if ($script:TI -lt $script:TItems.Count) {
        Add-Todo ('part of the test was not understood: ' + (Show-Line ($script:TItems | Select-Object -Skip $script:TI)))
    }
    return $e
}
function Peek-T { if ($script:TI -lt $script:TItems.Count) { return $script:TItems[$script:TI] } return $null }
function Read-TestOr {
    $l = Read-TestAnd
    while ($true) {
        $t = Peek-T
        if ($null -ne $t -and (($t.K -eq 'w' -and $t.V -ceq '-o') -or ($t.K -eq 'op' -and $t.V -eq '||'))) {
            $script:TI++; $r = Read-TestAnd; $l = "($l or $r)"
        }
        else { return $l }
    }
}
function Read-TestAnd {
    $l = Read-TestNot
    while ($true) {
        $t = Peek-T
        if ($null -ne $t -and (($t.K -eq 'w' -and $t.V -ceq '-a') -or ($t.K -eq 'op' -and $t.V -eq '&&'))) {
            $script:TI++; $r = Read-TestNot; $l = "$l and $r"
        }
        else { return $l }
    }
}
function Read-TestNot {
    $t = Peek-T
    if ($null -ne $t -and $t.K -eq 'w' -and $t.V -eq '!') { $script:TI++; $x = Read-TestNot; return "not ($x)" }
    return (Read-TestPrimary)
}
function Read-TestPrimary {
    $t = Peek-T
    if ($null -eq $t) { return 'false' }
    if (($t.K -eq 'op' -and $t.V -eq '(') -or ($t.K -eq 'w' -and $t.V -eq '\(')) {
        $script:TI++
        $e = Read-TestOr
        $c = Peek-T
        if ($null -ne $c -and (($c.K -eq 'op' -and $c.V -eq ')') -or ($c.K -eq 'w' -and $c.V -eq '\)'))) { $script:TI++ }
        return "($e)"
    }
    # unary file / string tests
    if ($t.K -eq 'w' -and $t.V -cmatch '^-[a-zA-Z]$' -and ($script:TI + 1) -lt $script:TItems.Count) {
        $next = $script:TItems[$script:TI + 1]
        $op2 = if (($script:TI + 2) -lt $script:TItems.Count) { $script:TItems[$script:TI + 2] } else { $null }
        $isBinaryAfter = $null -ne $op2 -and (($op2.K -eq 'w' -and $op2.V -cmatch '^(=|==|!=|=~|-eq|-ne|-lt|-le|-gt|-ge)$') -or ($op2.K -eq 'redir' -and $op2.V -match '^[<>]$'))
        if (-not $isBinaryAfter) {
            $script:TI += 2
            $x = Convert-Word $next.V
            switch -CaseSensitive ($t.V) {
                '-z' { return "$x == `"`"" }
                '-n' { return "$x ~= `"`"" }
                '-f' { return "sh.isfile($x)" }
                '-d' { return "sh.isdir($x)" }
                '-e' { return "sh.exists($x)" }
                '-s' { return "sh.size($x) > 0" }
                { $_ -in @('-r', '-w', '-x', '-L', '-h') } { return "sh.exists($x)" }
                default { Add-Todo "test $($t.V) was not converted (false is used)"; return 'false' }
            }
        }
    }
    $script:TI++
    $lhsRaw = $t.V
    $op = Peek-T
    if ($null -ne $op -and (($op.K -eq 'w' -and $op.V -cmatch '^(=|==|!=|=~|-eq|-ne|-lt|-le|-gt|-ge)$') -or ($op.K -eq 'redir' -and $op.V -match '^[<>]$'))) {
        $script:TI++
        $rt = Peek-T
        $script:TI++
        $rhsRaw = if ($null -ne $rt) { $rt.V } else { '' }
        $lhs = Convert-Word $lhsRaw
        switch -CaseSensitive ($op.V) {
            { $_ -in @('=', '==', '!=') } {
                $glob = $script:TDouble -and ($rhsRaw -match '[*?\[]') -and ($rhsRaw -notmatch '^".*"$') -and ($rhsRaw -notmatch "^'.*'$")
                if ($glob) {
                    $e = 'sh.glob(' + $lhs + ', ' + (Convert-Word $rhsRaw -Pattern) + ')'
                }
                else {
                    $e = $lhs + ' == ' + (Convert-Word $rhsRaw)
                }
                if ($op.V -eq '!=') { return "not ($e)" }
                return $e
            }
            '=~' { Add-Todo "regular expression match =~ $rhsRaw was not converted (false is used)"; return 'false' }
            '<' { return $lhs + ' < ' + (Convert-Word $rhsRaw) }
            '>' { return $lhs + ' > ' + (Convert-Word $rhsRaw) }
            default {
                $map = @{ '-eq' = '=='; '-ne' = '~='; '-lt' = '<'; '-le' = '<='; '-gt' = '>'; '-ge' = '>=' }
                return (Get-NumExpr $lhs) + ' ' + $map[$op.V] + ' ' + (Get-NumExpr (Convert-Word $rhsRaw))
            }
        }
    }
    # a single word: true when not empty
    return (Convert-Word $lhsRaw) + ' ~= ""'
}

# Splits a token list at top-level && / || (not inside [[ ]]); returns @(@{Op; Toks}, ...)
function Split-Chain($toks) {
    $segs = New-Object System.Collections.Generic.List[object]
    $cur = New-Object System.Collections.Generic.List[object]
    $op = ''
    $inDouble = $false
    foreach ($t in $toks) {
        if ($t.K -eq 'w' -and $t.V -eq '[[') { $inDouble = $true }
        if ($t.K -eq 'w' -and $t.V -eq ']]') { $inDouble = $false }
        if (-not $inDouble -and $t.K -eq 'op' -and ($t.V -eq '&&' -or $t.V -eq '||')) {
            $segs.Add(@{ Op = $op; Toks = $cur.ToArray() })
            $cur = New-Object System.Collections.Generic.List[object]
            $op = $t.V
            continue
        }
        $cur.Add($t)
    }
    $segs.Add(@{ Op = $op; Toks = $cur.ToArray() })
    return , $segs
}

function Test-IsTest($toks) {
    if ($toks.Count -eq 0) { return $false }
    $f = $toks[0]
    if ($f.K -eq 'arith') { return $true }
    if ($f.K -ne 'w') { return $false }
    return ($f.V -in @('[', '[[', 'test', '!', 'true', 'false', ':'))
}

# One condition segment -> Lua boolean expression
function Convert-CondSeg($toks) {
    $toks = @($toks)
    # in [[ ]] < and > compare strings; anywhere else they redirect
    if (-not ($toks.Count -and $toks[0].K -eq 'w' -and $toks[0].V -eq '[[')) { $toks = Remove-Redirs $toks }
    if ($toks.Count -eq 0) { return 'true' }
    $f = $toks[0]
    if ($f.K -eq 'w' -and $f.V -eq '!') { return 'not (' + (Convert-CondSeg ($toks | Select-Object -Skip 1)) + ')' }
    if ($f.K -eq 'arith') {
        $a = Convert-Arith $f.V
        if ($a.Bool) { return $a.Expr }
        return '(' + $a.Expr + ') ~= 0'
    }
    if ($f.K -eq 'w' -and $f.V -eq '[') {
        $last = $toks.Count - 1
        while ($last -gt 0 -and -not ($toks[$last].K -eq 'w' -and $toks[$last].V -eq ']')) { $last-- }
        if ($last -le 0) { $last = $toks.Count }
        $inner = if ($last -gt 1) { @($toks[1..($last - 1)]) } else { @() }
        return (Convert-Test $inner $false)
    }
    if ($f.K -eq 'w' -and $f.V -eq '[[') {
        $last = $toks.Count - 1
        while ($last -gt 0 -and -not ($toks[$last].K -eq 'w' -and $toks[$last].V -eq ']]')) { $last-- }
        if ($last -le 1) { return 'false' }
        return (Convert-Test @($toks[1..($last - 1)]) $true)
    }
    if ($f.K -eq 'w' -and $f.V -eq 'test') { return (Convert-Test @($toks | Select-Object -Skip 1) $false) }
    if ($f.K -eq 'w' -and ($f.V -eq 'true' -or $f.V -eq ':')) { return 'true' }
    if ($f.K -eq 'w' -and $f.V -eq 'false') { return 'false' }
    $name = $f.V -replace '^/(usr/)?s?bin/', ''
    $words = @($toks | Where-Object { $_.K -eq 'w' })
    if ($name -ceq 'ping') { return (Convert-Ping $words) }
    if ($name -ceq 'CONFIRMATION_DIALOG') {
        Add-Check 'a CONFIRMATION_DIALOG used directly as a condition is true when the user picks YES' 'CONFCOND'
        return 'sh.confirm(' + ((@($words | Select-Object -Skip 1) | ForEach-Object { Convert-Word $_.V }) -join ', ') + ') == "1"'
    }
    if ($script:Funcs.ContainsKey($name)) {
        $fargs = @($words | Select-Object -Skip 1 | ForEach-Object { Convert-Word $_.V })
        return '(function() ' + $script:Funcs[$name] + '(' + ($fargs -join ', ') + ') return sh.rc == 0 end)()'
    }
    Add-Todo ('condition "' + (Show-Line $toks) + '" was not converted (false is used)')
    return 'false'
}

function Convert-Cond($toks) {
    $segs = Split-Chain $toks
    $e = Convert-CondSeg $segs[0].Toks
    $lastOp = ''
    for ($k = 1; $k -lt $segs.Count; $k++) {
        $s = Convert-CondSeg $segs[$k].Toks
        $lop = if ($segs[$k].Op -eq '&&') { 'and' } else { 'or' }
        if ($lastOp -and $lastOp -ne $lop) { $e = "($e)" }
        $e = "$e $lop $s"
        $lastOp = $lop
    }
    return $e
}

function Convert-Ping($words) {
    $count = '1'; $hostx = $null
    for ($k = 1; $k -lt $words.Count; $k++) {
        $v = $words[$k].V
        if ($v -ceq '-c' -or $v -ceq '-n') { $k++; if ($k -lt $words.Count) { $count = Convert-Word $words[$k].V }; continue }
        if ($v -match '^-[WwiIstq]$') { $k++; continue }
        if ($v -match '^-') { continue }
        $hostx = Convert-Word $v
    }
    if (-not $hostx) { Add-Todo 'ping without a host'; return 'false' }
    return "sh.ping($hostx, $count)"
}

# ---------------------------------------------------------------- blocks

function Push-Block([hashtable]$b) { [void]$script:Stack.Add($b) }
function Get-Top { if ($script:Stack.Count -gt 0) { return $script:Stack[$script:Stack.Count - 1] } return $null }
function Pop-Block([string[]]$kinds, [string]$word) {
    $top = Get-Top
    if ($null -eq $top -or $top.K -notin $kinds) {
        Add-Todo "'$word' without a matching opening line was dropped"
        Write-Notes
        return $null
    }
    $script:Stack.RemoveAt($script:Stack.Count - 1)
    return $top
}
function Find-Loop {
    for ($k = $script:Stack.Count - 1; $k -ge 0; $k--) {
        $b = $script:Stack[$k]
        if ($b.K -eq 'func') { return $null }
        if ($b.K -eq 'loop') { return $b }
    }
    return $null
}
function Test-InFunction {
    foreach ($b in $script:Stack) { if ($b.K -eq 'func') { return $true } }
    return $false
}

function Close-Loop($b) {
    if ($b.Cont) { Emit ('::' + $b.Label + '::') 1 }
    if ($b.Step) { Emit $b.Step 1 }
    Emit 'end'
}

# ---------------------------------------------------------------- statements

function Convert-Line($ll) {
    $toks = Get-Tokens $ll.Text
    foreach ($t in $toks) { if ($t.K -eq 'comment' -and $t.V) { Emit-Comment $t.V } }
    if ($null -ne $ll.Heredoc) {
        Add-Todo ('a here-document (<<) was not converted: ' + (Show-Line ($toks | Where-Object { $_.K -ne 'comment' })))
        Write-Notes
        foreach ($h in $ll.Heredoc) { $script:Body.Add((Get-Indent) + '--   | ' + $h) }
        return
    }
    $cur = New-Object System.Collections.Generic.List[object]
    foreach ($t in $toks) {
        if ($t.K -eq 'comment') { continue }
        if ($t.K -eq 'op' -and ($t.V -eq ';' -or $t.V -eq '&' -or $t.V -eq ';;')) {
            if ($t.V -eq '&' -and $cur.Count -gt 0) { Add-Check ('"' + (Show-Line $cur) + ' &" runs in the foreground here, not in the background') }
            if ($cur.Count -gt 0) { Convert-Statement $cur.ToArray() }
            $cur = New-Object System.Collections.Generic.List[object]
            if ($t.V -eq ';;') { End-CaseBranch }
            continue
        }
        $cur.Add($t)
    }
    if ($cur.Count -gt 0) { Convert-Statement $cur.ToArray() }
}

function End-CaseBranch {
    $top = Get-Top
    if ($null -ne $top -and $top.K -eq 'case') { $top.State = 'pat' }
}

function Convert-Statement($toks) {
    $toks = @($toks)
    if ($toks.Count -eq 0) { return }
    $f = $toks[0]
    $fw = if ($f.K -eq 'w') { $f.V } else { '' }
    $rest = @($toks | Select-Object -Skip 1)

    # cat file | while read ...  /  echo "$x" | while read ...
    for ($q = 1; $q -lt $toks.Count - 1; $q++) {
        if ($toks[$q].K -eq 'op' -and $toks[$q].V -eq '|' -and $toks[$q + 1].K -eq 'w' -and $toks[$q + 1].V -ceq 'while') {
            $left = @($toks[0..($q - 1)])
            $lw = @($left | Where-Object { $_.K -eq 'w' })
            $script:PipeSrc = $null
            if ($lw.Count -eq $left.Count -and $lw.Count -eq 2 -and $lw[0].V -ceq 'cat') { $script:PipeSrc = 'sh.readlines(' + (Convert-Word $lw[1].V) + ')' }
            elseif ($lw.Count -eq $left.Count -and $lw.Count -ge 2 -and $lw[0].V -ceq 'echo' -and $lw[1].V -notmatch '^-') {
                $script:PipeSrc = 'sh.splitlines(' + ((@($lw | Select-Object -Skip 1) | ForEach-Object { Convert-Word $_.V }) -join ' .. " " .. ') + ')'
            }
            Convert-Statement @($toks | Select-Object -Skip ($q + 1))
            $script:PipeSrc = $null
            return
        }
    }

    # inside a case, waiting for a pattern
    $top = Get-Top
    if ($null -ne $top -and $top.K -eq 'case' -and $top.State -eq 'pat' -and $fw -ne 'esac') {
        Convert-CasePattern $toks $top
        return
    }

    switch -CaseSensitive ($fw) {
        'then' { if ($rest.Count) { Convert-Statement $rest }; return }
        'do' { if ($rest.Count) { Convert-Statement $rest }; return }
        'if' {
            Emit ('if ' + (Convert-Cond $rest) + ' then')
            Push-Block @{ K = 'if' }
            return
        }
        'elif' {
            $c = Convert-Cond $rest
            $t = Get-Top
            if ($null -eq $t -or $t.K -ne 'if') { Add-Todo "'elif' without 'if' was dropped"; Write-Notes; return }
            Emit ('elseif ' + $c + ' then') -1
            return
        }
        'else' {
            $t = Get-Top
            if ($null -eq $t -or $t.K -ne 'if') { Add-Todo "'else' without 'if' was dropped"; Write-Notes; return }
            Emit 'else' -1
            if ($rest.Count) { Convert-Statement $rest }
            return
        }
        'fi' { if (Pop-Block @('if') 'fi') { Emit 'end' }; return }
        { $_ -eq 'while' -or $_ -eq 'until' } {
            $label = 'continue_' + (++$script:LabelN)
            $block = @{ K = 'loop'; Label = $label; Cont = $false; Step = $null }
            $r = 0
            while ($r -lt $rest.Count -and $rest[$r].K -eq 'w' -and $rest[$r].V -match '^[A-Za-z_][A-Za-z0-9_]*=') {
                if ($rest[$r].V -notmatch '^IFS=(''''|""|)$') { Add-Check ('"' + $rest[$r].V + '" is ignored: read splits at spaces here') }
                $r++
            }
            if ($fw -eq 'while' -and $r -lt $rest.Count -and $rest[$r].K -eq 'w' -and $rest[$r].V -ceq 'read') {
                # the lines come from "done < file" (seen at done) or "... | while read"
                $vars = New-Object System.Collections.Generic.List[string]
                for ($q = $r + 1; $q -lt $rest.Count; $q++) {
                    if ($rest[$q].K -ne 'w') { continue }
                    if ($rest[$q].V -match '^-[dnNtpu]$') { $q++; continue }
                    if ($rest[$q].V -match '^-') { continue }
                    $vars.Add((Get-LuaName $rest[$q].V))
                }
                if ($vars.Count -eq 0) { $vars.Add('REPLY') }
                Emit 'while false do'
                $block.ReadVars = $vars.ToArray()
                $block.Idx = $script:Body.Count - 1
                $block.Src = $script:PipeSrc
                $block.Orig = Show-Line $toks
            }
            else {
                $c = Convert-Cond $rest
                if ($fw -eq 'until') { $c = "not ($c)" }
                Emit ('while ' + $c + ' do')
            }
            Push-Block $block
            return
        }
        'for' { Convert-For $rest; return }
        'done' {
            $b = Pop-Block @('loop') 'done'
            if ($b) {
                $src = $b.Src
                $redir = @($rest | Where-Object { $_.K -eq 'redir' })
                for ($q = 0; $q -lt $rest.Count - 1; $q++) {
                    if ($rest[$q].K -eq 'redir' -and $rest[$q].V -eq '<') { $src = 'sh.readlines(' + (Convert-Word $rest[$q + 1].V) + ')' }
                    if ($rest[$q].K -eq 'redir' -and $rest[$q].V -eq '<<<') { $src = 'sh.splitlines(' + (Convert-Word $rest[$q + 1].V) + ')' }
                }
                if ($b.ReadVars) {
                    $ind = [regex]::Match($script:Body[$b.Idx], '^\s*').Value
                    if ($src) {
                        if ($b.ReadVars.Count -eq 1) {
                            $script:Body[$b.Idx] = $ind + 'for _, ' + $b.ReadVars[0] + ' in ipairs(' + $src + ') do'
                        }
                        else {
                            $script:Body[$b.Idx] = $ind + 'for _, sh_line in ipairs(' + $src + ') do'
                            $script:Body.Insert($b.Idx + 1, $ind + '  ' + ($b.ReadVars -join ', ') + ' = sh.fields(sh_line, ' + $b.ReadVars.Count + ')')
                        }
                    }
                    else {
                        $script:TodoCount++
                        $script:Body.Insert($b.Idx, $ind + '-- [PORT-TODO] "' + $b.Orig + '": where its lines come from was not converted, so this loop is skipped')
                    }
                }
                elseif ($redir.Count) { Add-Todo ('input for the loop (' + (Show-Line $rest) + ') was not converted') }
                Close-Loop $b
            }
            return
        }
        'case' {
            $in = -1
            for ($k = 0; $k -lt $rest.Count; $k++) { if ($rest[$k].K -eq 'w' -and $rest[$k].V -ceq 'in') { $in = $k; break } }
            $subject = if ($rest.Count -ge 1) { Convert-Word $rest[0].V } else { '""' }
            $var = 'sh.case' + (++$script:CaseN)
            Emit ($var + ' = ' + $subject)
            Push-Block @{ K = 'case'; Var = $var; State = 'pat'; First = $true; Else = $false }
            if ($in -ge 0 -and $in + 1 -lt $rest.Count) { Convert-Statement @($rest | Select-Object -Skip ($in + 1)) }
            return
        }
        'esac' {
            $b = Pop-Block @('case') 'esac'
            if ($b -and -not $b.First) { Emit 'end' }
            return
        }
        'function' {
            if ($rest.Count -ge 1) { Open-Function $rest[0].V @($rest | Select-Object -Skip 1) }
            return
        }
        '{' {
            $t = Get-Top
            if ($null -ne $t -and $t.K -eq 'func' -and -not $t.Brace) { $t.Brace = $true }
            else { Emit 'do'; Push-Block @{ K = 'group' } }
            if ($rest.Count) { Convert-Statement $rest }
            return
        }
        '}' {
            $b = Pop-Block @('func', 'group') '}'
            if ($b) { Emit 'end' }
            if ($rest.Count) { Convert-Statement $rest }
            return
        }
    }
    # name() { ...
    if ($f.K -eq 'w' -and $f.V -match '^[A-Za-z_][A-Za-z0-9_.:-]*$' -and $toks.Count -ge 3 -and $toks[1].K -eq 'op' -and $toks[1].V -eq '(' -and $toks[2].K -eq 'op' -and $toks[2].V -eq ')') {
        Open-Function $f.V @($toks | Select-Object -Skip 3)
        return
    }
    if ($f.K -eq 'op' -and $f.V -eq '(') {
        Add-Check 'a ( subshell ) runs in the same payload here: variables it sets stay set' 'SUBSHELL'
        Emit 'do'
        Push-Block @{ K = 'group' }
        $inner = @($toks | Select-Object -Skip 1)
        if ($inner.Count -and $inner[-1].K -eq 'op' -and $inner[-1].V -eq ')') {
            $inner = @($inner | Select-Object -First ($inner.Count - 1))
            if ($inner.Count) { Convert-Statement $inner }
            [void](Pop-Block @('group') ')'); Emit 'end'
        }
        elseif ($inner.Count) { Convert-Statement $inner }
        return
    }
    if ($f.K -eq 'op' -and $f.V -eq ')') {
        $b = Pop-Block @('group') ')'
        if ($b) { Emit 'end' }
        return
    }

    if ($toks.Count -eq 1 -and $toks[0].K -eq 'arith' -and $toks[0].V -match '\+\+|--|(^|[^=!<>])=($|[^=])') {
        $st = Convert-ArithStatement $toks[0].V
        if ($st) { Emit $st }
        return
    }

    # && / || chains
    $segs = Split-Chain $toks
    if ($segs.Count -gt 1) {
        if ($segs.Count -eq 2 -and (Test-IsTest $segs[0].Toks)) {
            $c = Convert-CondSeg $segs[0].Toks
            if ($segs[1].Op -eq '||') { $c = "not ($c)" }
            Emit ('if ' + $c + ' then')
            Push-Block @{ K = 'inline' }
            Convert-Simple $segs[1].Toks
            [void]$script:Stack.RemoveAt($script:Stack.Count - 1)
            Emit 'end'
            return
        }
        if (Test-IsTest $segs[0].Toks) { Emit ('sh.t(' + (Convert-CondSeg $segs[0].Toks) + ')') }
        else { Convert-Simple $segs[0].Toks }
        for ($k = 1; $k -lt $segs.Count; $k++) {
            $cmp = if ($segs[$k].Op -eq '&&') { '==' } else { '~=' }
            Emit ('if sh.rc ' + $cmp + ' 0 then')
            Push-Block @{ K = 'inline' }
            if (Test-IsTest $segs[$k].Toks) { Emit ('sh.t(' + (Convert-CondSeg $segs[$k].Toks) + ')') }
            else { Convert-Simple $segs[$k].Toks }
            [void]$script:Stack.RemoveAt($script:Stack.Count - 1)
            Emit 'end'
        }
        return
    }
    if (Test-IsTest $toks) { Emit ('sh.t(' + (Convert-CondSeg $toks) + ')'); return }
    Convert-Simple $toks
}

function Open-Function([string]$name, $rest) {
    $rest = @($rest)
    if ($rest.Count -ge 2 -and $rest[0].K -eq 'op' -and $rest[0].V -eq '(' -and $rest[1].K -eq 'op' -and $rest[1].V -eq ')') {
        $rest = @($rest | Select-Object -Skip 2)
    }
    $lua = if ($script:Funcs.ContainsKey($name)) { $script:Funcs[$name] } else { Get-LuaName $name }
    $script:Funcs[$name] = $lua
    Emit ('function ' + $lua + '(...)')
    Push-Block @{ K = 'func'; Brace = $false }
    Emit 'local sh_args = {...}'
    if ($rest.Count -ge 1 -and $rest[0].K -eq 'w' -and $rest[0].V -eq '{') {
        (Get-Top).Brace = $true
        $rest = @($rest | Select-Object -Skip 1)
    }
    if ($rest.Count) { Convert-Statement $rest }
}

function Convert-CasePattern($toks, $case) {
    $toks = @($toks)
    $k = 0
    if ($toks.Count -and $toks[0].K -eq 'op' -and $toks[0].V -eq '(') { $k = 1 }
    $alts = New-Object System.Collections.Generic.List[string]
    $raw = New-Object System.Collections.Generic.List[string]
    $isStar = $false
    while ($k -lt $toks.Count) {
        $t = $toks[$k]
        if ($t.K -eq 'op' -and $t.V -eq ')') { $k++; break }
        if ($t.K -eq 'op' -and $t.V -eq '|') { $k++; continue }
        if ($t.K -eq 'w') {
            $raw.Add($t.V)
            if ($t.V -eq '*') { $isStar = $true }
            $alts.Add('sh.glob(' + $case.Var + ', ' + (Convert-Word $t.V -Pattern) + ')')
        }
        $k++
    }
    $cond = if ($alts.Count) { $alts -join ' or ' } else { 'false' }
    if ($case.Else) {
        Emit 'end' -1
        Emit 'if false then' -1
        Add-Todo ('case pattern after *) can never match: ' + ($raw -join '|'))
        Write-Notes
    }
    elseif ($case.First) {
        Emit ('if ' + ($(if ($isStar -and $alts.Count -eq 1) { 'true' } else { $cond })) + ' then') -1
        $case.First = $false
    }
    elseif ($isStar -and $alts.Count -eq 1) {
        Emit 'else' -1
        $case.Else = $true
    }
    else {
        Emit ('elseif ' + $cond + ' then') -1
    }
    $case.State = 'body'
    if ($k -lt $toks.Count) { Convert-Statement @($toks | Select-Object -Skip $k) }
}

function Convert-For($rest) {
    $rest = @($rest)
    $label = 'continue_' + (++$script:LabelN)
    $block = @{ K = 'loop'; Label = $label; Cont = $false; Step = $null }
    if ($rest.Count -ge 1 -and $rest[0].K -eq 'arith') {
        $parts = $rest[0].V.Split(';')
        if ($parts.Count -eq 3) {
            $init = Convert-ArithStatement $parts[0]
            if ($init) { Emit $init }
            $c = if ($parts[1].Trim()) { $a = Convert-Arith $parts[1]; if ($a.Bool) { $a.Expr } else { '(' + $a.Expr + ') ~= 0' } } else { 'true' }
            Emit ('while ' + $c + ' do')
            $block.Step = Convert-ArithStatement $parts[2]
            Push-Block $block
            return
        }
    }
    if ($rest.Count -lt 1 -or $rest[0].K -ne 'w') { Add-Todo ('for loop not understood: ' + (Show-Line $rest)); Emit 'while false do'; Push-Block $block; return }
    $var = Get-LuaName $rest[0].V
    $words = @($rest | Select-Object -Skip 1 | Where-Object { $_.K -eq 'w' })
    if ($words.Count -eq 0 -or $words[0].V -cne 'in') {
        Emit ('for _, ' + $var + ' in ipairs(sh_args) do')
        Push-Block $block; return
    }
    $items = @($words | Select-Object -Skip 1)
    if ($items.Count -eq 1) {
        $v = $items[0].V
        if ($v -match '^\{(-?\d+)\.\.(-?\d+)\}$') {
            $step = if ([int]$Matches[2] -lt [int]$Matches[1]) { ', -1' } else { '' }
            Emit ('for ' + $var + ' = ' + $Matches[1] + ', ' + $Matches[2] + $step + ' do'); Push-Block $block; return
        }
        if ($v -match '^\$\(\s*seq\s+(.+?)\s*\)$') {
            $sargs = @($Matches[1] -split '\s+' | ForEach-Object { Get-NumExpr (Convert-Word $_) })
            if ($sargs.Count -eq 1) { Emit ('for ' + $var + ' = 1, ' + $sargs[0] + ' do') }
            elseif ($sargs.Count -eq 2) { Emit ('for ' + $var + ' = ' + $sargs[0] + ', ' + $sargs[1] + ' do') }
            else { Emit ('for ' + $var + ' = ' + $sargs[0] + ', ' + $sargs[2] + ', ' + $sargs[1] + ' do') }
            Push-Block $block; return
        }
        if ($v -match '^"?\$\{([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]\}"?$') {
            Emit ('for _, ' + $var + ' in ipairs(' + (Get-LuaName $Matches[1]) + ' or {}) do'); Push-Block $block; return
        }
        if ($v -match '^"\$[@*]"$' -or $v -match '^\$[@*]$') {
            Emit ('for _, ' + $var + ' in ipairs(sh_args) do'); Push-Block $block; return
        }
        if ($v -match '^\$') {
            Emit ('for ' + $var + ' in sh.words(' + (Convert-Word $v) + ') do'); Push-Block $block; return
        }
    }
    if ($items.Count -eq 1 -and $items[0].V -match '[*?]' -and $items[0].V -notmatch '^[''"]') {
        Emit ('for _, ' + $var + ' in ipairs(sh.files(' + (Convert-Word $items[0].V) + ')) do')
        Push-Block $block; return
    }
    $list = @($items | ForEach-Object {
            if ($_.V -match '[*?]' -and $_.V -notmatch '^[''"]') { Add-Todo ('file pattern ' + $_.V + ' in a for loop is used as plain text') }
            Convert-Word $_.V
        })
    Emit ('for _, ' + $var + ' in ipairs({' + ($list -join ', ') + '}) do')
    Push-Block $block
}

# i++  i+=2  i=i*3  ++i -> a Lua statement (or $null with a TODO)
function Convert-ArithStatement([string]$s) {
    $s = $s.Trim()
    if (-not $s) { return $null }
    if ($s -match '^([A-Za-z_][A-Za-z0-9_]*)\s*(\+\+|--)$' -or $s -match '^(?:\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)$') {
        $v = Get-LuaName $Matches[1]
        $op = if ($s.Contains('++')) { '+' } else { '-' }
        return "$v = sh.n($v) $op 1"
    }
    if ($s -match '^([A-Za-z_][A-Za-z0-9_]*)\s*([-+*/%])=\s*(.+)$') {
        $v = Get-LuaName $Matches[1]
        $op = if ($Matches[2] -eq '/') { '//' } else { $Matches[2] }
        return "$v = sh.n($v) $op (" + (Convert-Arith $Matches[3]).Expr + ')'
    }
    if ($s -match '^([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)\s*(.+)$') {
        $v = Get-LuaName $Matches[1]
        $a = Convert-Arith $Matches[2]
        $e = if ($a.Bool) { 'sh.b(' + $a.Expr + ')' } else { $a.Expr }
        return "$v = $e"
    }
    $a = Convert-Arith $s
    $e = if ($a.Bool) { $a.Expr } else { '(' + $a.Expr + ') ~= 0' }
    return "sh.t($e)"
}

# assignments, commands
function Convert-Simple($toks) {
    $toks = @($toks)
    if ($toks.Count -eq 0) { return }
    if ($toks[0].K -eq 'arith') {
        $st = Convert-ArithStatement $toks[0].V
        if ($st) { Emit $st }
        return
    }
    # pipelines are not converted (except: cmd | tee file)
    $pipe = @($toks | Where-Object { $_.K -eq 'op' -and $_.V -eq '|' })
    if ($pipe.Count -gt 0) {
        Add-Todo ('pipeline was not converted: ' + (Show-Line $toks))
        Write-Notes
        return
    }
    # redirections
    $words = New-Object System.Collections.Generic.List[object]
    $outFile = $null; $append = $false; $inFile = $null
    for ($k = 0; $k -lt $toks.Count; $k++) {
        $t = $toks[$k]
        if ($t.K -eq 'redir') {
            $target = $null
            if ($t.V -notmatch '&\d$' -and $k + 1 -lt $toks.Count -and $toks[$k + 1].K -eq 'w') { $k++; $target = $toks[$k].V }
            if ($null -eq $target -or $target -eq '/dev/null' -or $target -match '^&') { continue }
            if ($t.V -match '^(1?>>|1?>|&>)$') { $outFile = $target; $append = $t.V.Contains('>>') }
            elseif ($t.V -eq '<') { $inFile = $target }
            continue
        }
        if ($t.K -eq 'w') { $words.Add($t) }
        elseif ($t.K -eq 'op' -and ($t.V -eq '(' -or $t.V -eq ')')) {
            # NAME=( a b c ) arrays
            $words.Add($t)
        }
    }
    if ($words.Count -eq 0) { return }

    # NAME=value ... (and NAME=( a b c ))
    $k = 0
    $assigned = $false
    while ($k -lt $words.Count -and $words[$k].K -eq 'w' -and $words[$k].V -match '(?s)^([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$') {
        $name = Get-LuaName $Matches[1]; $plus = $Matches[2] -eq '+'; $valRaw = $Matches[3]
        if ($valRaw -eq '' -and $k + 1 -lt $words.Count -and $words[$k + 1].K -eq 'op' -and $words[$k + 1].V -eq '(') {
            $items = New-Object System.Collections.Generic.List[string]
            $k += 2
            while ($k -lt $words.Count -and -not ($words[$k].K -eq 'op' -and $words[$k].V -eq ')')) {
                if ($words[$k].K -eq 'w') { $items.Add((Convert-Word $words[$k].V)) }
                $k++
            }
            $k++
            if ($plus) { Emit ('for _, v in ipairs({' + ($items -join ', ') + '}) do table.insert(' + $name + ', v) end') }
            else { Emit ($name + ' = {' + ($items -join ', ') + '}') }
            $assigned = $true
            continue
        }
        $val = Convert-Word $valRaw
        if ($plus) { Emit ($name + ' = sh.s(' + $name + ') .. ' + $val) }
        else { Emit ($name + ' = ' + $val) }
        $assigned = $true
        $k++
    }
    if ($k -ge $words.Count) { return }
    if ($assigned) { Add-Check 'VAR=value before a command: the value is set for the rest of the payload, not just that command' 'ENVPREFIX' }
    $words = @($words | Select-Object -Skip $k | Where-Object { $_.K -eq 'w' })
    if ($words.Count -eq 0) { return }

    $name = $words[0].V -replace '^/(usr/)?s?bin/', ''
    if ($name -ceq 'sudo' -or $name -ceq 'command' -or $name -ceq 'builtin' -or $name -ceq 'exec') {
        $words = @($words | Select-Object -Skip 1)
        if ($words.Count -eq 0) { return }
        $name = $words[0].V -replace '^/(usr/)?s?bin/', ''
    }
    $argw = @($words | Select-Object -Skip 1)
    $argx = @($argw | ForEach-Object { Convert-Word $_.V })
    $joined = $argx -join ', '
    $orig = Show-Line $toks

    switch -CaseSensitive ($name) {
        'LOG' { Emit "sh.log($joined)"; return }
        'ALERT' { Emit "sh.alert($joined)"; return }
        'ERROR_DIALOG' { Emit "sh.error_dialog($joined)"; return }
        'PROMPT' { Emit "sh.prompt($joined)"; return }
        'CONFIRMATION_DIALOG' { Emit "sh.confirm($joined)"; return }
        { $_ -in @('TEXT_PICKER', 'NUMBER_PICKER', 'IP_PICKER', 'MAC_PICKER') } {
            $kind = $name.Substring(0, $name.IndexOf('_'))
            $p = if ($argx.Count -ge 1) { $argx[0] } else { '""' }
            $d = if ($argx.Count -ge 2) { $argx[1] } else { '""' }
            Emit "sh.pick(`"$kind`", $p, $d)"; return
        }
        'LIST_PICKER' {
            Add-Check 'LIST_PICKER: assumed to take the prompt, then one argument per choice' 'LIST_PICKER'
            Emit "sh.list($joined)"; return
        }
        { $_ -in @('START_SPINNER', 'SPINNER') } { Emit "sh.spin_start($joined)"; return }
        { $_ -in @('STOP_SPINNER', 'SPINNER_STOP') } { Emit 'sh.spin_stop()'; return }
        'WAIT_FOR_BUTTON_PRESS' { Emit "sh.wait_button($joined)"; return }
        'WAIT_FOR_INPUT' { Emit 'sh.wait_input()'; return }
        'LED' {
            Add-Check 'LED: colour words (R G B Y C M W, RED ..., SETUP FAIL ATTACK FINISH ...) map to the USR LED colour; blink patterns are ignored' 'LED'
            Emit "sh.led($joined)"; return
        }
        'RINGTONE' { Emit "sh.ringtone($joined)"; return }
        'VIBRATE' { Emit 'sh.vibrate()'; return }
        'GPS_GET' {
            Add-Check 'GPS_GET: gives "latitude longitude altitude" from Windows Location; the Pager''s format may differ' 'GPS_GET'
            Emit 'sh.log(sh.gps())'; return
        }
        'PINEAPPLE_RECON_NEW' { Add-Check 'PINEAPPLE_RECON_NEW became a fresh Wi-Fi scan (pager.scan); read it with pager.get_aps()'; Emit 'pager.scan()'; return }
        { $_ -in @('PINEAPPLE_HOPPING_START', 'PINEAPPLE_HOPPING_STOP') } { Emit ('-- (not needed: Windows scans every channel) ' + $orig); return }
        { $_ -in @('echo', 'printf') } {
            $e = $false; $nl = $true
            $vals = New-Object System.Collections.Generic.List[string]
            for ($q = 0; $q -lt $argw.Count; $q++) {
                if ($name -eq 'echo' -and $vals.Count -eq 0 -and $argw[$q].V -match '^-[neE]+$') {
                    if ($argw[$q].V.Contains('e')) { $e = $true }
                    if ($argw[$q].V.Contains('n')) { $nl = $false }
                    continue
                }
                $vals.Add($argx[$q])
            }
            if ($name -eq 'printf') { $text = 'sh.printf(' + ($vals -join ', ') + ')' }
            else {
                $text = if ($vals.Count -eq 0) { '""' } elseif ($vals.Count -eq 1) { $vals[0] } else { 'sh.join(' + ($vals -join ', ') + ')' }
                if ($e) { $text = 'sh.unesc(' + $text + ')' }
            }
            if ($outFile) {
                $nlx = if ($nl -and $name -eq 'echo') { ' .. "\n"' } else { '' }
                Emit ('sh.write(' + (Convert-Word $outFile) + ', ' + $text + $nlx + ', ' + $(if ($append) { 'true' } else { 'false' }) + ')')
            }
            elseif ($nl -and $name -eq 'echo') { Emit "sh.echo($text)" }
            else { Emit "sh.echo($text, true)" }
            return
        }
        'sleep' { Emit ('sh.sleep(' + $(if ($argx.Count) { $argx[0] } else { '"1"' }) + ')'); return }
        'exit' { Emit ('sh.exit(' + $(if ($argx.Count) { $argx[0] } else { 'sh.rc' }) + ')'); return }
        'return' {
            if (Test-InFunction) {
                if ($argx.Count) { Emit ('do sh.rc = sh.n(' + $argx[0] + ') return end') } else { Emit 'do return end' }
            }
            else { Emit ('sh.exit(' + $(if ($argx.Count) { $argx[0] } else { 'sh.rc' }) + ')') }
            return
        }
        'break' {
            if (Find-Loop) { Emit 'break' } else { Add-Todo "'break' outside a loop was dropped"; Write-Notes }
            return
        }
        'continue' {
            $l = Find-Loop
            if ($l) { $l.Cont = $true; Emit ('goto ' + $l.Label) } else { Add-Todo "'continue' outside a loop was dropped"; Write-Notes }
            return
        }
        { $_ -in @('true', ':') } { Emit 'sh.rc = 0'; return }
        'false' { Emit 'sh.rc = 1'; return }
        { $_ -in @('local', 'export', 'declare', 'typeset', 'readonly') } {
            $rest = @($argw | Where-Object { $_.V -notmatch '^-' })
            foreach ($a in $rest) {
                if ($a.V -match '(?s)^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { Emit ((Get-LuaName $Matches[1]) + ' = ' + (Convert-Word $Matches[2])) }
            }
            return
        }
        'unset' { foreach ($a in $argw) { if ($a.V -match '^[A-Za-z_][A-Za-z0-9_]*$') { Emit ((Get-LuaName $a.V) + ' = nil') } }; return }
        'shift' { Emit 'table.remove(sh_args, 1)'; return }
        'let' {
            foreach ($a in $argw) { $st = Convert-ArithStatement ($a.V.Trim('"').Trim("'")); if ($st) { Emit $st } }
            return
        }
        'read' {
            $prompt = '"Input"'; $vars = New-Object System.Collections.Generic.List[string]
            for ($q = 0; $q -lt $argw.Count; $q++) {
                $v = $argw[$q].V
                if ($v -ceq '-p' -and $q + 1 -lt $argw.Count) { $q++; $prompt = $argx[$q]; continue }
                if ($v -match '^-[tnNdu]$') { $q++; continue }
                if ($v -match '^-') { continue }
                $vars.Add((Get-LuaName $v))
            }
            if ($vars.Count -eq 0) { $vars.Add('REPLY') }
            Add-Check 'read became a text box on the pager (B cancels)' 'READ'
            Emit ($vars[0] + ' = sh.pick("TEXT", ' + $prompt + ', "")')
            return
        }
        'cat' {
            if ($argx.Count -ge 1 -and -not $outFile) { Emit ('sh.echo(sh.cat(' + $argx[0] + '))'); return }
        }
        'mkdir' {
            $paths = @($argw | Where-Object { $_.V -notmatch '^-' } | ForEach-Object { Convert-Word $_.V })
            foreach ($p in $paths) { Emit "sh.mkdir($p)" }
            return
        }
        'touch' {
            foreach ($a in @($argw | Where-Object { $_.V -notmatch '^-' })) { Emit ('sh.write(' + (Convert-Word $a.V) + ', "", true)') }
            return
        }
        'ping' {
            $c = Convert-Ping $words
            Emit ('sh.t(' + $c + ')')
            return
        }
        { $_ -in @('iw', 'iwlist', 'iwconfig', 'airodump-ng', 'airmon-ng', 'wash') } {
            Add-Todo "'$orig' became a Windows Wi-Fi scan (pager.scan); read the results with pager.get_aps()"
            Emit 'pager.scan()'; return
        }
        { $_ -in @('arp', 'ip') } {
            if ($name -eq 'arp' -or ($argw.Count -and $argw[0].V -in @('neigh', 'neighbor', 'n'))) {
                Add-Todo "'$orig': use pager.get_arp_table() (a list of {ip, mac, vendor})"
                Emit 'pager.get_arp_table()'; return
            }
        }
        { $_ -in @('set', 'shopt', 'wait', 'clear', 'sync', 'umask', 'cd', 'logger') } {
            Emit ('-- (left out: ' + $orig + ')'); return
        }
        'trap' { Add-Todo ('trap was not converted (it would run when the payload ends): ' + $orig); Write-Notes; return }
        { $_ -in @('source', '.') } {
            Add-Todo ('the file it loads was not converted - convert it too and paste in what is needed: ' + $orig); Write-Notes; return
        }
    }
    if ($script:Funcs.ContainsKey($name)) {
        Emit ($script:Funcs[$name] + '(' + $joined + ')')
        if ($outFile) { Add-Todo "the output of $name was meant to go to $outFile; it goes to the payload log"; Write-Notes }
        return
    }
    if ($NotHere.ContainsKey($name)) {
        Add-Todo ($NotHere[$name] + ': ' + $orig)
        Write-Notes
        return
    }
    if ($name -cmatch '^(curl|wget)$') {
        Add-Todo ("'$orig' was not converted. Windows 10/11 has curl.exe: pager.run('curl ...') runs it with no window")
        Write-Notes
        return
    }
    Add-Todo ("not converted: " + $orig)
    Write-Notes
}

# ---------------------------------------------------------------- the Lua stand-ins

$Prelude = @'
-- ---------------------------------------------------------------------------
-- WinPager stand-ins for the Pager's bash and DuckyScript commands, written by
-- convert_payload.ps1. The converted payload itself starts at "local function main".
-- ---------------------------------------------------------------------------
local sh = {rc = 0, EXIT = {}}
sh.home = (pager.payload_dir and pager.payload_dir ~= "") and pager.payload_dir or pager.home
DUCKYSCRIPT_USER_CONFIRMED, DUCKYSCRIPT_USER_DENIED = "1", "0"
DUCKYSCRIPT_CANCELLED, DUCKYSCRIPT_REJECTED, DUCKYSCRIPT_ERROR = 1, 1, 2
local function rethrow(e) if tostring(e):find("payload stopped", 1, true) then error(e, 0) end end
function sh.exit(code) sh.rc = tonumber(code) or 0 error(sh.EXIT, 0) end
function sh.s(v) if v == nil then return "" elseif v == true then return "1" elseif v == false then return "0" end return tostring(v) end
function sh.n(v) local x = tonumber(v) if not x then return 0 end return math.tointeger(x) or x end
function sh.t(b) sh.rc = b and 0 or 1 return sh.rc end
function sh.b(x) return x and 1 or 0 end
function sh.def(v, d) v = sh.s(v) if v == "" then return sh.s(d) end return v end
function sh.join(...) local t = table.pack(...) for i = 1, t.n do t[i] = sh.s(t[i]) end return table.concat(t, " ", 1, t.n) end
function sh.words(s) return sh.s(s):gmatch("%S+") end
function sh.seq(a, b, c)
  local first, last, step = 1, sh.n(a), 1
  if b ~= nil then first, last = sh.n(a), sh.n(b) end
  if c ~= nil then first, step, last = sh.n(a), sh.n(b), sh.n(c) end
  local t = {} if step == 0 then return "" end
  for i = first, last, step do t[#t + 1] = tostring(i) if #t > 100000 then break end end
  return table.concat(t, " ")
end
function sh.unesc(s) return (sh.s(s):gsub("\\(.)", {n = "\n", t = "\t", r = "\r", ["\\"] = "\\", e = "", a = "", c = ""})) end
-- /root/loot/... -> this payload's loot folder; /tmp/... -> Windows' temp folder
function sh.path(p)
  p = sh.s(p)
  local rest = p:match("^/root/loot/?(.*)$")
  if rest then return pager.loot_dir() .. (rest ~= "" and ("\\" .. rest:gsub("/", "\\")) or "") end
  rest = p:match("^/tmp/?(.*)$")
  if rest then return (os.getenv("TEMP") or ".") .. (rest ~= "" and ("\\" .. rest:gsub("/", "\\")) or "") end
  return p
end
local function linux(p) return p:sub(1, 1) == "/" end -- a Linux path with no Windows place
function sh.write(path, text, append)
  local p = sh.path(path)
  if linux(p) then pager.log("(not written: " .. p .. " is a Linux path)") sh.rc = 1 return end
  local f = io.open(p, append and "a" or "w")
  if not f then sh.rc = 1 return end
  f:write(sh.s(text)) f:close() sh.rc = 0
end
function sh.cat(path)
  local f = io.open(sh.path(path), "r")
  if not f then sh.rc = 1 return "" end
  local d = f:read("a") f:close() sh.rc = 0
  return (d:gsub("\n+$", ""))
end
function sh.readlines(path) -- while read ...; done < file
  local f = io.open(sh.path(path), "r")
  if not f then sh.rc = 1 return {} end
  local t = {}
  for line in f:lines() do t[#t + 1] = (line:gsub("\r$", "")) end
  f:close() sh.rc = 0
  return t
end
function sh.splitlines(text)
  local t = {}
  for line in (sh.s(text) .. "\n"):gmatch("(.-)\r?\n") do t[#t + 1] = line end
  if #t > 0 and t[#t] == "" then t[#t] = nil end
  return t
end
function sh.fields(s, n) -- read a b c: words, the last one gets the rest
  local t, rest = {}, sh.s(s):match("^%s*(.-)%s*$")
  for k = 1, n - 1 do
    local w, r = rest:match("^(%S+)%s*(.*)$")
    t[k], rest = w or "", r or ""
  end
  t[n] = rest
  return table.unpack(t, 1, n)
end
function sh.isfile(p) local f = io.open(sh.path(p), "r") if f then f:close() return true end return false end
function sh.isdir(p)
  p = sh.path(p) if linux(p) then return false end
  local _, code = pager.run('if exist "' .. p:gsub('"', '') .. '\\*" (exit /b 0) else (exit /b 1)')
  return code == 0
end
function sh.exists(p) return sh.isfile(p) or sh.isdir(p) end
function sh.size(p) local f = io.open(sh.path(p), "rb") if not f then return 0 end local n = f:seek("end") f:close() return n or 0 end
function sh.mkdir(p)
  p = sh.path(p) if linux(p) then sh.rc = 1 return end
  pager.run('mkdir "' .. p:gsub('"', '') .. '" 2>nul') sh.rc = 0
end
function sh.basename(p) return (sh.s(p):gsub("[/\\]+$", ""):match("([^/\\]*)$")) end
function sh.dirname(p) return sh.s(p):gsub("[/\\]+$", ""):match("^(.*)[/\\]") or "." end
function sh.date(fmt)
  fmt = sh.s(fmt):gsub("^%+", "")
  if fmt == "" then return os.date("%a %b %d %H:%M:%S %Y") end
  if fmt == "%s" then return tostring(os.time()) end
  local ok, v = pcall(os.date, fmt)
  if ok then return v end
  return os.date("%Y-%m-%d %H:%M:%S")
end
-- bash pattern (* ? [..] [!..], \x literal) -> Lua pattern
local function gpat(pat)
  pat = sh.s(pat)
  local out, i, n = {}, 1, #pat
  while i <= n do
    local c = pat:sub(i, i)
    if c == "\\" and i < n then
      local x = pat:sub(i + 1, i + 1)
      out[#out + 1] = x:match("%p") and ("%" .. x) or x
      i = i + 1
    elseif c == "*" then out[#out + 1] = ".*"
    elseif c == "?" then out[#out + 1] = "."
    elseif c == "[" and pat:find("]", i + 2, true) then
      local j = pat:find("]", i + 2, true)
      local body = pat:sub(i + 1, j - 1):gsub("^!", "^"):gsub("%%", "%%%%")
      body = body:gsub("%[:digit:%]", "%%d"):gsub("%[:alpha:%]", "%%a"):gsub("%[:alnum:%]", "%%w"):gsub("%[:space:%]", "%%s")
        :gsub("%[:upper:%]", "%%u"):gsub("%[:lower:%]", "%%l"):gsub("%[:xdigit:%]", "%%x"):gsub("%[:punct:%]", "%%p")
      out[#out + 1] = "[" .. body .. "]" i = j
    elseif c:match("%p") then out[#out + 1] = "%" .. c
    else out[#out + 1] = c end
    i = i + 1
  end
  return table.concat(out)
end
function sh.glob(s, pat) return sh.s(s):match("^" .. gpat(pat) .. "$") ~= nil end
-- ${v#pat} ${v##pat} (from_end false) and ${v%pat} ${v%%pat} (from_end true)
function sh.cut(s, pat, from_end, longest)
  s = sh.s(s)
  local p, n = "^" .. gpat(pat) .. "$", #s
  if not from_end then
    local a, b, step = 0, n, 1
    if longest then a, b, step = n, 0, -1 end
    for k = a, b, step do if s:sub(1, k):match(p) then return s:sub(k + 1) end end
  else
    local a, b, step = n + 1, 1, -1
    if longest then a, b, step = 1, n + 1, 1 end
    for k = a, b, step do if s:sub(k):match(p) then return s:sub(1, k - 1) end end
  end
  return s
end
-- ${v/pat/rep} (first) and ${v//pat/rep} (all); the longest match wins, like bash
function sh.replace(s, pat, rep, all)
  s, rep = sh.s(s), sh.s(rep)
  if sh.s(pat) == "" then return s end
  local p, out, i, n = "^" .. gpat(pat) .. "$", {}, 1, #s
  while i <= n do
    local hit
    for e = n, i, -1 do if s:sub(i, e):match(p) then hit = e break end end
    if hit then
      out[#out + 1] = rep
      i = hit + 1
      if not all then out[#out + 1] = s:sub(i) return table.concat(out) end
    else
      out[#out + 1] = s:sub(i, i)
      i = i + 1
    end
  end
  return table.concat(out)
end
-- for f in /root/loot/*.txt: the matching files (the pattern itself when none match, like bash)
function sh.files(pat)
  local p = sh.path(pat)
  if linux(p) then return {sh.s(pat)} end
  local dir = p:match("^(.*)[\\/][^\\/]*$") or "."
  local out, code = pager.run('dir /b /a-d "' .. p:gsub('"', '') .. '" 2>nul')
  local t = {}
  if code == 0 and out then
    for line in out:gmatch("[^\n]+") do
      line = line:gsub("%s+$", "")
      if line ~= "" then t[#t + 1] = dir .. "\\" .. line end
    end
  end
  table.sort(t)
  if #t == 0 then t[1] = sh.s(pat) end
  return t
end
function sh.printf(fmt, ...)
  local args, i = table.pack(...), 0
  local out = sh.unesc(fmt):gsub("%%([-+ #0]*%d*%.?%d*)([%a%%])", function(flags, conv)
    if conv == "%" then return "%" end
    i = i + 1
    local a = args[i]
    if conv == "d" or conv == "i" or conv == "u" then return string.format("%" .. flags .. "d", math.floor(sh.n(a)))
    elseif conv == "c" then return sh.s(a):sub(1, 1)
    elseif conv:match("[xXo]") then return string.format("%" .. flags .. conv, math.floor(sh.n(a)))
    elseif conv:match("[feEgG]") then return string.format("%" .. flags .. conv, sh.n(a))
    else return string.format("%" .. flags .. "s", sh.s(a)) end
  end)
  return out
end
-- echo / printf: to the payload log, or into $(function) output while it is captured
function sh.echo(text, no_newline)
  text = sh.s(text)
  if sh.cap then sh.cap[#sh.cap + 1] = no_newline and text or (text .. "\n")
  else sh.log(text) end
  sh.rc = 0
end
function sh.capture(fn, ...)
  local saved = sh.cap
  sh.cap = {}
  local ok, e = pcall(fn, ...)
  local out = table.concat(sh.cap)
  sh.cap = saved
  if not ok then error(e, 0) end
  return (out:gsub("\n+$", ""))
end
-- DuckyScript
sh.colours = {red = 1, green = 1, blue = 1, yellow = 1, cyan = 1, magenta = 1, white = 1, black = 1,
  orange = 1, purple = 1, pink = 1, grey = 1, gray = 1, amber = 1}
function sh.log(...) -- LOG [colour] text
  local t, from = table.pack(...), 1
  if t.n >= 2 and sh.colours[string.lower(sh.s(t[1]))] then from = 2 end
  local parts = {}
  for k = from, t.n do parts[#parts + 1] = sh.s(t[k]) end
  local text = table.concat(parts, " "):gsub("\r", ""):gsub("\n$", "")
  pager.log(text) sh.rc = 0
end
function sh.alert(...) pager.alert(sh.join(...), "ALERT") sh.rc = 0 end
function sh.error_dialog(...) pager.alert(sh.join(...), "ERROR") sh.rc = 0 end
function sh.prompt(...) pager.prompt(sh.join(...)) sh.rc = 0 end
function sh.confirm(...) local yes = pager.confirm(sh.join(...)) sh.rc = 0 return yes and "1" or "0" end
-- TEXT/NUMBER/IP/MAC_PICKER: the answer, or "" with $? = 1 when cancelled
function sh.pick(kind, text, default)
  for _ = 1, 3 do -- three wrong answers count as cancel
    local v = pager.prompt(sh.s(text), sh.s(default), kind)
    if v == nil then break end
    v = v:match("^%s*(.-)%s*$")
    if kind == "NUMBER" and not tonumber(v) then pager.alert("Please type a number.", kind)
    elseif kind == "IP" and not v:match("^%d+%.%d+%.%d+%.%d+$") then pager.alert("Please type an IPv4 address, like 192.168.1.1", kind)
    elseif kind == "MAC" and not v:upper():match("^%x%x[:-]%x%x[:-]%x%x[:-]%x%x[:-]%x%x[:-]%x%x$") then
      pager.alert("Please type a MAC address, like AA:BB:CC:DD:EE:FF", kind)
    else sh.rc = 0 return v end
  end
  sh.rc = 1 return ""
end
function sh.list(text, ...)
  local items = {}
  for _, v in ipairs({...}) do items[#items + 1] = sh.s(v) end
  if #items == 0 then sh.rc = 1 return "" end
  local v = pager.pick(sh.s(text), items)
  if v == nil then sh.rc = 1 return "" end
  sh.rc = 0 return v
end
function sh.spin_start(...) pager.spinner(sh.join(...)) sh.rc = 0 return "1" end
function sh.spin_stop() pager.spinner_stop() sh.rc = 0 end
function sh.wait_button(b) -- the pager buttons: UP DOWN LEFT RIGHT A B (ANY); B always ends the wait
  b = string.upper(sh.s(b)) if b == "" then b = "ANY" end
  pager.status(b == "ANY" and "PRESS ANY BUTTON" or ("PRESS " .. b))
  while true do
    local k = pager.get_key(200)
    if k ~= "" and (b == "ANY" or k == b) then sh.rc = 0 return k end
    if k == "B" then sh.rc = 1 return k end
  end
end
function sh.wait_input() return sh.wait_button("ANY") end
sh.led_words = {R = "red", RED = "red", G = "green", GREEN = "green", B = "blue", BLUE = "blue",
  Y = "yellow", YELLOW = "yellow", C = "cyan", CYAN = "cyan", M = "magenta", MAGENTA = "magenta",
  W = "white", WHITE = "white", AMBER = "amber", ORANGE = "orange", P = "purple", PURPLE = "purple",
  SETUP = "magenta", FAIL = "red", FAIL1 = "red", FAIL2 = "red", FAIL3 = "red", ATTACK = "yellow",
  STAGE1 = "yellow", STAGE2 = "yellow", STAGE3 = "yellow", STAGE4 = "yellow", STAGE5 = "yellow",
  SPECIAL = "cyan", SPECIAL1 = "cyan", CLEANUP = "white", FINISH = "green", OFF = "off"}
function sh.led(...)
  local t = table.pack(...)
  sh.rc = 0
  if t.n >= 3 and tonumber(t[1]) and tonumber(t[2]) and tonumber(t[3]) then pager.led(sh.n(t[1]), sh.n(t[2]), sh.n(t[3])) return end
  for i = 1, t.n do
    local c = sh.led_words[string.upper(sh.s(t[i]))]
    if c == "off" then pager.led_off() return elseif c then pager.led(c) return end
  end
end
function sh.ringtone(name)
  local ok, e = pcall(pager.ringtone, sh.s(name))
  if not ok then
    rethrow(e)
    ok, e = pcall(pager.ringtone, "alert")
    if not ok then rethrow(e) pager.beep(1175, 80) pager.beep(1568, 120) end
  end
  sh.rc = 0
end
function sh.vibrate() pager.vibrate() sh.rc = 0 end
function sh.sleep(t)
  local v, unit = sh.s(t):match("^([%d.]+)(%a?)$")
  local mult = ({s = 1, m = 60, h = 3600, d = 86400})[unit or ""] or 1
  pager.sleep(math.floor((tonumber(v) or 0) * mult * 1000)) sh.rc = 0
end
function sh.ping(host, count)
  count = math.max(1, math.min(20, sh.n(count)))
  host = sh.s(host)
  local got, why = 0, nil
  for _ = 1, count do
    local ms, w = pager.ping(host, 1000)
    if ms then got = got + 1 else why = w end
  end
  pager.log(string.format("ping %s: %d of %d replies%s", host, got, count, got > 0 and "" or (" (" .. tostring(why) .. ")")))
  sh.rc = got > 0 and 0 or 1
  return got > 0
end
function sh.gps()
  local f = pager.get_gps(15000)
  if not f.valid then sh.rc = 1 return "" end
  sh.rc = 0
  return string.format("%.6f %.6f %.1f", f.lat, f.lon, f.alt or 0)
end
'@

$Runner = @'
end

local ok, err = pcall(main)
if not ok and err ~= sh.EXIT then error(err, 0) end
'@

# ---------------------------------------------------------------- one file

function Get-Header([string[]]$lines) {
    $h = [ordered]@{}
    $extra = New-Object System.Collections.Generic.List[string]
    foreach ($l in $lines) {
        $t = $l.Trim()
        if ($t -eq '' -or $t.StartsWith('#!')) { continue }
        if (-not $t.StartsWith('#')) { break }
        $c = $t.TrimStart('#').Trim()
        if ($c -match '^(Title|Description|Author|Version|Category|Target|Dependencies|Prerequisites|LED|Configuration)\s*:\s*(.*)$') {
            $key = $Matches[1].Substring(0, 1).ToUpper() + $Matches[1].Substring(1).ToLower()
            if (-not $h.Contains($key)) { $h[$key] = $Matches[2].Trim() }
        }
        elseif ($c) { $extra.Add($c) }
    }
    return @{ Fields = $h; Extra = $extra }
}

function Get-Placement([string]$file, [string]$text, [hashtable]$fields) {
    $full = (Resolve-Path -LiteralPath $file).Path
    $segs = @($full -split '[\\/]')
    $name = [IO.Path]::GetFileNameWithoutExtension($full)
    if ($name -eq 'payload' -and $segs.Count -ge 2) { $name = $segs[$segs.Count - 2] }
    $name = ($name -replace '[^A-Za-z0-9_-]', '_').ToLower()
    $tierX = $null; $cat = $null; $note = $null
    for ($k = $segs.Count - 3; $k -ge 0; $k--) {
        $s = $segs[$k].ToLower()
        if ($s -in @('user', 'recon', 'alerts') -and ($k + 1) -lt ($segs.Count - 1)) {
            $tierX = $s; $cat = $segs[$k + 1].ToLower(); break
        }
    }
    if ($script:Tier -ne 'auto') { if ($tierX -ne $script:Tier) { $cat = $null }; $tierX = $script:Tier }
    if (-not $tierX) {
        if ($text -match '\$\{?_ALERT') { $tierX = 'alerts' }
        elseif ($text -match '\$\{?(_RECON_SELECTED_|TARGET_(SSID|MAC|BSSID|CHANNEL|ENCRYPTION))') { $tierX = 'recon' }
        else { $tierX = 'user' }
    }
    if ($tierX -eq 'alerts') {
        if (-not $cat -or $cat -eq $name) {
            if ($text -match '_ALERT_HANDSHAKE_') { $cat = 'handshake_captured' }
            elseif ($text -match '_ALERT_DENIAL_') { $cat = 'deauth_flood_detected' }
            elseif ($text -match '_ALERT_CLIENT_CONNECTED_') { $cat = 'client_connected' }
            else { $cat = 'converted' }
        }
        $cat = $cat -replace '^pineapple_', ''
        if ($cat -notin @('new_ap', 'open_ap', 'watchlist_seen', 'client_probe', 'handshake_captured', 'deauth_flood_detected')) {
            $note = "WinPager never raises a '$cat' alert, so this only runs when you test it from PAYLOADS > ALERTS"
        }
    }
    elseif ($tierX -eq 'recon') {
        if (-not $cat -or $cat -eq $name) { $cat = 'access_point' }
        if ($cat -eq 'client') { $note = 'WinPager aims recon payloads at access points; the client variables are empty' }
    }
    else {
        if (-not $cat -or $cat -eq $name) {
            $cat = if ($fields.Contains('Category') -and $fields['Category']) { $fields['Category'] } else { 'general' }
        }
    }
    $cat = ($cat -replace '[^A-Za-z0-9_-]', '_').ToLower()
    return @{ Tier = $tierX; Cat = $cat; Name = $name; Note = $note }
}

function Convert-PayloadFile([string]$file, [string]$payloadRoot, [hashtable]$taken) {
    $raw = [IO.File]::ReadAllText($file)
    if ($raw.Length -gt 0 -and $raw[0] -eq [char]0xFEFF) { $raw = $raw.Substring(1) }
    $phys = @($raw -split "`r?`n")
    $hdr = Get-Header $phys
    $place = Get-Placement $file $raw $hdr.Fields

    Reset-State
    # find function names first, so calls before the definition still work
    foreach ($l in $phys) {
        if ($l -match '^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*\(\s*\)' -or $l -match '^\s*function\s+([A-Za-z_][A-Za-z0-9_.-]*)') {
            $script:Funcs[$Matches[1]] = Get-LuaName $Matches[1]
        }
    }
    # skip the header comment block (it goes to the top of the .lua)
    $startIdx = 0
    while ($startIdx -lt $phys.Count) {
        $t = $phys[$startIdx].Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { $startIdx++ } else { break }
    }
    $lls = Get-LogicalLines @($phys | Select-Object -Skip $startIdx)
    foreach ($ll in $lls) {
        if ($ll.Text.Trim() -eq '') { if ($script:Body.Count -and $script:Body[$script:Body.Count - 1] -ne '') { $script:Body.Add('') }; continue }
        try { Convert-Line $ll }
        catch {
            Add-Todo ('line ' + ($ll.Line + $startIdx) + ' could not be converted (' + $_.Exception.Message + '): ' + ($ll.Text -replace "`r?`n", ' / '))
            Write-Notes
        }
    }
    while ($script:Stack.Count -gt 0) {
        $b = $script:Stack[$script:Stack.Count - 1]
        $what = switch ($b.K) { 'if' { 'fi' } 'loop' { 'done' } 'case' { 'esac' } default { '}' } }
        Add-Todo "the script ended without '$what'; it was added"
        $script:Stack.RemoveAt($script:Stack.Count - 1)
        if ($b.K -eq 'loop') { Close-Loop $b }
        elseif (-not ($b.K -eq 'case' -and $b.First)) { Emit 'end' }
    }
    if ($place.Note) { $script:CheckCount++ }

    # assemble
    $f = $hdr.Fields
    $title = if ($f.Contains('Title') -and $f['Title']) { $f['Title'] } else { $place.Name }
    $outLines = New-Object System.Collections.Generic.List[string]
    $outLines.Add("-- Title: $title")
    if ($f.Contains('Description')) { $outLines.Add('-- Description: ' + $f['Description']) }
    if ($f.Contains('Author')) { $outLines.Add('-- Author: ' + $f['Author']) }
    if ($f.Contains('Version')) { $outLines.Add('-- Version: ' + $f['Version']) }
    foreach ($k in $f.Keys) { if ($k -notin @('Title', 'Description', 'Author', 'Version')) { $outLines.Add("-- ${k}: " + $f[$k]) } }
    $outLines.Add("-- $Marker (WinPager), " + (Get-Date -Format 'yyyy-MM-dd'))
    $outLines.Add('-- Source: ' + $file)
    $outLines.Add("-- [PORT-TODO] lines: $($script:TodoCount)   (did not convert; search for PORT-TODO)")
    $outLines.Add("-- [PORT-CHECK] lines: $($script:CheckCount)   (converted on an assumption; worth a look)")
    if ($place.Note) { $outLines.Add('-- [PORT-CHECK] ' + $place.Note) }
    foreach ($e in $hdr.Extra) { $outLines.Add('-- ' + $e) }
    $outLines.Add('')
    foreach ($p in ($Prelude -split "`r?`n")) { $outLines.Add($p) }
    $outLines.Add('')
    $outLines.Add('-- ---------------------------------------------------------------------------')
    $outLines.Add('-- the converted payload')
    $outLines.Add('-- ---------------------------------------------------------------------------')
    $outLines.Add('local function main(...)')
    $outLines.Add('  local sh_args = {...}')
    while ($script:Body.Count -and $script:Body[$script:Body.Count - 1] -eq '') { $script:Body.RemoveAt($script:Body.Count - 1) }
    foreach ($b in $script:Body) { $outLines.Add($b) }
    foreach ($p in ($Runner -split "`r?`n")) { $outLines.Add($p) }

    # where it goes
    $dir = Join-Path (Join-Path $payloadRoot $place.Tier) $place.Cat
    $outName = $place.Name
    $key = "$dir\$outName".ToLower()
    $n = 2
    while ($taken.ContainsKey($key)) { $outName = $place.Name + "_$n"; $key = "$dir\$outName".ToLower(); $n++ }
    $taken[$key] = $true
    $out = Join-Path $dir ($outName + '.lua')
    if ((Test-Path -LiteralPath $out) -and -not $Force) {
        $head = (Get-Content -LiteralPath $out -TotalCount 15 -ErrorAction SilentlyContinue) -join "`n"
        if ($head -notmatch [regex]::Escape($Marker)) {
            return [pscustomobject]@{ Source = $file; Out = $out; Todo = $script:TodoCount; Check = $script:CheckCount; Skipped = 'a file with that name exists and was not made by this converter (use -Force)'; Note = $place.Note }
        }
    }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    [IO.File]::WriteAllText($out, (($outLines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    return [pscustomobject]@{ Source = $file; Out = $out; Todo = $script:TodoCount; Check = $script:CheckCount; Skipped = $null; Note = $place.Note }
}

# ---------------------------------------------------------------- main

if ([string]::IsNullOrWhiteSpace($Path)) {
    Write-Host '=== WinPager: convert Hak5 Pager payloads (payload.sh) to WinPager Lua ===' -ForegroundColor Cyan
    $Path = Read-Host 'Path to a payload.sh, or a folder of payloads'
    $Path = $Path.Trim().Trim('"').Trim("'")
    if (-not $Path) { Write-Host 'Nothing to do.'; exit 0 }
}
if (-not (Test-Path -LiteralPath $Path)) { Write-Host "Not found: $Path" -ForegroundColor Red; exit 1 }

# WinPager.exe: next to this script, or in the current folder
$exe = $null
foreach ($d in @($PSScriptRoot, (Get-Location).Path, (Split-Path -Parent $PSScriptRoot))) {
    if ($d -and (Test-Path -LiteralPath (Join-Path $d 'WinPager.exe'))) { $exe = Join-Path $d 'WinPager.exe'; break }
}
if (-not $OutDir) {
    if ($exe) { $OutDir = Join-Path (Split-Path -Parent $exe) 'payloads' }
    else {
        Write-Host 'WinPager.exe is not next to this script or in this folder. Say where its payloads folder is with -OutDir.' -ForegroundColor Red
        exit 1
    }
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

$item = Get-Item -LiteralPath $Path
if ($item.PSIsContainer) {
    $targets = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Filter 'payload.sh' | Select-Object -ExpandProperty FullName)
    if ($targets.Count -eq 0) { $targets = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Filter '*.sh' | Select-Object -ExpandProperty FullName) }
}
else { $targets = @($item.FullName) }
if ($targets.Count -eq 0) { Write-Host "No payload.sh / .sh files in $Path" -ForegroundColor Yellow; exit 0 }

Write-Host ''
Write-Host "Converting $($targets.Count) payload(s) into $OutDir" -ForegroundColor Cyan
$taken = @{}
$results = New-Object System.Collections.Generic.List[object]
foreach ($t in $targets) {
    try { $results.Add((Convert-PayloadFile $t $OutDir $taken)) }
    catch { $results.Add([pscustomobject]@{ Source = $t; Out = $null; Todo = 0; Check = 0; Skipped = 'converter error: ' + $_.Exception.Message; Note = $null }) }
}

# compile each new .lua with WinPager (never runs them)
$compile = @{}
$written = @($results | Where-Object { $_.Out -and -not $_.Skipped } | Select-Object -ExpandProperty Out)
if ($written.Count -and $exe -and -not $NoCheck) {
    $tmp = [IO.Path]::GetTempFileName()
    for ($k = 0; $k -lt $written.Count; $k += 40) {
        $chunk = @($written[$k..([Math]::Min($k + 39, $written.Count - 1))])
        $argList = @('--check-lua') + @($chunk | ForEach-Object { '"' + $_ + '"' })
        $p = Start-Process -FilePath $exe -ArgumentList $argList -RedirectStandardOutput $tmp -NoNewWindow -Wait -PassThru
        foreach ($line in (Get-Content -LiteralPath $tmp -Encoding UTF8)) {
            if ($line -match '^OK (.+)$') { $compile[$Matches[1]] = $null }
            elseif ($line -match '^ERROR (.+?\.lua): (.*)$') { $compile[$Matches[1]] = $Matches[2] }
        }
    }
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
}

Write-Host ''
$bad = 0
foreach ($r in $results) {
    $src = $r.Source
    if ($src.StartsWith($item.FullName)) { $src = $src.Substring($item.FullName.Length).TrimStart('\') ; if (-not $src) { $src = Split-Path -Leaf $r.Source } }
    if ($r.Skipped) { Write-Host ("  [SKIP] {0}  -  {1}" -f $src, $r.Skipped) -ForegroundColor Yellow; continue }
    $rel = (Split-Path -Leaf $OutDir) + '\' + $r.Out.Substring($OutDir.Length).TrimStart('\')
    $err = $null
    $checked = $compile.ContainsKey($r.Out)
    if ($checked) { $err = $compile[$r.Out] }
    $tag = if ($err) { '[FAIL]' } elseif ($r.Todo -gt 0) { '[TODO]' } else { '[ OK ]' }
    $colour = if ($err) { 'Red' } elseif ($r.Todo -gt 0) { 'Yellow' } else { 'Green' }
    $extra = "to-do $($r.Todo), check $($r.Check)"
    if (-not $checked -and -not $NoCheck) { $extra += ', not compile-checked (WinPager.exe not found)' }
    Write-Host ("  {0} {1}  ->  {2}   ({3})" -f $tag, $src, $rel, $extra) -ForegroundColor $colour
    if ($err) { Write-Host "         does not compile: $err" -ForegroundColor Red; $bad++ }
    if ($r.Note) { Write-Host "         note: $($r.Note)" -ForegroundColor DarkYellow }
}
Write-Host ''
Write-Host 'Lines marked -- [PORT-TODO] in a .lua did not convert; -- [PORT-CHECK] lines are worth a look.' -ForegroundColor Gray
Write-Host 'In WinPager press R on the PAYLOADS screen to load them (E opens one in an editor).' -ForegroundColor Green

if ($OpenAfter -and $written.Count -eq 1) {
    Start-Process -FilePath "$env:WINDIR\System32\notepad.exe" -ArgumentList ('"' + $written[0] + '"')
}
if ($bad -gt 0) { exit 2 }
exit 0
