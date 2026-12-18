#!/usr/bin/env python3
"""Forward Wazuh alerts raised from WinPager WIDS findings to a webhook (Slack, Teams,
a generic JSON endpoint, ...).

This is a Wazuh *integration*: Wazuh runs it and hands it the alert file as argv[1] and
the webhook URL as argv[3] (configured in ossec.conf). It can also be run by hand for a
quick test:  python wids-webhook.py alert.json '' https://hooks.example.com/...

It never posts anything to a real service unless YOU supply the URL. There is no built-in
or default endpoint, so it cannot leak to one by accident.
"""
import json
import sys
import urllib.request

SEV = {12: ":rotating_light:", 10: ":warning:", 9: ":warning:", 8: ":eyes:", 6: ":information_source:"}


def load_alert(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read().strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # a hand test might pass an NDJSON log - take the first line
        return json.loads(text.splitlines()[0])


def summarize(alert):
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    fields = data.get("fields", data)
    level = int(rule.get("level", 0))
    desc = rule.get("description", "WinPager WIDS alert")
    icon = SEV.get(level, ":grey_question:")
    lines = [f"{icon} *WinPager WIDS* (level {level}, rule {rule.get('id', '?')})", desc]
    for k in ("ssid", "bssid", "rogue_bssid", "src_mac", "client_mac", "security_mode",
              "observed_freq_mhz", "vendor"):
        if k in fields and fields[k] not in (None, ""):
            lines.append(f"  {k}: {fields[k]}")
    return "\n".join(lines)


def post(url, text):
    body = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status


def main(argv):
    if len(argv) < 2:
        print("usage: wids-webhook.py <alert-file> [api-key] <webhook-url>", file=sys.stderr)
        return 2
    alert_path = argv[1]
    url = argv[3] if len(argv) > 3 else (argv[2] if len(argv) > 2 else "")
    url = (url or "").strip()
    if not url or not url.lower().startswith(("http://", "https://")):
        print("refusing to run: no webhook URL given (nothing is ever sent to a default endpoint)",
              file=sys.stderr)
        return 1
    try:
        alert = load_alert(alert_path)
    except Exception as exc:  # noqa: BLE001 - a bad alert file should not crash Wazuh
        print(f"could not read alert file: {exc}", file=sys.stderr)
        return 1
    text = summarize(alert)
    try:
        status = post(url, text)
    except Exception as exc:  # noqa: BLE001
        print(f"webhook POST failed: {exc}", file=sys.stderr)
        return 1
    print(f"posted (HTTP {status})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
