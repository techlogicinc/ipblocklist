#!/usr/bin/env python3
"""Build fortinet.txt and sonicwall.txt from public feeds plus your own entries."""
import ipaddress as ip
import json, os, sys, urllib.request
from datetime import datetime, timezone

DROP = "https://www.spamhaus.org/drop/drop_v4.json"
EXTRA = [  # optional plain-text feeds; check each one's terms before enabling
    # "https://cinsscore.com/list/ci-badguys.txt",
    # "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
]
# Set to about 25% of your smallest SonicWall's "Max Address Objects Base", minus 1
SONIC_MAX = int(os.getenv("SONIC_MAX", "255"))
FORTI_MAX = 131072

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "blocklist-builder"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")

def parse(text):
    """IPv4 addresses/CIDRs, one per line. Skips private, reserved and huge ranges."""
    out = []
    for line in text.splitlines():
        token = line.split("#")[0].split(";")[0].strip()
        if not token:
            continue
        try:
            net = ip.IPv4Network(token, strict=False)
        except ValueError:
            print("skipped:", token, file=sys.stderr)
            continue
        if net.prefixlen >= 8 and net.is_global:
            out.append(net)
        else:
            print("skipped unsafe:", token, file=sys.stderr)
    return out

def read_local(name):
    if not os.path.exists(name):
        return []
    with open(name, encoding="utf-8-sig") as f:
        return parse(f.read())

def remove_allowed(nets, allowed):
    for a in allowed:
        kept = []
        for n in nets:
            if not n.overlaps(a):
                kept.append(n)
            elif a.subnet_of(n) and a != n:
                kept.extend(n.address_exclude(a))
        nets = kept
    return list(ip.collapse_addresses(nets))

def write(path, nets, header):
    lines = header + [str(n.network_address) if n.prefixlen == 32 else str(n) for n in nets]
    with open(path, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

def main():
    # Any failed download stops the run, so the last good files stay published
    rows = [json.loads(x) for x in fetch(DROP).splitlines() if x.strip()]
    drop = parse("\n".join(r["cidr"] for r in rows if "cidr" in r))
    if not drop:
        sys.exit("Spamhaus DROP came back empty; not updating")
    meta = next((r for r in rows if r.get("type") == "metadata"), {})
    extra = [n for url in EXTRA for n in parse(fetch(url))]
    manual, allowed = read_local("manual_block.txt"), read_local("allowlist.txt")

    now = datetime.now(timezone.utc)
    stamp = meta.get("timestamp")
    when = datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp else "unknown"
    header = [f"# Built {now:%Y-%m-%d %H:%M} UTC",
              f"# Includes Spamhaus DROP ({when}) {meta.get('copyright', '(c) The Spamhaus Project')}"]

    forti = remove_allowed(manual + drop + extra, allowed)
    if len(forti) > FORTI_MAX:
        sys.exit(f"{len(forti)} entries exceeds FortiGate limit of {FORTI_MAX}")

    # SonicWall: your entries first, then the largest DROP ranges, then extras
    sonic = []
    for group in (manual, sorted(drop, key=lambda n: n.prefixlen), extra):
        for n in remove_allowed(group, allowed):
            if not any(n.overlaps(s) for s in sonic):
                sonic.append(n)
    if len(sonic) > SONIC_MAX:
        print(f"SonicWall list trimmed: {len(sonic)} -> {SONIC_MAX}", file=sys.stderr)

    write("fortinet.txt", forti, header)
    write("sonicwall.txt", sonic[:SONIC_MAX], header)
    print(f"fortinet.txt: {len(forti)}  sonicwall.txt: {min(len(sonic), SONIC_MAX)}")

if __name__ == "__main__":
    main()
