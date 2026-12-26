#!/usr/bin/env python3
"""Sync Loon rule lists into this repository.

Layers:
1. Daily-updated core rules from Loyalsoldier/surge-rules (built daily 06:30 CST),
   mapped onto blackmatrix7 category names.
2. Per-service category snapshot from blackmatrix7/ios_rule_script
   (archived 2026-11-28; kept as a frozen archive, re-fetched each run so any
   un-archive/update is picked up automatically).
3. Live per-service data from MetaCubeX/meta-rules-dat geosite categories
   (built daily), unioned onto the layer-2 snapshot for common services so
   those categories keep moving after blackmatrix7's archive. AdvertisingLite
   additionally unions ACL4SSR's BanAD list.

A file is only replaced when the download passes validation:
HTTP 200, non-empty, contains rule lines, and line count >= 50% of the
existing local file. Otherwise the old copy is kept.
"""
import json
import os
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "rule", "Loon")
UA = {"User-Agent": "Melocalamus-rule-sync"}

# Loyalsoldier RULE-SET files -> local category name (blackmatrix7 naming)
CORE = {
    "China.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/direct.txt",
    "Proxy.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/proxy.txt",
    "Advertising.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/reject.txt",
    "Lan.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/private.txt",
    "ChinaIPs.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/cncidr.txt",
    "TelegramCIDR.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/telegramcidr.txt",
    "AppleCN.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/apple.txt",
    "GoogleCN.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/google.txt",
    "GFW.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/gfw.txt",
    "GreatFire.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/greatfire.txt",
    "iCloud.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/icloud.txt",
    "TLDNotCN.list": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset/tld-not-cn.txt",
}
# Categories fully replaced by CORE: skip their blackmatrix7 files
# (including _Domain companions, which would duplicate the core ruleset).
CORE_CATEGORIES = {"China", "Proxy", "Advertising", "Lan", "ChinaIPs", "iCloud"}

BLACK_TREE = "https://api.github.com/repos/blackmatrix7/ios_rule_script/git/trees/master?recursive=1"
BLACK_RAW = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/"

# Layer 3: local category file -> MetaCubeX geosite categories (live, daily).
GEOSITE_RAW = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/"
GEOSITE_MAP = {
    "AI_Rules.list": ["category-ai-!cn", "openai", "anthropic", "google-gemini"],
    "Telegram.list": ["telegram"],
    "Twitter.list": ["twitter", "x"],
    "YouTube.list": ["youtube"],
    "Netflix.list": ["netflix"],
    "Disney.list": ["disney"],
    "Spotify.list": ["spotify"],
    "TikTok.list": ["tiktok"],
    "Instagram.list": ["instagram"],
    "Facebook.list": ["facebook"],
    "Google.list": ["google"],
    "Microsoft.list": ["microsoft"],
    "Apple.list": ["apple"],
    "GitHub.list": ["github"],
    "OpenAI.list": ["openai"],
    "Claude.list": ["anthropic"],
    "Gemini.list": ["google-gemini"],
    "Amazon.list": ["amazon"],
    "PayPal.list": ["paypal"],
    "Steam.list": ["steam"],
    "Discord.list": ["discord"],
    "Reddit.list": ["reddit"],
    "Whatsapp.list": ["whatsapp"],
    "Dropbox.list": ["dropbox"],
    "Notion.list": ["notion"],
    "BiliBili.list": ["bilibili"],
    "Alibaba.list": ["alibaba"],
    "Baidu.list": ["baidu"],
    "Tencent.list": ["tencent"],
    "ByteDance.list": ["bytedance"],
    "Adobe.list": ["adobe"],
    "Nvidia.list": ["nvidia"],
    "Intel.list": ["intel"],
    "AMD.list": ["amd"],
    "Samsung.list": ["samsung"],
    "Sony.list": ["sony"],
    "Nintendo.list": ["nintendo"],
    "Epic.list": ["epicgames"],
    "Blizzard.list": ["blizzard"],
    "EA.list": ["ea"],
    "Ubisoft.list": ["ubisoft"],
    "BBC.list": ["bbc"],
    "CNN.list": ["cnn"],
    "Binance.list": ["binance"],
    "Cloudflare.list": ["cloudflare"],
    "Akamai.list": ["akamai"],
    "Line.list": ["line"],
    "Slack.list": ["slack"],
    "Twitch.list": ["twitch"],
    "HBO.list": ["hbo"],
    "Hulu.list": ["hulu"],
}
# Extra rule-set unions: local file -> raw rule list URL.
RULE_UNIONS = {
    "AdvertisingLite.list": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/BanAD.list",
}


def fetch(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        if r.status != 200:
            raise IOError(f"HTTP {r.status}")
        return r.read()


def valid(data, path):
    if not data or len(data) < 16:
        return False
    text = data.decode("utf-8", errors="strict")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines:
        return False
    # rule-set line or domain-set line
    sample = lines[:50]
    ok = any(
        ln.startswith(("DOMAIN", "IP-CIDR", "IP-ASN", "URL-REGEX", "USER-AGENT", "."))
        or ("," not in ln and "." in ln)
        for ln in sample
    )
    if not ok:
        return False
    if os.path.exists(path):
        with open(path, "rb") as f:
            old_lines = sum(1 for _ in f)
        if old_lines > 100 and len(text.splitlines()) < old_lines * 0.5:
            return False
    return True


def save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        with open(path, "rb") as f:
            if f.read() == data:
                return "unchanged"
    with open(path, "wb") as f:
        f.write(data)
    return "updated"


def geosite_rules(text):
    """Convert MetaCubeX geosite lines to Loon rule-set lines."""
    rules = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("+."):
            rules.append("DOMAIN-SUFFIX," + ln[2:])
        elif ln.startswith("keyword:"):
            rules.append("DOMAIN-KEYWORD," + ln[len("keyword:"):])
        elif ln.startswith("regexp:"):
            continue  # geosite regexps are domain regexps, not URL regexps
        elif "," not in ln and "." in ln:
            rules.append("DOMAIN," + ln)
    return rules


# Files refreshed from blackmatrix7 this run. Geosite/rule unions onto
# these start from a fresh snapshot each day, so unioning is safe. A file
# with no snapshot base (e.g. AI_Rules.list) must be rebuilt instead,
# otherwise rules removed upstream linger forever and the file only grows.
REFRESHED = set()


def rebuild_rules(path, rules, note):
    """Replace a file with exactly `rules`, keeping the old copy if the
    new set looks truncated (<50% of the existing line count)."""
    lines = [f"# {note}"] + sorted(set(rules))
    data = ("\n".join(lines) + "\n").encode()
    if os.path.exists(path):
        with open(path, "rb") as f:
            old_lines = sum(1 for _ in f)
        if old_lines > 100 and len(lines) < old_lines * 0.5:
            print(f"keep old (rebuild too small): {path}")
            return "kept_old"
    return save(path, data)


def union_rules(path, new_rules, note):
    """Append rules not already present in the local file. Returns save() result."""
    existing = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            existing = f.read().splitlines()
    seen = {ln.strip() for ln in existing}
    added = [r for r in new_rules if r not in seen]
    if not added:
        return "unchanged"
    lines = existing + [f"# {note}"] + sorted(set(added))
    return save(path, ("\n".join(lines) + "\n").encode())


def main():
    stats = {"updated": 0, "unchanged": 0, "kept_old": 0, "failed": 0}

    # Layer 2 first (snapshot), so core rules overwrite where they overlap.
    try:
        tree = json.loads(fetch(BLACK_TREE))
        paths = [
            t["path"]
            for t in tree.get("tree", [])
            if t["path"].startswith("rule/Loon/")
            and t["path"].endswith(".list")
            and t["path"].count("/") == 3
        ]
    except Exception as e:
        print(f"blackmatrix7 tree fetch failed: {e}", file=sys.stderr)
        paths = []
    print(f"blackmatrix7 Loon files: {len(paths)}")

    def sync_one(p):
        category = p.split("/")[2]
        if category in CORE_CATEGORIES:
            return None
        dest = os.path.join(OUT, os.path.basename(p))
        try:
            data = fetch(BLACK_RAW + p)
            if not valid(data, dest):
                print(f"keep old (invalid): {p}")
                return "kept_old"
            REFRESHED.add(os.path.basename(p))
            return save(dest, data)
        except Exception as e:
            print(f"failed: {p}: {e}", file=sys.stderr)
            return "failed"

    with ThreadPoolExecutor(max_workers=16) as pool:
        for result in pool.map(sync_one, paths):
            if result:
                stats[result] += 1

    # Layer 1: daily core.
    for name, url in CORE.items():
        dest = os.path.join(OUT, name)
        try:
            data = fetch(url)
            if not valid(data, dest):
                stats["kept_old"] += 1
                print(f"keep old (invalid core): {name}")
                continue
            stats[save(dest, data)] += 1
        except Exception as e:
            stats["failed"] += 1
            print(f"failed core: {name}: {e}", file=sys.stderr)

    # Layer 3: live geosite data unioned onto common service categories.
    def sync_geosite(item):
        name, categories = item
        dest = os.path.join(OUT, name)
        rules = []
        for cat in categories:
            try:
                rules += geosite_rules(fetch(GEOSITE_RAW + cat + ".list").decode())
            except Exception as e:
                print(f"failed geosite {cat}: {e}", file=sys.stderr)
                return "failed"
        if not rules:
            return "failed"
        note = "Live additions from MetaCubeX/meta-rules-dat geosite"
        if name in REFRESHED:
            result = union_rules(dest, rules, note)
        else:
            result = rebuild_rules(dest, rules, note)
        # Keep a _Domain companion (domain-set) in step when one exists.
        domain_dest = dest[:-len(".list")] + "_Domain.list"
        if os.path.exists(domain_dest):
            suffixes = ["." + r.split(",", 1)[1] for r in rules
                        if r.startswith("DOMAIN-SUFFIX,")]
            union_rules(domain_dest, suffixes,
                        "Live additions from MetaCubeX/meta-rules-dat geosite")
        return result

    with ThreadPoolExecutor(max_workers=16) as pool:
        for result in pool.map(sync_geosite, GEOSITE_MAP.items()):
            stats[result] += 1

    for name, url in RULE_UNIONS.items():
        dest = os.path.join(OUT, name)
        try:
            text = fetch(url).decode()
            rules = [ln.strip() for ln in text.splitlines()
                     if ln.strip() and not ln.startswith("#")
                     and ln.startswith(("DOMAIN", "IP-CIDR", "URL-REGEX", "USER-AGENT"))]
            note = f"Live additions from {url}"
            if name in REFRESHED:
                stats[union_rules(dest, rules, note)] += 1
            else:
                stats[rebuild_rules(dest, rules, note)] += 1
        except Exception as e:
            stats["failed"] += 1
            print(f"failed union {name}: {e}", file=sys.stderr)

    print(json.dumps(stats))
    # Fail the run only if core rules could not be fetched at all and
    # no local copy exists yet.
    missing = [n for n in CORE if not os.path.exists(os.path.join(OUT, n))]
    if missing:
        print(f"missing core files: {missing}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
