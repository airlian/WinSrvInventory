#!/usr/bin/env python3
"""Cross-file deep-dive for a WinSrvInventory snapshot (techniques T1-T12).

Usage: python analysis/deep_dive_last_run.py <inventory-dir>

Pure stdlib, offline. Prints evidence tables only; interpretation lives in
the human-written report. Works with -SkipForensics snapshots (01-10 + 23-29)
and degrades gracefully when forensics sections are absent.
"""
import csv
import ipaddress
import os
import re
import sys
from collections import Counter, defaultdict


def load(base, name):
    path = os.path.join(base, name)
    if not os.path.exists(path):
        return None
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def hr(t):
    print("\n" + "=" * 100 + f"\n{t}\n" + "=" * 100)


def fp(rows, item):
    return [r for r in (rows or []) if r.get("Item") == item]


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    base = os.path.abspath(argv[1])
    S = {}
    for n in ("00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
              "23", "24", "25", "26", "27", "28", "29"):
        S[n] = load(base, sorted(f for f in os.listdir(base) if f.startswith(n + "_") and f.endswith(".csv"))[0]) \
            if any(f.startswith(n + "_") and f.endswith(".csv") for f in os.listdir(base)) else None

    # ---------- T1 completeness ----------
    hr("T1 Completeness / degradation")
    expected = [f"{n}_*" for n in ("00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
                                    "23", "24", "25", "26", "27", "28", "29")]
    for n in ("00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
              "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29"):
        present = any(f.startswith(n + "_") for f in os.listdir(base))
        cnt = len(S[n]) if S.get(n) is not None else "-"
        print(f"  {n}: {'present ' if present else 'MISSING'} rows={cnt}")
    err = os.path.join(base, "99_Inventory_Errors.log")
    print("  99 errors:", open(err, encoding="utf-8-sig").read().strip().replace("\n", " | ") if os.path.exists(err) else "no file")

    # ---------- T2 consistency ----------
    hr("T2 Consistency: boot / timezone / domain (23 vs 26 vs 27 vs 25)")
    r23, r26, r27, r25 = S["23"], S["26"], S["27"], S["25"]
    for item in ("10_SystemBootId",):
        print("  23", item, fp(r23, item)[0]["Value"] if fp(r23, item) else "?")
    for item in ("50_Uptime", "51_IdleBucket", "52_LockedScreen", "48_KeyboardOps_5s", "49_MouseOps_5s"):
        print("  26", item, fp(r26, item)[0]["Value"] if fp(r26, item) else "?")
    for item in ("63_WindowsStarted", "46_DomainJoin", "47_AzureADJoin"):
        rows = fp(r27 if item.startswith("63") else r25, item)
        print("  ", item, rows[0]["Value"] if rows else "?")
    for r in fp(r23, "4_NTPSync"):
        print("  23 4_NTPSync:", r["Detail"][:180])

    # ---------- T3 hardware x virtualization ----------
    hr("T3 Hardware x virtualization (24 + 28 + 25 adapters)")
    for r in (S["24"] or []):
        if r["Item"] in ("27_BIOS_Vendor", "28_BIOS_Model", "30_SMBIOS_Type1_System"):
            print("  ", r["Item"], "=", r["Value"], "|", r["Detail"][:80])
    for r in S["28"] or []:
        print("  ", r["Item"], "=", r["Value"], "|", r["Detail"][:110])
    print("  MAC OUI inventory:")
    for r in fp(r25, "33_Interface"):
        print("   ", r["Value"], "|", r["Detail"][:110])

    # ---------- T4 service-PID-process join + listener x firewall ----------
    hr("T4a Service <-> process PID join (01 vs 03)")
    procs = {p["ProcessId"]: p for p in (S["03"] or [])}
    running = [s for s in (S["01"] or []) if s["State"] == "Running" and s.get("ProcessId", "0") != "0"]
    unmatched = [s for s in running if s["ProcessId"] not in procs]
    print(f"  Running services with PID: {len(running)}, PID not found in 03: {len(unmatched)}")
    for s in unmatched[:10]:
        print("   UNMATCHED", s["Name"], "pid", s["ProcessId"])
    nonsys = [s for s in S['01'] or [] if s['State'] == 'Running' and not any(k in s['StartName'].upper() for k in ('SYSTEM', 'LOCALSERVICE', 'NETWORKSERVICE'))]
    print(f"  Non-SYSTEM running services: {len(nonsys)}")
    for s in nonsys:
        print(f"    {s['Name']} ({s['StartName']}) {s['PathName'][:110]}")

    hr("T4b Listener x firewall coverage (04 vs 07, enabled inbound Allow)")
    rules = [r for r in (S["07"] or []) if r["Enabled"] == "True" and r["Direction"] == "Inbound" and r["Action"] == "Allow"]
    # Blanket rules: no port/program/package/service scoping at all.
    blanket = [r for r in rules if r["LocalPort"] == "Any" and r["Program"] in ("Any", "") and not r.get("Package") and r["Service"] == "Any"]
    print(f"  Blanket inbound-Allow rules (LocalPort/Program/Package/Service all Any): {len(blanket)}")
    for r in blanket:
        print(f"    BLANKET {r['Profile']} remote={r['RemoteAddress']} local={r['LocalAddress']} :: {r['DisplayName']}")
    listeners = {}
    for ln in S["04"] or []:
        listeners.setdefault(ln["LocalPort"], []).append(ln)
    for port, lns in sorted(listeners.items(), key=lambda kv: int(kv[0])):
        specific = [r for r in rules if r["LocalPort"] == port]
        bind = "ALL-IFACE" if any(x["LocalAddress"] in ("0.0.0.0", "::") for x in lns) else "specific"
        print(f"  {port:>6} {bind:<10} {lns[0]['ProcessName']:<22} port_specific_rules={len(specific)} "
              f"profiles={sorted(set(r['Profile'] for r in specific))} remotes={sorted(set(r['RemoteAddress'] for r in specific))} "
              f"progs={sorted(set((r['Program'] or 'Any')[:45] for r in specific))[:3]}")
    print("  08 profiles:", [(r["Name"], r["DefaultInboundAction"], r["LogBlocked"], r["LogAllowed"]) for r in (S["08"] or [])])

    # ---------- T5 external connections ----------
    hr("T5 External established connections by process (05, joined to 03 command line)")
    def is_private(ip):
        try:
            a = ipaddress.ip_address(ip)
            return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
        except ValueError:
            return True
    ext = defaultdict(list)
    for c in S["05"] or []:
        if not is_private(c["RemoteAddress"]):
            ext[c["ProcessName"]].append(f"{c['LocalAddress']}:{c['LocalPort']}->{c['RemoteAddress']}:{c['RemotePort']}")
    for proc, lst in sorted(ext.items(), key=lambda kv: -len(kv[1])):
        cmd = next((p["CommandLine"] for p in (S["03"] or []) if p["ProcessName"] == proc and p["CommandLine"]), "")
        print(f"  {proc}: {len(lst)}  {lst[:4]}")
        if cmd:
            print(f"      cmd: {cmd[:160]}")

    # ---------- T6 admin vs effective token ----------
    hr("T6 Admin group membership vs effective token (26 #57 vs #59/#60)")
    for r in fp(r26, "57_AdminUser"):
        print("   admin member:", r["Value"], "|", r["Detail"][:70])
    for item in ("56_LocalUserName", "59_CurrentUserPrivilege"):
        print("  ", item, fp(r26, item)[0]["Value"] if fp(r26, item) else "?")
    print("   groups:", ", ".join(r["Value"] for r in fp(r26, "60_Group")))

    # ---------- T7 SecurityCenter productState ----------
    hr("T7 SecurityCenter productState decode (heuristic bytes) vs 27 #71-#74")
    for r in fp(r27, "75_ThirdPartySecurity"):
        try:
            ps = int(r["Detail"].split("productState=")[1].split()[0])
            print(f"   {r['Value']}: productState={ps} (0x{ps:05x}) high={ps >> 16} mid={(ps >> 8) & 0xFF} low={ps & 0xFF}")
        except Exception as e:
            print("   decode fail", r, e)
    for item in ("71_DefenderService", "72_DefenderRealtime", "73_DefenderTamper", "74_DefenderSignatures"):
        for r in fp(r27, item):
            print("   ", item, "=", r["Value"], "|", r["Detail"][:100])

    # ---------- T8 persistence corroboration ----------
    hr("T8 Persistence corroboration (09/10 vs 03 running vs 05 external)")
    for r in (S["09"] or []) + (S["10"] or []):
        if r.get("ReviewFlag") == "Review":
            name = r.get("TaskFullName") or r.get("Name")
            running = any(p["ProcessName"] in (name or "") or (name or "").lower() in (p["ExecutablePath"] or "").lower()
                         for p in (S["03"] or []))
            print(f"   REVIEW {name}: running_now={running} :: {str(r.get('Actions') or r.get('Command'))[:130]}")

    # ---------- T9 root-cert dedupe ----------
    hr("T9 Root-cert #42 dedupe (25, by thumbprint)")
    uniq = {}
    for r in fp(r25, "42_RootCert_NonPublicHeuristic"):
        uniq.setdefault(r["Value"], r)
    print(f"   rows={len(fp(r25, '42_RootCert_NonPublicHeuristic'))} unique_thumbs={len(uniq)}")
    for th, r in uniq.items():
        print(f"   {th} {r['Detail'][:150]}")

    # ---------- T10 client presence ----------
    hr("T10 Client (Claude) presence across files")
    hits = Counter()
    for n, key in (("02", "DisplayName"), ("03", "ProcessName"), ("09", "TaskName"), ("10", "Command")):
        hits[n] = sum(1 for r in (S[n] or []) if "claude" in str(r.get(key, "")).lower()
                      or "claude" in str(r.get("ExecutablePath", "")).lower())
    print("   hits:", dict(hits))
    for item in ("89_ClientVersion", "93_ClientAutoStart", "100_ClientDataDir", "102_SecureStorage", "103_NodeVersion", "104_ElectronVersion"):
        print("   29", item, fp(S["29"], item)[0]["Value"] if fp(S["29"], item) else "?")

    # ---------- T11 install-date clustering ----------
    hr("T11 Install-date clustering (02)")
    print("   top dates:", Counter(a.get("InstallDate") for a in (S["02"] or [])).most_common(6))
    print("   Unknown publisher:", sum(1 for a in (S["02"] or []) if not a.get("Publisher")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
