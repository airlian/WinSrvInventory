#!/usr/bin/env python3
"""Triage the v3 fingerprint sections 23-29 of a WinSrvInventory snapshot.

Usage:  python analysis/analyze_fingerprint.py <inventory-dir>

Pure Python standard library, offline. Prints [OK]/[!] findings with source
file numbers. Heuristic rows (Confidence=Low) are reported as claims to
verify, never as conclusions - same three-state discipline as data_gaps.md.
"""
import csv
import os
import sys

FILES = {
    23: "23_Localization_Identity",
    24: "24_Hardware",
    25: "25_Network_Proxy",
    26: "26_User_Behavior",
    27: "27_System_Security",
    28: "28_Virtualization_Cloud",
    29: "29_Client_Runtime",
}


def load(inventory_dir):
    data = {}
    for num, name in FILES.items():
        path = os.path.join(inventory_dir, name + ".csv")
        rows = []
        if os.path.exists(path):
            with open(path, newline="", encoding="utf-8-sig") as fh:
                rows = [r for r in csv.DictReader(fh) if r.get("Item")]
        data[num] = rows
    return data


def by_item(rows):
    out = {}
    for r in rows:
        out.setdefault(r["Item"], []).append(r)
    return out


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    data = load(argv[1])
    missing = [f"{n}_{FILES[n]}.csv" for n in FILES if not data[n]]
    if missing:
        print("[!] Missing/empty fingerprint sections:", ", ".join(missing))
        print("    Re-run WinSrvInventory.ps1 without -SkipFingerprint.")
        return 1

    loc, hw, net, usr, sec, virt, cli = (data[n] for n in sorted(FILES))
    loc_i, net_i, usr_i, sec_i, virt_i, cli_i = (
        by_item(r) for r in (loc, net, usr, sec, virt, cli)
    )

    print("== 23 Localization / identity (#1-#14) ==")
    for item in ("1_SystemLanguage", "2_CountryRegion", "3_TimeZone", "4_NTPSync",
                 "5_MachineGuid", "6_SQM_MachineId", "7_ProductId", "8_InstallDate",
                 "9_HardwareConfigGuid", "10_SystemBootId", "11_TPM_EndorsementKey",
                 "12_TPM_StorageRootKey", "13_LocalPersistentRandomId"):
        rows = loc_i.get(item)
        if rows and rows[0]["Value"] not in ("Unknown", "Not found"):
            print(f"  [OK] {item}: {rows[0]['Value']}")
        else:
            print(f"  [!] {item}: Unknown (see 23, Confidence={rows[0]['Confidence'] if rows else '?'})")
    for r in loc_i.get("14_HardwareKey_Cert", []):
        print(f"  [!] #14 hardware-key cert {r['Value']} - KSP/TPM unverified (verify in certlm) [23]")

    print("\n== 25 Network / proxy (#33-#47) ==")
    for item in ("39_Clash", "40_SingBox"):
        for r in net_i.get(item, []):
            print(f"  {'[!]' if r['Value'] == 'Detected' else '[OK]'} {item}: {r['Value']} - {r['Detail'][:110]} [25]")
    for r in net_i.get("42_RootCert_NonPublicHeuristic", []):
        if r["Value"] != "None flagged":
            print(f"  [!] #42 non-public/expired root {r['Value']} [25] {r['Detail'][:110]}")
    for r in net_i.get("43_HostsEntry", []):
        if "MATCHES watchlist" in r["Detail"]:
            print(f"  [!] #43 hosts watchlist match: {r['Value']} [25]")
    for item in ("44_RDP", "45_SSH", "46_DomainJoin", "47_AzureADJoin"):
        for r in net_i.get(item, []):
            print(f"  [OK] {item}: {r['Value']} [25]")

    print("\n== 26 User behaviour (#48-#60) ==")
    for item in ("48_KeyboardOps_5s", "49_MouseOps_5s"):
        for r in usr_i.get(item, []):
            print(f"  {'[!]' if 'Not sampled' in r['Value'] else '[OK]'} {item}: {r['Value']} [26]")
    for item in ("50_Uptime", "51_IdleBucket", "52_LockedScreen", "53_OnBattery",
                 "54_RemoteSession", "55_SessionType", "56_LocalUserName", "59_CurrentUserPrivilege"):
        for r in usr_i.get(item, []):
            print(f"  [OK] {item}: {r['Value']} [26]")
    summary = usr_i.get("58_EnvironmentVariable_Summary", [])
    if summary:
        print(f"  [OK] #58 env vars: {summary[0]['Value']} [26]")

    print("\n== 27 System & security (#61-#78) ==")
    for r in sec_i.get("68_SecureBoot", []):
        print(f"  {'[OK]' if r['Value'] == 'True' else '[!]'} SecureBoot: {r['Value']} [27]")
    for r in sec_i.get("70_BitLocker", []):
        print(f"  {'[!]' if 'protection=Off' in r['Detail'] else '[OK]'} BitLocker {r['Value']}: {r['Detail'][:100]} [27]")
    for r in sec_i.get("72_DefenderRealtime", []):
        print(f"  {'[!]' if 'False' in r['Value'] else '[OK]'} Defender realtime: {r['Value']} [27]")
    for r in sec_i.get("73_DefenderTamper", []):
        print(f"  {'[!]' if 'False' in r['Value'] else '[OK]'} Tamper protection: {r['Value']} [27]")
    for r in sec_i.get("74_DefenderSignatures", []):
        print(f"  {'[!]' if 'outOfDate=True' in r['Value'] else '[OK]'} Signatures: {r['Value']} [27]")
    for r in sec_i.get("78_TestSigning", []):
        print(f"  {'[!]' if r['Value'].startswith('ON') else '[OK]'} TestSigning: {r['Value']} [27]")
    for r in sec_i.get("66_DeveloperMode", []):
        if r["Value"].startswith("On"):
            print(f"  [!] Developer mode ON [27]")

    print("\n== 28 Virtualization / cloud (#79-#88) ==")
    for r in virt:
        if r["Item"] != "87_HypervisorFlag" and r["Value"] != "Not detected":
            print(f"  [!] {r['Item']}: {r['Value']} - {r['Detail'][:110]} [28]")
    for r in virt_i.get("87_HypervisorFlag", []):
        print(f"  [OK] HypervisorPresent: {r['Value']} [28]")

    print("\n== 29 Client runtime (#89-#109) ==")
    for r in cli:
        if r["Value"] in ("Detected", "Heuristic flags present", "Possible headless", "Flag for review"):
            print(f"  [!] {r['Item']}: {r['Value']} - {r['Detail'][:110]} [29]")
    for r in cli_i.get("103_NodeVersion", []):
        print(f"  {'[OK]' if r['Value'] not in ('Unknown',) and 'Not installed' not in r['Value'] else '[!]'} Node: {r['Value']} [29]")
    for r in cli_i.get("92_ClientStartupDuration", []):
        if "PROXY" in r["Value"]:
            print(f"  [!] #92 startup duration is a process-age proxy, not a measurement: {r['Value']} [29]")
    if not any(r["Value"] not in ("Not found", "Not running") for r in cli_i.get("89_ClientVersion", [])):
        print("  [!] Client not found/running - #89-#109 are mostly 'Not found' for this target [29]")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
