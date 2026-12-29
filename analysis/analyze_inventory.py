#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze_inventory.py — ServerInventory CSV 全量分析
用法: python analyze_inventory.py [盤點資料目錄]   (預設=腳本所在目錄)

讀取 00~08 開頭的盤點 CSV,輸出:
  服務狀態 / 第三方服務 / 應用程式與發布者 / 程序 / TCP 監聽 (含綁定範圍)
  對外連線 / UDP / 防火牆規則統計與 Public+Any 高風險入站規則
"""
import csv, collections, os, sys

BASE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))

def load(name):
    path = os.path.join(BASE, name)
    if not os.path.exists(path):
        print(f"!! 缺少檔案: {name}")
        return []
    with open(path, encoding='utf-8-sig') as fh:
        return list(csv.DictReader(fh))

def hr(title):
    print("\n" + "=" * 90 + f"\n{title}\n" + "=" * 90)

# ---------- 服務 ----------
svcs = load('01_Windows_Services.csv')
hr("服務 (Services)")
print("狀態:", dict(collections.Counter(s['State'] for s in svcs)))
print("啟動方式:", dict(collections.Counter(s['StartMode'] for s in svcs)))
nonms = [s for s in svcs if s['State'] == 'Running' and s['PathName']
         and 'windows' not in s['PathName'].lower()[:25]]
seen = set()
print("\n執行中且非系統路徑的服務:")
for s in nonms:
    key = s['PathName'].lower().split(' ')[0]
    if key not in seen:
        seen.add(key)
        print(f"  {s['Name']:<28} {s['DisplayName'][:35]:<37} {s['PathName'][:90]}")
print("\n以一般使用者帳號執行的服務 (非 SYSTEM/LocalService/NetworkService):")
for s in svcs:
    sn = s['StartName']
    if sn and not any(k in sn.upper() for k in ('SYSTEM', 'LOCALSERVICE', 'NETWORKSERVICE', 'SERVICE', 'UMFD')):
        print(f"  {s['Name']:<35} {s['State']:<8} {s['StartMode']:<7} {sn}")

# ---------- 應用程式 ----------
apps = load('02_Installed_Applications.csv')
hr("應用程式 (Installed Applications)")
print(f"總數: {len(apps)}")
print("Top 發布者:", collections.Counter((a['Publisher'] or 'Unknown') for a in apps).most_common(12))
KW = ['backup', 'sql', 'prtg', 'docker', 'java', 'python', 'node', 'agent', 'antivirus',
      'defender', 'snmp', 'zabbix', 'nagios', 'grafana', 'teamviewer', 'anydesk',
      'rustdesk', 'ssh', 'chrome', 'firefox', 'office', 'visual', 'remote', 'postgres']
hits = sorted(set(a['DisplayName'] for a in apps if any(k in a['DisplayName'].lower() for k in KW)))
print("\n重點應用程式:")
for h in hits:
    print("  ", h)

# ---------- 程序 ----------
procs = load('03_Running_Processes.csv')
hr("程序 (Processes)")
print(f"總數: {len(procs)}")
print("Top:", collections.Counter(p['ProcessName'] for p in procs).most_common(15))

# ---------- TCP 監聽 ----------
tcp = load('04_TCP_Listening_Ports.csv')
hr("TCP 監聽埠 (含綁定範圍)")
byport = collections.defaultdict(set)
for t in tcp:
    byport[(t['LocalPort'], t['ProcessName'])].add(t['LocalAddress'])
for (port, pname), addrs in sorted(byport.items(), key=lambda x: int(x[0][0]) if x[0][0].isdigit() else 0):
    public = any(a in ('0.0.0.0', '::') for a in addrs)
    flag = '⚠ 全部介面' if public else '僅本機/特定介面'
    print(f"  {port:>6} {pname:<30} {flag:<16} {sorted(addrs)}")

# ---------- 已建立連線 ----------
est = load('05_TCP_Established_Connections.csv')
hr("已建立連線 (Established)")
print("依程序:", collections.Counter(e['ProcessName'] for e in est).most_common(10))
LOCAL = ('127.', '::1', '192.168.', '10.', '172.16', '172.2', '172.3', 'fe80')
ext = [e for e in est if not e['RemoteAddress'].startswith(LOCAL)]
print(f"\n對外 (非內網) 連線 {len(ext)} 條:")
for e in ext:
    print(f"  {e['ProcessName']:<28} {e['LocalAddress']}:{e['LocalPort']:<6} -> {e['RemoteAddress']}:{e['RemotePort']}")

# ---------- UDP ----------
udp = load('06_UDP_Endpoints.csv')
hr("UDP 端點")
print("依程序:", collections.Counter(u['ProcessName'] for u in udp).most_common(10))

# ---------- 防火牆 ----------
fw = load('07_Firewall_Rules.csv')
hr("防火牆規則")
print("啟用/方向/動作 統計:",
      {(k[0], k[1], k[2]): v for k, v in
       collections.Counter((r['Enabled'], r['Direction'], r['Action']) for r in fw).items()})
enabled_in = [r for r in fw if r['Enabled'] == 'True' and r['Direction'] == 'Inbound' and r['Action'] == 'Allow']
print(f"生效的入站允許規則: {len(enabled_in)}")
print("\nTop 程式:")
for p, c in collections.Counter((r['Program'] or '(any)') for r in enabled_in).most_common(15):
    print(f"  {c:>3} {p[:100]}")
risky = [r for r in enabled_in if r['RemoteAddress'] in ('Any', '') and 'Public' in (r['Profile'] or '')]
print(f"\n⚠ Public profile + Remote=Any 的入站允許規則: {len(risky)}")
for r in risky:
    print(f"  {r['DisplayName'][:45]:<47} {r['Protocol']}/{r['LocalPort'][:20]:<22} {r['Program'][:60]}")

# ---------- 防火牆設定檔 ----------
prof = load('08_Firewall_Profiles.csv')
if prof:
    hr("防火牆設定檔")
    for p in prof:
        print(f"  {p['Name']:<8} 預設入站={p['DefaultInboundAction']} 預設出站={p['DefaultOutboundAction']} "
              f"記錄封鎖={p['LogBlocked']} 記錄允許={p['LogAllowed']}")
