#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze_prtg.py — 盤點資料中 PRTG 相關使用情況專項分析
用法: python analyze_prtg.py [盤點資料目錄]   (預設=腳本所在目錄)

跨 6 個 CSV 交叉比對 PRTG / Paessler / NATS / PostgreSQL:
  服務、已裝程式、程序、TCP 監聽、已建立連線、UDP、防火牆規則
"""
import csv, os, sys

BASE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
KEYS = ('prtg', 'paessler', 'nats', 'postgres', 'pgsql')

def load(name):
    path = os.path.join(BASE, name)
    if not os.path.exists(path):
        print(f"!! 缺少檔案: {name}")
        return []
    with open(path, encoding='utf-8-sig') as fh:
        return list(csv.DictReader(fh))

def hit(*fields):
    blob = ' '.join(f or '' for f in fields).lower()
    return any(k in blob for k in KEYS)

def hr(t):
    print("\n" + "=" * 100 + f"\n{t}\n" + "=" * 100)

# 1. 服務
hr("PRTG 相關服務")
for s in load('01_Windows_Services.csv'):
    if hit(s['Name'], s['DisplayName'], s['PathName'], s['Description']):
        print(f"[{s['State']:<7}/{s['StartMode']:<6}] {s['Name']:<26} PID={s['ProcessId']:<6} 帳號={s['StartName']}")
        print(f"    路徑: {s['PathName'][:150]}")

# 2. 已安裝程式
hr("PRTG 相關已安裝程式 (版本/日期)")
for a in load('02_Installed_Applications.csv'):
    if hit(a['DisplayName'], a['Publisher'] or ''):
        print(f"{a['DisplayName']:<40} v={a['DisplayVersion']:<15} 安裝={a['InstallDate']}  {a['Publisher']}")
        print(f"    位置: {a['InstallLocation']}")

# 3. 程序
hr("PRTG 相關程序 (含 Parent PID,可重組程序樹)")
for p in load('03_Running_Processes.csv'):
    if hit(p['ProcessName'], p['ExecutablePath'] or '', p['AssociatedServices'] or ''):
        print(f"PID={p['ProcessId']:<7} PPID={p['ParentProcessId']:<7} {p['ProcessName']:<28} svc={p['AssociatedServices'][:30]}")
        if p['CommandLine']:
            print(f"    cmd: {p['CommandLine'][:140]}")

# 4. TCP 監聽
hr("PRTG 相關 TCP 監聽埠")
for t in load('04_TCP_Listening_Ports.csv'):
    if hit(t['ProcessName'], t['AssociatedServices'] or ''):
        pub = '⚠ 全部介面' if t['LocalAddress'] in ('0.0.0.0', '::') else '特定介面'
        print(f"  {t['LocalPort']:>6} {t['ProcessName']:<28} svc={t['AssociatedServices']:<24} bind={t['LocalAddress']:<14} {pub}")

# 5. 已建立連線
hr("PRTG 相關已建立連線 (可反推監控目標)")
for e in load('05_TCP_Established_Connections.csv'):
    if hit(e['ProcessName'], e['AssociatedServices'] or ''):
        print(f"  {e['ProcessName']:<26} {e['LocalAddress']}:{e['LocalPort']:<6} -> {e['RemoteAddress']}:{e['RemotePort']:<6} svc={e['AssociatedServices']}")

# 6. UDP
hr("PRTG 相關 UDP 端點")
for u in load('06_UDP_Endpoints.csv'):
    if hit(u['ProcessName'], u['AssociatedServices'] or ''):
        print(f"  {u['LocalPort']:>6} {u['ProcessName']:<26} bind={u['LocalAddress']:<14} svc={u['AssociatedServices']}")

# 7. 防火牆
hr("PRTG 相關防火牆規則")
for r in load('07_Firewall_Rules.csv'):
    if hit(r['DisplayName'] or '', r['Program'] or '', r['Description'] or '', r['Name'] or ''):
        en = 'ON ' if r['Enabled'] == 'True' else 'off'
        print(f"  [{en}] {r['Direction'][:3]}/{r['Action'][:5]} prof={r['Profile']:<18} "
              f"{r['Protocol']}/{r['LocalPort'][:14]:<16} remote={r['RemoteAddress'][:12]:<14} {r['DisplayName'][:40]}")
