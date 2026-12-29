#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze_persistence.py — 進階盤點(09 排程任務 + 10 啟動項)持久化分析
用法: python analyze_persistence.py [盤點資料目錄] [allowlist.txt]
      (預設: 目錄=腳本所在目錄; allowlist=腳本所在目錄/allowlist.txt)

三層流程(經 2026-12-16 實測校準):
  L1 讀取內建啟發式旗標(ReviewFlag),自動抑制微軟 rundll32 系統排程誤報
  L2 補旗標抓不到的 6 類缺口(存密碼/跨帳號/使用者腳本/殭屍任務...)
  L3 比對 allowlist(已人工確認的自製/正當項目),輸出真正待查清單
"""
import csv, os, re, sys
from datetime import datetime

BASE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
ALLOWLIST = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'allowlist.txt')

def load(name):
    path = os.path.join(BASE, name)
    if not os.path.exists(path):
        print(f"!! 缺少檔案: {name}(此目錄不是進階盤點?)")
        return []
    with open(path, encoding='utf-8-sig') as fh:
        return list(csv.DictReader(fh))

def hr(t):
    print("\n" + "=" * 96 + f"\n{t}\n" + "=" * 96)

# ---- allowlist: 每行 type|name|說明(type=task|startup|any) ----
allow = {}
if os.path.exists(ALLOWLIST):
    with open(ALLOWLIST, encoding='utf-8') as fh:
        for ln in fh:
            ln = ln.strip()
            if not ln or ln.startswith('#'):
                continue
            parts = [p.strip() for p in ln.split('|')]
            if len(parts) >= 2:
                typ, name = parts[0].lower(), parts[1].lower()
                note = parts[2] if len(parts) > 2 else ''
                allow.setdefault(name, (typ, note))

def allowed(kind, name):
    hit = allow.get(name.lower())
    if hit and hit[0] in (kind, 'any'):
        return hit[1]
    return None

def user_writable(path):
    p = path.lower()
    return any(k in p for k in ('\\users\\', 'appdata', '\\temp', '\\public', 'programdata'))

def sys32(path):
    p = path.lower()
    return '%windir%\\system32' in p or 'windows\\system32' in p or 'windows\\syswow64' in p

now = datetime.now()
CURRENT_USER = os.getlogin().lower() if os.name == 'nt' else ''

tasks = load('09_Scheduled_Tasks.csv')
startup = load('10_Startup_Items.csv')
if not tasks and not startup:
    sys.exit("兩個新檔案都讀不到,結束")

# ================= L1 統計 =================
if tasks:
    import collections
    hr("L0 統計")
    print(f"排程任務 {len(tasks)} 筆 | 狀態 {dict(collections.Counter(t['State'] for t in tasks))}")
    print(f"RunLevel {dict(collections.Counter(t['RunLevel'] for t in tasks))} | LogonType {dict(collections.Counter(t['LogonType'] for t in tasks))}")
    print(f"內建旗標: {dict(collections.Counter(t['ReviewFlag'] for t in tasks))}")

# ================= L1 旗標 + 誤報抑制 =================
if tasks:
    hr("L1 內建 ReviewFlag 複審(誤報自動歸類)")
    ms, real = [], []
    for t in tasks:
        if t['ReviewFlag'] != 'Review':
            continue
        act = (t['Actions'] or '').lower()
        exe = act.split('arguments')[0]
        is_ms_task = t['TaskPath'].lower().startswith('\\microsoft\\windows') and sys32(act) and 'dll' in act
        (ms if is_ms_task else real).append(t)
    print(f"  微軟系統rundll32排程(誤報,僅計數): {len(ms)} 筆")
    for t in real:
        note = allowed('task', t['TaskName'])
        tag = f"  [確認OK] {note}" if note else "  ⚠ 待查"
        print(f"  [{t['State'][:3]}|{t['RunLevel'][:7]}] {t['TaskFullName']}{tag}")
        print(f"      act : {(t['Actions'] or '')[:140]}")
        print(f"      why : {t['ReviewReasons']}")

# ================= L2 旗標抓不到的缺口 =================
GAPS = []
if tasks:
    hr("L2 啟發式漏網檢查(6 類)")
    for t in tasks:
        name, act, path = t['TaskName'], (t['Actions'] or ''), t['TaskPath']
        hits = []
        if t['LogonType'] == 'Password':
            hits.append("存密碼執行(S4U外唯一可離線跑的身分,密碼可被本機解密)")
        if t['PrincipalUserId'] and CURRENT_USER and t['PrincipalUserId'].lower() not in (CURRENT_USER, 'system', '') \
           and path.lower().startswith('\\') and not path.lower().startswith('\\microsoft'):
            hits.append(f"以其他帳號執行: {t['PrincipalUserId']}")
        if act and user_writable(act) and not sys32(act):
            hits.append("執行檔/腳本在使用者可寫路徑")
        try:
            missed = int(t['NumberOfMissedRuns'] or 0)
        except ValueError:
            missed = 0
        if t['Enabled'] == 'True' and missed > 10000:
            hits.append(f"殭屍任務(錯過{missed}次仍啟用)")
        if t['Hidden'] == 'True' and t['Enabled'] == 'True' and not path.lower().startswith('\\microsoft'):
            hits.append("隱藏+啟用+非微軟路徑")
        if t['RunLevel'] == 'Highest' and user_writable(act.lower()):
            hits.append("最高權限+可寫路徑 = 提權持久化理想目標")
        if hits and not allowed('task', name):
            GAPS.append(('task', t['TaskFullName'], hits,
                         f"user={t['PrincipalUserId'] or t['PrincipalGroupId']} state={t['State']} act={act[:130]}"))
    if not GAPS:
        print("  (全數通過或已被 allowlist 覆蓋)")

seen_startup = set()
for s in startup:
    hits = []
    if user_writable(s['Command']):
        hits.append("自啟程式在使用者可寫路徑")
    if '--hidden' in s['Command'].lower() or '/min' in s['Command'].lower():
        hits.append("隱身啟動")
    key = s['Name'].lower()
    if key in seen_startup:
        continue  # HKCU 與 HKU\<SID> 重複列舉屬正常,去重
    seen_startup.add(key)
    if hits and not allowed('startup', s['Name']):
        GAPS.append(('startup', f"{s['Name']} ({s['User']})", hits, s['Command'][:130]))

if GAPS:
    print(f"\n  ⚠ {len(GAPS)} 筆需人工確認:")
    for kind, name, hits, extra in GAPS:
        print(f"  [{kind}] {name}")
        for h in hits:
            print(f"      - {h}")
        print(f"      {extra}")
else:
    print("\n  ✅ 無待查項")

# ================= L3 結論 =================
hr("L3 判讀指引")
print("""  - [確認OK]=allowlist 已登記(自製工具/已驗簽軟體),只需在版本變更時覆核
  - 待查項的驗證程序見 verify_software.md(簽章→內嵌中繼資料→連線對照)
  - 盲區提醒: 路由器 port-forward、BIOS/韌體、WSL 內 cron 不在本盤點範圍
  - 網路判讀: RFC1918(192.168.x/10.x)≠可信任,跨站點私人位段(如站點間 192.168.1.x)
    仍應確認連線目的是否為預期服務""")
