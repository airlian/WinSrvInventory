#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
client_security_review.py — 客戶交付三題盤點分析(服務/程序、埠/連線、排程/啟動)
用法: python client_security_review.py <盤點目錄> > report.txt
輸出人工判讀用原始素材:Q1 服務路徑/程序偽裝指標;Q2 全介面監聽/對外連線;
Q3 非微軟排程/啟動/深度持久化/簽章異常;Qx 補充(軟體表/DNS/帳號/負載/基線/事件)。
"""
import csv, collections, sys
D=sys.argv[1]
def rows(f):
    try:
        with open(D+'/'+f,encoding='utf-8-sig') as fh: return list(csv.DictReader(fh))
    except FileNotFoundError:
        return []
def hr(t): print("\n"+"="*96+f"\n{t}\n"+"="*96)

procs=rows('03_Running_Processes.csv')
svcs=rows('01_Windows_Services.csv')

hr("Q1a 服務:非系統路徑/可疑啟動")
for s in svcs:
    p=s['PathName'] or ''
    lp=p.lower()
    if s['State']=='Running' and lp and not (lp.startswith(('c:\\windows','"%program','c:\\program files'))):
        print(f"  [非標準路徑] {s['Name'][:24]:<26} acct={s['StartName'][:26]:<28} {p[:100]}")
# PATH 環境注入(偽裝常用):比對映像名 vs 路徑
print("\nQ1b 程序:路徑空白(權限不足)與 PATH 劫持候選")
blank=[p for p in procs if not p['ExecutablePath'] and p['ProcessName'] not in ('System Idle Process','System')]
print(f"  路徑空白(需管理權限): {len(blank)} 個:", sorted(set(p['ProcessName'] for p in blank))[:15])
# svchost 數量
sv=collections.Counter(p['ProcessName'].lower() for p in procs)
print(f"  svchost={sv.get('svchost.exe')} 已知系統名占比 check...")
# 名稱模仿可疑 (雙字母/典型誤植)
known=set('''svchost.exe system registry smss.exe csrss.exe wininit.exe wininit services.exe lsass.exe lsaiso.exe
spoolsv.exe lsm.exe dllhost.exe conhost.exe rundll32.exe taskhostw.exe explorer.exe sihost.exe runtimebroker.exe
searchindexer.exe searchprotocolhost.exe wmiprvse.exe wmiprvsw.exe fontsrv.exe fontdrvhost.exe logonui.exe
winlogon.exe securityhealthsystray.exe securityhealthservice.exe msmpeng.exe mses.exe smartscreen.exe
dashost.exe jhi_service.exe umodhelper.exe wudfhost.exe svchost.exe_r smartscreen.exe taskhost.exe
ccxpvcm.exe backgroundtaskhost.exe startmenuexperiencehost.exe shellhost.exe shellcommonhost.exe
applicationframehost.exe lockapp.exe textinputhost.exe widgets.exe outlook.exe teams.exe ms-teams.exe
chrome.exe msedge.exe msedgewebview2.exe conhost.exe explorer.exe postgres.exe nats-server.exe
prtg server.exe prtg probe.exe prtg_database_server.exe googlecharts.exe googledrivesync.exe fshoster32.exe
fshoster64.exe remoting_host.exe remoting_network.exe vmware-authd.exe vmms.exe vmnat.exe
vmnat.exe vmuser.exe vmware-usbarbitrator64.exe vmware-usbarbitrator.exe vmware-converter-server.exe
vmware-converter-worker.exe vmware-converter.exe vmware-usbarbitrator.exe vmcompute.exe vmsp.exe
hpqtra08.exe applepushserviced.exe itunes.exe'''.split())
sus=[p for p in procs if p['ProcessName'].lower() not in known and not p['ProcessName'].lower().endswith('.exe') is False]
unk=collections.Counter(p['ProcessName'] for p in procs if p['ProcessName'].lower() not in known)
print("\nQ1c 非已知清單程序名(需逐項確認是否為第三方正當程式):")
for n,c in unk.most_common(40): print(f"   {c:>3}x {n}")

hr("Q2 監聽埠:全部介面者")
for t in rows('04_TCP_Listening_Ports.csv'):
    if t['LocalAddress'] in ('0.0.0.0','::'):
        print(f"  {t['LocalPort']:>6} {t['ProcessName'][:28]:<30} {t['AssociatedServices'][:24]}")
hr("Q2 對外連線")
LOCAL=('127.','::1','192.168.','10.','172.16','172.17','172.18','172.19','172.2','172.3','fe80','169.254','::ffff:127','0.0.0.0')
for e in rows('05_TCP_Established_Connections.csv'):
    r=e['RemoteAddress']
    if not r.startswith(LOCAL):
        print(f"  {e['ProcessName'][:26]:<28} -> {r}:{e['RemotePort']:<6}")

hr("Q3 排程:非微軟+旗標")
for t in rows('09_Scheduled_Tasks.csv'):
    if t['ReviewFlag']=='Review' or not t['TaskPath'].lower().startswith('\\microsoft'):
        print(f"  [{'R' if t['ReviewFlag']=='Review' else ' '}|{t['State'][:3]}] {t['TaskPath'][:30]:<32}{t['TaskName'][:34]:<36} {(t['Actions'] or '')[:90]}")
hr("Q3 啟動項")
for s in rows('10_Startup_Items.csv'):
    f='⚠' if s['ReviewFlag']=='Review' else ' '
    print(f"  {f} {s['Name'][:32]:<34} {s['Command'][:90]}")

hr("Q3 補:15 持久化非 registry Run 段")
for r in rows('15_Persistence_Full.csv'):
    if r['Kind']!='Registry':
        print(f"  {r['Kind']:<10} {r['Name'][:50]:<52} {r['Value'][:60]}")

hr("Q1 補:13 簽章異常")
for b in rows('13_Binary_Forensics.csv'):
    if b['Found']=='OK' and b['SigStatus'] not in ('Valid',''):
        print(f"  {b['SigStatus']:<11} {b['Sources'][:26]:<28} {b['Path'][:90]}")
miss=[b for b in rows('13_Binary_Forensics.csv') if b['Found']=='MISSING']
print(f"  MISSING(規則引用但檔案不存在): {len(miss)}")
for b in miss[:10]: print(f"     {b['Sources'][:20]:<22} {b['Path'][:85]}")


def rows(f):

    try:

        with open(D+'/'+f,encoding='utf-8-sig') as fh: return list(csv.DictReader(fh))

    except: return []

print("== 03: 執行檔在使用者/可寫/非標準路徑 ==")

for p in rows('03_Running_Processes.csv'):

    ep=(p['ExecutablePath'] or '').lower()

    if ep and any(k in ep for k in ('\\users\\','\\programdata\\','\\temp','c:\\windows\\temp','appdata')) and 'windowsapps' not in ep and 'defender' not in ep:

        print(f"  {p['ProcessName']:<30} {p['ExecutablePath'][:100]}")

print("\n== 03: svchost 是否服務化正常(命令列) ==")

sv=[p for p in rows('03_Running_Processes.csv') if p['ProcessName'].lower()=='svchost.exe']

nocom=[p for p in sv if not (p['CommandLine'] or '')]

print(f"  svchost {len(sv)} 個, 命令列空白(權限不足) {len(nocom)}")

print("\n== 02: 已安裝軟體總表 ==")

for a in rows('02_Installed_Applications.csv'):

    n=a['DisplayName']

    if n and not any(k in n.lower() for k in ('visual c++','runtime','redistributable','language','feature on demand','sdk','windows','kb','hotfix')):

        print(f"  {n[:55]:<57} {(a['DisplayVersion'] or '')[:15]}")

print("\n== 12: 12_Dns_Resolutions(所有) ==")

for r in rows('12_Dns_Resolutions.csv'):

    if r['Kind']=='RemotePTR': print(f"  {r['Name']:<18} -> {r['Value'] or '(無PTR)'}")

print("\n== 20: Workloads / 21: Posture ==")

for r in rows('20_Workloads.csv'): print(f"  [20] {r['Kind']:<14} {r['Name'][:50]} {r['Value'][:24]}")

for r in rows('21_Security_Posture.csv'): print(f"  [21] {r['Item']:<20} {r['Value'][:56]}")

print("\n== 14: 帳號 ==")

for r in rows('14_Accounts_Sessions.csv'):

    if r['Section']=='LocalUser': print(f"  {r['Name']:<18} {r['Extra'][:90]}")

print("\n== 11: 路由(預設閘道) ==")

for r in rows('11_Network_Routes.csv'):

    if r['Section']=='Route4' and r['Value'] in ('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1'): print(f"  {r['Value']:<15} {r['Extra']}")

print("\n== 04: 非系統監聽(1-65535自定埠) ==")

for t in rows('04_TCP_Listening_Ports.csv'):

    try: pn=int(t['LocalPort'])

    except: continue

    if 1024<pn<49152 and t['LocalAddress'] in ('0.0.0.0','::'):

        print(f"  {pn:>6} {t['ProcessName'][:30]:<32} {t['AssociatedServices'][:28]}")

print("\n== 19: 事件(服務安裝/可疑) ==")

for r in rows('19_EventLog_Extract.csv')[:25]: print(f"  [{r['Log']}:{r['Id']}] {r['Latest']} {r['Detail'][:80] or r['Who'][:60]}")
