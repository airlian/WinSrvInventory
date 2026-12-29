#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
isms_compare.py — ISMS 核准軟體清單(docx) × 盤點快照 自動比對
用法: python isms_compare.py <盤點目錄> <核准清單.docx> [輸出.md]

比對來源 = 02 檔全部四來源(Registry+MSIX+StartMenu+Directory)。
輸出 A)白名單→本機狀態  B)裝有但未核准(元件級已去噪)。
別名表 ALIAS 處理「文件名稱≠產品註冊名稱」,新增產品請在此維護。
版本要求支援「26.3以上」「4.01、4.02」「自動更新」等寫法。
"""
import csv, re, sys, zipfile, collections

def cells(tr):
    return [''.join(re.findall(r'<w:t[^>]*>([^<]*)</w:t>', c)).strip()
            for c in re.findall(r'<w:tc>.*?</w:tc>', tr, re.S)]

def load_whitelist(docx):
    xml = zipfile.ZipFile(docx).read('word/document.xml').decode('utf-8')
    out = []
    for tb in re.findall(r'<w:tbl>.*?</w:tbl>', xml, re.S):
        rows = re.findall(r'<w:tr[ >].*?</w:tr>', tb, re.S)
        if not rows or '軟體名稱' not in ''.join(cells(rows[0])):
            continue
        for tr in rows[1:]:
            c = cells(tr)
            if len(c) >= 6 and c[1]:
                out.append(dict(name=c[1], os=c[2], ver=c[3], lic=c[4], use=c[5]))
    return out

ALIAS = {  # 白名單名稱 -> 本機可能註冊名(子串,不分大小寫)
    'M365 Apps 商務版': ['microsoft 365 apps', 'office 16 click-to-run'],
    'WithSecure Client': ['withsecure elements agent'],
    'WithSecure Server': ['withsecure server','elements server'],
    'Mozilla FireFox': ['firefox'],
    'Paessler PRTGNetwork Monitor': ['prtg network monitor'],
    'ManageEngineMibBrowser': ['mibbrowser', 'mib browser'],
    'Microsoft Edge': ['microsoft edge'],
    'Acrobat Pro for teams': ['acrobat pro'],
    'Acrobat Standard for teams': ['acrobat standard'],
    'GlobalProtect': ['globalprotect', 'palo networks'],
    'FortiClient VPN': ['forticlient'],
    'Epson iProjection': ['iprojection', 'epson'],
    '7-Zip': ['7-zip'], 'PuTTY': ['putty'], 'WinSCP': ['winscp'],
    'Wireshark': ['wireshark'], 'Notepad++': ['notepad++'], 'Tftpd64': ['tftpd'],
    'Sunlike ERP': ['sunlike', '天心'], 'Webex': ['webex'],
}
COMPONENT = re.compile(r'(?i)visual c\+\+|redistributable|runtime|sdk|driver|language pack|'
    r'assembly|feature on demand|^windows |^kb|update for|media feature|local experience|'
    r'app compatibility|directx|webview2|wmi provider|installer$|setup (config|wmi)|'
    r'click-to-run|interoperability|core interpreter|development libraries|documentation|'
    r'executables|standard library|tcl/tk|test suite|utility scripts|pip bootstrap|add to path|'
    r'launcher$|^odk|vst|client (object|configuration)|winappruntime|^microsoftCorporationII\.|'
    r'quickassist|desktop app installer|^python (software foundation)?\.?python\.\d|'
    r'm365 copilot|^copilot$|preboot|trackpoint|fingerprint|graphics experience|arcsoftware|'
    r'thunderbolt|realtek audio|dolby|lenovo settings|settings for enterprise|clipchamp|'
    r'toshiba print|scan wizard|wsscanwizard|aimgr|elantec|elliptic|'
    r'microsoft .*update$|^google update|teams machine-wide|'
    r'reference assembl|toolset|msbuild|^diagnostics|appraiser')

def norm(s):
    return re.sub(r'[^a-z0-9\u4e00-\u9fff]+', '', (s or '').lower())

def ver_tuple(v):
    m = re.findall(r'\d+', v or '')
    return tuple(int(x) for x in m[:4]) if m else None

def ver_req_ok(actual, req):
    """回傳 True/False/None(無法判定)"""
    if not req or req in ('自動更新',) or '更新' in req:
        return None  # 不比較版本
    m = re.search(r'(\d+(?:\.\d+)+)', req)
    if not m:
        reqs = re.findall(r'\d+(?:\.\d+)+', req)
        if not reqs: return None
        return any(ver_tuple(a) and ver_tuple(a) == ver_tuple(r) for a in actual for r in reqs)
    need = ver_tuple(m.group(1))
    has_up = '以上' in req or '>=' in req or '以上' in req
    got = [ver_tuple(a) for a in actual if ver_tuple(a)]
    if not got: return None
    if has_up: return any(g >= need for g in got)
    return any(g == need for g in got)

def main():
    inv, docx = sys.argv[1], sys.argv[2]
    out_md = sys.argv[3] if len(sys.argv) > 3 else inv + '/ISMS_compare_auto.md'

    wl = load_whitelist(docx)
    apps = list(csv.DictReader(open(inv + '/02_Installed_Applications.csv', encoding='utf-8-sig')))
    prods = [a for a in apps if a['DisplayName'] and not COMPONENT.search(a['DisplayName'])]
    by_norm = collections.defaultdict(list)
    for a in prods:
        by_norm[norm(a['DisplayName'])].append(a)

    def find(keys):
        hit = []
        for a in prods:
            n = norm(a['DisplayName'])
            for k in keys:
                kn = norm(k)
                if kn and (kn in n or (len(n) >= 5 and n in kn)):
                    hit.append(a); break
        return hit

    L = ['# ISMS 核准清單 × 盤點自動比對報告（自動生成）', '',
         f'- 盤點目錄: `{inv}`', f'- 核准清單: `{docx}`（{len(wl)} 項）', '']
    used = set()
    L += ['## A. 核准清單 → 本機狀態', '', '| 核准軟體 | 要求版本 | 本機 | 實際版本/來源 | 判定 |', '|---|---|---|---|---|']
    for w in wl:
        keys = ALIAS.get(w['name'], [w['name']]) + [w['name']]
        hits = find(keys)
        for h in hits: used.add(id(h))
        if hits:
            desc = '; '.join(f"{h['DisplayName']} {h['DisplayVersion']}[{h['RegistryPath'][:5]}]" for h in hits[:3])
            ok = ver_req_ok([h['DisplayVersion'] for h in hits], w['ver'])
            verdict = '✅' if ok is not False else f"❌ 版本不符(需 {w['ver']})"
            L.append(f"| {w['name']} | {w['ver'] or '—'} | 已安裝 | {desc} | {verdict} |")
        else:
            L.append(f"| {w['name']} | {w['ver'] or '—'} | 未安裝 | — | ➖ 不適用待確認 |")
    L += ['', '> 註：`Extra:DirectoryReview` 來源＝僅偵測到程式目錄（無註冊足跡），可能是殘留目錄而非有效安裝，判定需人工複核。', '']
    L += ['## B. 已安裝、未列核准清單（去元件級）', '', '| 名稱 | 版本 | 來源 |', '|---|---|---|']
    for a in prods:
        if id(a) in used: continue
        src = 'Registry' if not a['RegistryPath'].startswith('Extra') else a['RegistryPath'][6:]
        L.append(f"| {a['DisplayName']} | {a['DisplayVersion'] or '—'} | {src} |")
    un = [a for a in prods if id(a) not in used]
    L += ['', f'B 共 {len(un)} 項;A 未安裝 {sum(1 for x in L if "未安裝" in x)} 項。', '']
    open(out_md, 'w', encoding='utf-8').write('\n'.join(L))
    print(f"完成: {out_md}")
    print(f"A 白名單 {len(wl)} 項 | B 未列清單 {len(un)} 項")
    # 控制台摘要:A 中版本不符者
    for w, row in zip(wl, [l for l in L if l.startswith('| ')][1:]):
        if '❌' in row:
            print('版本不符:', row.split('|')[1].strip(), '→', w['ver'])

if __name__ == '__main__':
    main()
