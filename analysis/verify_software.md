# 未知程式驗證 SOP（verify_software）

盤點中出現「沒印象的程式/服務/連線」時的標準查明流程。**實例（已去識別化）：不明 `unknown.exe` 從 ⚠ 嫌疑 → 查明為某公開地震速報 App**，以下即按當時實際步驟編排。

## Step 0 先從盤點 CSV 內拼出行為面（不碰本機）

1. `03_Running_Processes.csv`：找**整組程序**與 PPID 鏈。
   - `--type=gpu-process / renderer / NetworkService.mojom` → Electron/CEF 特徵
   - `--user-data-dir=` 指到 `AppData\Roaming\<name>` → 使用者層安裝
2. `01_Windows_Services.csv`：PathName **命令列參數常常自報家門**(例:某自製代理 agent 的 `--core=<端點> --roles=<角色>` 直接說明用途與架構)
3. `05_TCP_Established`：目的端是官網 IP/CDN/MQTT 推播埠？RFC1918 不代表可信（跨站點位段要另外核）。

## Step 1 本機檔籍調查

```powershell
$d='C:\Users\<user>\AppData\Local\<APP>'
ls $d; du -sh $d          # Electron 通常 200MB+、有 *.pak / icudtl.dat / resources\
```

- 安裝時間：檔時間戳 + `HKCU\...\Uninstall` / `HKG\...\Uninstall` 的 `InstallDate`
- 對照 `02_Installed_Applications.csv` 有無登記（user-level 安裝常只出現在 HKCU）

## Step 2 身分辨識（決定性證據，依序做）

```powershell
$f="$d\app.exe"
# ① 內嵌版本資料 — ProductName/CompanyName 常直接寫出真名
(Get-Item $f).VersionInfo | Format-List ProductName,ProductVersion,FileDescription,CompanyName,LegalCopyright

# ② Authenticode + 簽章者 — EV 憑證含公司登記資料,是最強身分證據
$s=Get-AuthenticodeSignature $f
$s | Format-List Status,StatusMessage
$s.SignerCertificate | Format-List Subject,Issuer,NotAfter,Thumbprint
```

```bash
# ③ Electron App 必殺技:讀內嵌 package.json(name/description/homepage/author)
cat "$d/resources/app/package.json" | grep -E '"(name|description|homepage|author)"'
# 或 PowerShell: Get-Content "$d\resources\app\package.json" -Raw | Select-String '"(name|description|homepage)"'
```

> 案例復盤（已去識別化）：不明 exe.exe → VersionInfo=`產品名/開發者`；簽章=開發者公司（台中,EV,Valid）；
> package.json 的 name/description/homepage 與開發者官網一致 → 三證一致，結案。（產品、開發者與官網名稱不留在 SOP，詳內部案檔）

## Step 2b 線上查證 — cdp_search.py(CDP 有頭瀏覽器 + Google 搜尋)

當本機證據(簽章 Subject、VersionInfo、package.json)不足以定身,或需查 IP/網域/驅動/服務包裝器歸屬時:

```bash
set PYTHONIOENCODING=utf-8
python analysis/cdp_search.py "XenAgent CyCraft 是什麼" "KslD.sys driver" "203.0.113.10"
```

原理:以 `--remote-debugging-port=9223` + 暫存 user-data-dir 啟動**有頭 Chrome**,透過 CDP WebSocket(Page.navigate + Runtime.evaluate)導航到 `google.com/search?q=...`,解析自然結果(title/cite/摘要)與 AI 摘要後關閉瀏覽器。

依賴:`pip install websocket-client`(analysis/ 中唯一非純標準庫的工具)。Chrome 路徑可用 `CHROME_PATH` 環境變數覆寫。

**實測教訓(2026-12-21,寫入本 SOP 的原因)**:
- 純 curl/urllib 打 `html.duckduckgo.com` 回空(JS challenge)— 必須用真實瀏覽器引擎;CDP 有頭 Chrome 是輕量解法。
- 目前 Google SERP 的 DOM 已不再是 `<a>` 包住 h3;正確做法:逐個 h3 往上走祖先鏈找連結(`google.com/goto?url=...`)與 `<cite>`(給出真實網域)。第一個 h3 通常是「AI 模式針對…的回覆」區塊,應單獨提出當 AI 摘要。
- 結果 URL 是 google.com/goto 包裝,無法直接讀取;網域看 cite,結論看 AI 摘要。

**適用時機與實例(2026-12-21 實測)**:
- 未知服務程序 → XenAgent.exe 查明為 CyCraft 奧義智慧 Xensor MDR 代理(三證一致,解除旗標)
- 驅動程式歸屬 → KslD.sys 查明為 Microsoft 簽章 Defender 驅動(LOLDrivers 收錄,BYOVD 知識性註記)
- 對外 IP/PTR 歸屬 → 掃描來源 IP 查明為已知掃描器(Modat);其餘查明為客戶駐點之寬頻動態 IP(實際 IP 已去識別化,不留在 SOP,詳內部案檔)
- 服務包裝器真偽 → nssm.exe 簽章主體 SolarWinds 與 Kiwi Syslog Server 產品歸屬一致(非偽裝)

**紀律**:線上查證結果屬「宣稱」等級,必須與本機證據(簽章/路徑/行為)交叉比對後才能銷案;報告中引用時註明查證來源與日期。

## Step 3 網路行為對號入座

- 知名雲 IP（Cloudflare/AWS/GCP）→ 多为 API/更新；`8883`=MQTT over TLS（台灣地震告警推送生態常用）
- `chrome.exe` 連 `:5228` = Google XMPP 推播；`fshoster*` = WithSecure 更新
- 查不到歸屬時:先走 **Step 2b 線上查證**(cdp_search.py),再輔以 `nslookup <ip>`(PTR)、供應商 ASN 查詢;**不要**僅憑「在海外 VPS」定罪,也不要僅憑「有簽章」免死 — EV Valid + 官網一致 + 行為一致 = 三證一致才可解除旗標。

## Step 4 處置

| 判定 | 動作 |
|---|---|
| 正當且要用 | 登入 `analysis/allowlist.txt`（附驗證證據+日期），標記欄位劃除 |
| 正當但不要 | 移除自啟（HKCU Run / 任務），必要時卸載 |
| 身分不明 | 隔離：先停自啟→以 WithSecure 全機掃描→比對 hash 於 VirusTotal→仍不明則備份後移除 |

## 注意事項

- 只讀檔、**不執行**未知程式；`strings` 不可用時改讀 package.json/版本資源,通常已足夠。
- 簽章 Valid ≠ 安全（可被盗用），務必核對 **Subject 公司名與軟體宣稱的開發者一致**、憑證非過期、EV 優先。
- 把驗證結論回寫進盤點報告與 allowlist，下次盤點即可自動豁免。
