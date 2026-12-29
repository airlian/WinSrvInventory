# ServerInventory 分析方法（判讀工具箱）

對 `WinSrvInventory.ps1` 產出的 `00~29_*.csv` 快照做交叉比對的分析腳本（純 Python 標準庫,無相依套件；例外：`cdp_search.py` 線上查證工具需 `pip install websocket-client`）。

## 用法

```bash
python analysis/analyze_inventory.py <盤點目錄>      # 全量盤點分析(00~08)
python analysis/analyze_persistence.py <盤點目錄>    # 排程+啟動項三層分析(09/10/15)
python analysis/client_security_review.py <盤點目錄> # 客戶交付三題(服務/埠/排程)判讀素材
python analysis/isms_compare.py <盤點目錄> <核准清單.docx> [輸出.md]  # ISMS 白名單比對
python analysis/analyze_prtg.py <盤點目錄>           # PRTG 主機專項(非 PRTG 主機可略)
python analysis/analyze_fingerprint.py <盤點目錄>   # v3 指紋段 23~29(#1~#109) triage
```

Windows 中文輸出建議先 `set PYTHONIOENCODING=utf-8`。

## 工具與用途

| 檔案 | 用途 |
|---|---|
| `analyze_inventory.py` | 全量分析:服務狀態/非系統路徑服務/使用者帳號服務、應用程式與發布者、程序統計、TCP 監聽(標記綁定全部介面)、對外連線過濾、UDP、防火牆統計 + Public×Remote=Any 高風險入站規則、Profile 預設值與記錄設定 |
| `analyze_persistence.py` | 持久化分析(09 排程+10 啟動項),三層:L1 複審內建 ReviewFlag(自動抑制微軟 rundll32 誤報)→ L2 補 6 類缺口(存密碼/跨帳號/使用者可寫路徑/殭屍任務/隱藏啟用/最高權限+可寫路徑)→ L3 套 allowlist 輸出真正待查清單 |
| `client_security_review.py` | 客戶交付三題盤點(背景服務/程序偽裝、Port/對外連線、排程/啟動持久化)的判讀素材自動產出;含補充段(軟體表/DNS/帳號/工作負載/安全基線/事件) |
| `isms_compare.py` | 軟體核准清單(docx)×盤點 02 四來源自動比對:白名單→狀態(含「X.Y 以上」版本判別)+未列清單產品;名稱落差走腳本內 ALIAS 表維護 |
| `analyze_prtg.py` | PRTG 主機專項:關鍵字跨 6 個 CSV 交叉比對服務、版本、程序樹、監聽、連線、UDP、防火牆規則寬鬆度 |
| `analyze_fingerprint.py` | v3 指紋段 23~29 triage:身分/NTP、Clash/Sing-box、非公共根證書、hosts watchlist、Defender/SecureBoot/BitLocker/簽名、防篡改、虛擬化 guest vs 主機軟體、用戶端偵錯/注入啟發式;`Confidence=Low` 僅列為宣稱待驗證 |
| `collect_extra.ps1` | 對**舊版(00~08)快照**補件用的獨立採集器(11~22 段);新盤點請直接用 WinSrvInventory.ps1(v2 已內建) |
| `allowlist.txt` | 已人工確認項目登記簿(模板);每條附證據+日期,版本變更時覆核 |
| `verify_software.md` | 未知程式驗證 SOP:CSV 行為面→檔籍→三證一致(VersionInfo+Authenticode 公司名+Electron package.json/官網)→**Step 2b 線上查證(cdp_search.py)**→網路行為對號→處置/入 allowlist |
| `cdp_search.py` | 線上查證工具:啟動有頭 Chrome(CDP,--remote-debugging-port=9223)跑 Google 搜尋,解析自然結果+AI 摘要;用於未知軟體/IP/驅動/服務包裝器歸屬查證。**唯一非標準庫工具**,需 `pip install websocket-client`;Chrome 路徑可用 CHROME_PATH 覆寫 |
| `data_gaps.md` | Data-only 三態判定(事實/宣稱/盲區)+必補資料清單 P0/P1/P2 |

## 方法論（可套到其他程式,替換關鍵字即可）

1. **版本與時程** — `02` 安裝日期聚類:同一天安裝的一組=一次部署/升級事件。
2. **服務→程序對照** — `01` 的 ProcessId 對 `03` 的 PID;PPID 重組程序樹,確認管線。
3. **綁定範圍判定** — `04/06` 的 LocalAddress ∈ {0.0.0.0, ::} = 全部介面(暴露)。
4. **內網/對外分流** — 以 private/loopback 位址前置碼過濾 `05`;注意跨站點私人位段仍需確認(192.168.x 不全是本站)。
5. **反推使用行為** — 由已建立連線的「程序 → 遠端 IP:Port」反推實際用途。
6. **防火牆寬鬆度** — `07` 以 Enabled×Direction×Action×Profile×RemoteAddress 五維交叉,揪出最寬組合。
7. **垃圾規則偵測** — Program 路徑含 Temp 或已移除產品殘留(與 `13` 檔 MISSING 交叉比對自動產出)。
8. **執行帳號審查** — `01` 的 StartName 排除 SYSTEM/LocalService/NetworkService。
9. **持久化面** — `09/10/15` 走 analyze_persistence.py 三層;啟發式旗標必配手動補網(實測旗標誤報率高、漏報存密碼/殭屍任務)。
10. **服務命令列自報家門** — `01` 的 PathName 參數常直接寫出用途與架構(`--core= --roles=` 之類)。
11. **盤點來源覆蓋面先自問** — 「軟體清單」≠ Registry 卸載登錄;MSIX/Store、免安裝、開始功能捷徑都是獨立來源(v2.1 已四來源並存)。
12. **三證一致才銷案** — 軟體身分需「簽章主體=開發者=官網」三證齐备才可解除旗標;有簽章≠安全,無印象≠惡意。

## 輸出解讀

- `[OK]`/`[!]` 標記 = 已確認/待人工確認;`MISSING`/`UnknownError` 等簽章狀態見 `13` 檔。
- 盤點為**單時點快照**,連線類資料受取樣瞬間影響;完整監控目標應由 PRTG 設定匯出,而非靠 netstat。
- 兩份快照對比可做**漂移檢查**;長期應固定間隔 snapshots + diff。
- 盲區:路由器 port-forward、WSL 內 cron、BIOS 層不在 CSV 內,報告須註明。
