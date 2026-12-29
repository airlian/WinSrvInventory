# 資料僅供參考情境(Data-Only Triage)複核 — 現有 00~10 能做什麼、不能做什麼

前提設定:**只能看 CSV,不能碰主機**。把歷次盤點的全部結論重新分級:

## 一、三級判定

### ✅ 純資料即可定案(不需要補件)
| 結論 | 依據 |
|---|---|
| 自建代理 agent 用途與架構(出站代理) | 01 PathName 命令列自報 `--core= --roles=` + 自述描述 |
| PRTG 全棧行為、監控目標(SSH→內部目標)、暴露面 | 01/03/04/05/07 交叉 |
| RDP/5432/NATS/WinRM 暴露與防火牆寬鬆度 | 04 綁定 × 07 規則 |
| DDNS 更新器=自製腳本、推送腳本=一分鐘推送、某死任務 | 09 的 Actions/Triggers/LastResult |
| Electron 類 App 判定(某地震速報 App) | 03 命令列 `--type=gpu-process / renderer / --user-data-dir` 特徵 |

### ⚠ 資料內有「宣稱」但無法驗證(宣稱 ≠ 事實,需補件驗證)
| 項目 | 資料中的宣稱 | 缺什麼才能驗證 |
|---|---|---|
| 某地震速報 App 名稱宣稱(02 有 HKCU 卸載登錄!但**名稱欄 anyone 可寫**) | 需 Authenticode 簽章主體 + hash |
| 自製腳本內容安全(有無硬碼金鑰) | 需腳本本體或 hash |
| <對外 IP>:443 是合法監控目標 | 需 PRTG 感測器設定匯出 |
| 非本人常用帳號(如 service 帳號)是誰、有无權限 | 需帳號清單(它只出現在 09,資料看不出本機/網域/群組) |
| 自製工具是否本人所裝 | 需變更纪录/訪談(資料只能給行為線索) |

### ❌ 完全盲區(現有 11 檔 CSV 一個字都沒有)
1. **任何檔案的 hash 與簽章** — 判「真偽」的最後一哩,全案卡在這裡
2. 路由/介面配置 — 192.168.x.x 是本站、路由來的、還是 VPN?無法判
3. 遠端 IP 的 DNS 名稱(05 無 hostname 欄)
4. 帳號清單:本機使用者、Administrators/Remote Desktop Users 成員、工作階段
5. **驅動程式層**(rootkit 級持久化)、WMI 事件訂閱、BITS 工作、IFEO/Winlogon/AppInit/LSA 等 Autoruns 大部分位置
6. 排程任務的 ACL(谁能改第三方任務的定義=持久化入口)與完整 XML 條件
7. 使用者目錄下的可執行檔清單(駭器最爱落點;02/10 只看到「會自啟的」,看不到「存在但沒自啟的」)
8. 路由器 port-forward(配合 DDNS 是重大盲區)、防火墙封鎖記錄(未開 LogBlocked)
9. 事件紀錄歷史:登入來源、新服務安裝(7045)、帳號變更(4720/4732)、日誌清空(1102)
10. 工作負載:Docker 容器、WSL 發行版、VMware VM 清單(它們有自己的網路與排程)
11. 裝置安全基線:Secure Boot/BitLocker/HVCI/AV 健康狀態與版本

## 二、必須「事先」收集的資料(優先序)

### P0 — 沒有這次調查就無法收尾
| 新增檔 | 內容 | 回答的問題 |
|---|---|---|
| 11_Binary_Forensics | 01/03/07/09/10 出現的所有執行檔:SHA256+簽章主體/狀態+版本四欄+時間戳 | 未知程式真偽、全部二進位可對 VirusTotal |
| 12_Accounts_Sessions | 本機帳號、兩個高權群組成員、作用中工作階段 | 非預期帳號是谁、RDP 可登入者是誰 |
| 13_Network_Route_DNS | IP/路由/ gateway + 05 每個遠端 IP 反查 + DNS 快取 + hosts 檔 | 內部網段怎麼到、對外 IP 是什麼 |
| 14_Persistence_Full | Autoruns 級:Run*/Winlogon/AppInit/IFEO/LSA/protocols/WMI 訂閱/BITS/portproxy/驅動 | 補完 09/10 沒蓋到的持久化面 |
| 20_Metadata(人填) | 站點 IP 計畫、預期軟體基線、帳號清單、**路由器轉發表匯出**、誰在何時裝了什麼 | 所有「這正常嗎」的判斷基準 |

### P1 — 大幅提升深度
| 新增檔 | 內容 |
|---|---|
| 15_Task_Forensics | 非 MS 任務完整 XML + 任務檔 ACL + 目標腳本 SHA256(自製腳本本體或 hash) |
| 16_UserDir_Executables | %USERPROFILE%+\Users\Public+ProgramData 下 exe/ps1/js/vbs/bat 清單(hash+簽章+建檔時間) |
| 17_Drivers | 執行中/開機驅動:PathName+簽章+hash |
| 18_EventLog_Extract | 近 14 天:4624/4625/4672/4720/4732/7045/1102、RDP 21/1149、WFP 5157(若開記錄) |
| 19_Workloads | docker ps -a / wsl -l -v / *.vmx 清單 / Hyper-V VM |
| 21_Security_Posture | SecureBoot/BitLocker/HVCI/AV 狀態與版本/RDP 設定(fDenyTS,NLA)/WinRM listener |

### P2 — 採集前要開啟的開關(一次性,之後快照才有資料)
- 防火牆三 Profile `LogBlocked=True`(現在封鎖完全不留痕)
- PowerShell ScriptBlock  Logging(4104)、審計策略「服務安裝/帳號變更」確認啟用
- 有 Sysmon 最好;PRTG 本身是現成感測器 — 把「對外連線」做成告警规则,下次不用靠 netstat 抽樣

## 三、執行方式
補件由 `collect_extra.ps1` 產生(唯讀指令、輸出沿用 NN_*.csv 慣例):
```powershell
# 一般身分即可跑 P0+P1 多數段落;管理員身分跑全量
.\collect_extra.ps1 -InventoryDir .\ServerInventory_<時間戳> -Sections All
.\collect_extra.ps1 -InventoryDir <盤點目錄> -Sections Network,Binaries,Accounts -NoHash   # 快速版
```
判讀紀律(data-only triage 原則,寫入 README #11):
1. 資料只能產出 **事實(可验证)/ 宣稱(待驗證)/ 盲區** 三態,禁止把「宣稱」當結論。
2. 任何「軟體身分」宣稱需湊齊三證(簽章主體=開發者=官網)才可銷案;缺一證維持待查。
3. 報告每條結論標注來源檔號(例:[05])與等級,補件到位後升級,不覆寫原判定。

## 四、v3 更新(23~29 段已補上多數盲區)

`WinSrvInventory.ps1` v3 新增 23~29 段,對應 #1~#109 清單(README 有完整對照表),判讀工具 `analysis/analyze_fingerprint.py`:

- ✅ 可直接判讀:語言/時區/NTP、MachineGuid/SQM/產品 ID、CPU/記憶體/GPU/磁碟/BIOS/SMBIOS、介面/IP/監聽/DNS、系統代理、RDP/SSH、域/Azure AD 加入、開機時長、電池、遠端會話、帳號/群組/權限、OS/建構號、授權/KMS、SecureBoot/BitLocker/Defender 詳項、第三方 AV、程式碼完整性/測試簽名、用戶端版本/Node/Electron。
- ⚠ 宣稱/啟發式,須人工驗證:`Confidence=Low` 的列(硬體金鑰 KSP、#42 非公共根證書、#39/#40 代理工具、#79~#88 虛擬化 guest vs 主機軟體、#105~#109 用戶端注入/Hook/無界面/重定向/時間偽造);#92 啟動耗時是程序存活時間代理值,不是量測值。
- ❌ 仍為盲區(設計上不採集):TPM SRK 公鑰(TCG 設計上不可匯出)、ACPI DSDT/SSDT 原始表、雲端 metadata 內容(不對外查詢)、用戶端安全儲存解密內容、私鑰/環境變數敏感值(遮罩)、鍵盤/滑鼠取樣(預設不採集,需 `-SampleInput`)、路由器 port-forward(仍需人工匯出)。
