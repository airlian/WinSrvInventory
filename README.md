# Windows Server Inventory & Forensics Tool
### Windows 伺服器盤點與鑑識採集工具

[English](#english) | [繁體中文](#繁體中文)

---

<a name="english"></a>
A **read-only**, single-file PowerShell inventory tool for Windows servers and workstations.
One run produces a structured CSV snapshot (29 data categories) that can be reviewed offline —
no agent, no installation, no cloud, no outbound network services.

v3 adds fingerprint / client-runtime sections 23–29 covering a 109-item checklist
(localization & device identity, hardware, network & proxy, user behaviour, system & security,
virtualization & cloud, client runtime). See the [checklist mapping](#v3-fingerprint-checklist-109-items) below.

一句話：**一支腳本、單次執行、29 類 CSV 快照；唯讀、免安裝、資料留在本機。**

v3 新增 23–29 段指紋/用戶端執行環境（對應 109 項清單）；預設唯讀、TPM 只存公鑰雜湊、輸入取樣需 `-SampleInput` 啟用。

---

## Why this tool / 設計理念

Security and capacity reviews usually answer questions like *"is that binary really what it claims to be?"*, *"who can log in here?"*, *"what persists after reboot?"* — but most inventory scripts stop at software lists.

This tool captures **claims and evidence together**:

- Every referenced binary is fingerprinted (SHA-256 + Authenticode signer + version info)
- Persistence is collected the way an attacker uses it (Run keys, IFEO, LSA, WMI subscriptions, drivers, BITS, port proxies)
- Network evidence is collected with identity context (route table, DNS PTR for every remote endpoint)
- Privileged access, security posture and event history are snapshotted in the same pass

A reviewer can then triage the CSVs **without touching the machine** (data-only triage), which is exactly how the companion Python scripts in this repository are intended to be used.

安全與維運稽核常要回答：「這個程式真的如它宣稱的那樣嗎？」「誰能登進這台機器？」「重開機後什麼東西會留下來？」
多數盤點腳本只列出軟體清單就停了。本工具把**宣稱與證據一起蒐證**：每個被引用的執行檔都做指紋（SHA-256＋簽章主體＋版本資料）、持久化項目以攻擊者會用的角度蒐集（Run/IFEO/LSA/WMI 訂閱/驅動/BITS/portproxy）、網路連線附身分脈絡（路由表＋所有對外 IP 的反查）、帳號權限、安全基線與事件紀錄同場拍攝。
之後稽核人員可以**不碰主機**、純靠 CSV 完成判讀（data-only triage）。

---

## Requirements / 系統需求

| Item | Minimum |
|---|---|
| OS | Windows 10/11, Windows Server 2016/2019/2022/2025 |
| PowerShell | 5.1+ (no modules beyond the built-in defaults) |
| Privileges | Standard user = works with reduced coverage; **Administrator = full coverage** (recommended) |
| Disk | ~1–10 MB output per run |
| Network | None outbound. DNS reverse lookups are sent to the **locally configured DNS server** only |

- 一般身分即可執行；**建議以系統管理員身分執行**以取得完整資料（帳號清單、Security 事件紀錄、WMI/BITS、SecureBoot/BitLocker、其他使用者自啟項）。
- 無任何對外網路連線；僅對本機設定的 DNS 伺服器做反查。

---

## Usage / 使用方式

```powershell
# Minimal (output folder auto-created next to the script)
.\WinSrvInventory.ps1

# Recommended for full coverage (elevated PowerShell)
.\WinSrvInventory.ps1

# Fast pass, skip hashing and forensics blocks
.\WinSrvInventory.ps1 -NoHash -SkipForensics

# Custom output, bounded disk sweep, 30-day event window
.\WinSrvInventory.ps1 -OutputPath D:\Snapshots\2026-12 -EventDays 30 -UserDirMax 50000
```

If script execution is blocked:

```powershell
powershell -ExecutionPolicy Bypass -File .\WinSrvInventory.ps1
```

### Parameters / 參數

| Parameter | Default | Description |
|---|---|---|
| `-OutputPath` | `.\ServerInventory_<timestamp>` | Target folder for CSV output |
| `-ShowGrid` | off | Open `Out-GridView` per section (interactive review) |
| `-SkipForensics` | off | Collect sections 0–10 only (classic inventory mode) |
| `-NoHash` | off | Skip SHA-256 hashing (faster) |
| `-UserDirMax` | `20000` | Cap on section 17 (user-writable executables); raise for full sweeps |
| `-EventDays` | `14` | Lookback window for event-log extraction |
| `-NoOpen` | off | Do not open the output folder at the end (for scheduled runs) |
| `-SkipFingerprint` | off | Skip sections 23–29 (v3 fingerprint / client runtime) |
| `-SampleInput` | off | **Opt-in only:** 5-second keyboard/mouse sampling for #48/#49 (default: `Not sampled`) |
| `-ClientPattern` | `Claude` | Client to fingerprint in section 29 (process / install name) |
| `-WatchDomains` | see script | Hosts-file domains flagged in #43 (`-WatchDomains a.com,b.com`) |

### Scheduled collection / 定期排程

```powershell
schtasks /Create /TN "Inventory" /SC MONTHLY /D 1 /ST 03:00 `
  /RU SYSTEM /RL HIGHEST `
  /TR "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Tools\WinSrvInventory.ps1 -OutputPath D:\Inventory -NoOpen"
```

---

## Output files / 輸出檔案

| File | Content | 內容 |
|---|---|---|
| `00_Inventory_Summary` | Record counts per section | 各段計數 |
| `01_Windows_Services` | Services, state, account, image path | 服務 |
| `02_Installed_Applications` | Registry uninstall entries (HKLM/HKCU) | 已安裝程式 |
| `03_Running_Processes` | PID/PPID tree, command lines | 程序樹與命令列 |
| `04_TCP_Listening_Ports` | Listeners + bind scope | 監聽埠（含綁定介面） |
| `05_TCP_Established_Connections` | Live sessions + owning process | 現行連線 |
| `06_UDP_Endpoints` | UDP endpoints | UDP 端點 |
| `07_Firewall_Rules` | Full rule matrix incl. scope | 防火牆規則全欄位 |
| `08_Firewall_Profiles` | Profile defaults + logging state | 防火牆設定檔 |
| `09_Scheduled_Tasks` | All tasks + persistence heuristics (`ReviewFlag`) | 排程任務＋啟發式旗標 |
| `10_Startup_Items` | Run/RunOnce/Startup folders | 啟動項 |
| `11_Network_Routes` | Interfaces, routes, DNS servers | 介面/路由/DNS 伺服器 |
| `12_Dns_Resolutions` | PTR per remote endpoint + cache + hosts file | 遠端 IP 反查/DNS 快取/hosts |
| `13_Binary_Forensics` | SHA-256, Authenticode, version, timestamps per binary | 二進位鑑識（hash＋簽章＋版本） |
| `14_Accounts_Sessions` | Local users, privileged group members, sessions | 本機帳號/高權群組/工作階段 |
| `15_Persistence_Full` | Run keys (all users), Winlogon, AppInit, LSA, IFEO, WMI subscriptions, BITS, port proxies | 完整持久化面 |
| `16_Task_Forensics` | Non-MS tasks: full XML, task ACL, target script hash | 非微軟排程深究（XML/ACL/腳本 hash） |
| `17_UserDir_Executables` | Executables/scripts in user-writable paths (bounded) | 使用者可寫目錄之執行檔 |
| `18_Drivers` | Running/auto drivers + signature | 驅動＋簽章 |
| `19_EventLog_Extract` | Logons (aggregated), account changes, service installs, RDP, WFP | 事件紀錄摘錄 |
| `20_Workloads` | Docker / WSL / Hyper-V / VMware VMX | 容器與虛擬化工作負載 |
| `21_Security_Posture` | SecureBoot, BitLocker, HVCI, AV, RDP, WinRM, FW logging | 安全基線 |
| `22_Metadata.template.json` | Baseline questionnaire (fill in; enables anomaly judgement) | 基準問卷（人填） |
| `23_Localization_Identity` | Language/country/timezone/NTP; MachineGuid, SQM, product ID, install date, SMBIOS UUID, boot ID, TPM EK/SRK (hash only), derived ID, hardware-key certs | 語言/時區/NTP＋裝置身分 |
| `24_Hardware` | CPU/memory/GPU/disk/home-disk/motherboard/BIOS/ACPI/SMBIOS/displays/audio | 硬體 |
| `25_Network_Proxy` | Adapters, IP table, listeners, DNS, system proxy + resolution, Clash/Sing-box fingerprints, TLS cert environment, non-public roots, hosts watchlist, RDP/SSH, domain/Azure AD join | 網路與代理 |
| `26_User_Behavior` | 5 s keyboard/mouse (opt-in), uptime, idle bucket, lock/battery/remote session, users/groups, environment (sensitive values redacted), privilege | 使用者行為 |
| `27_System_Security` | OS/build, license/KMS, developer/Insider, SecureBoot/TPM/BitLocker, Defender services/realtime/tamper/signatures, third-party AV, Security Center, code integrity, test signing | 系統與安全狀態 |
| `28_Virtualization_Cloud` | VMware/VirtualBox/QEMU/Parallels/Xen/AWS/GCP/Azure guest vs presence, hypervisor flag, sandbox | 虛擬化與雲 |
| `29_Client_Runtime` | Client version/channel/build age/startup proxy/autostart/admin/GPU/devtools/debugtools/command line/DLL modules/data dir/secure storage/Node/Electron/injection/hook/headless/redirect/time-forgery heuristics | 用戶端執行環境 |
| `99_Inventory_Errors` | Non-fatal collection errors (e.g. privileges) | 採集錯誤紀錄 |

Sections 11–22 can be skipped entirely with `-SkipForensics`; sections 23–29 with `-SkipFingerprint` (they run independently of `-SkipForensics`).

<a name="v3-fingerprint-checklist-109-items"></a>
### v3 fingerprint checklist (109 items)

| # | Item | Section | Notes |
|---|---|---|---|
| 1–4 | System language, country/region, timezone, NTP sync | 23 | `w32tm /query` is a local query only; no sync performed |
| 5–10 | MachineGuid, SQM MachineId, product ID, install date, SMBIOS UUID, boot ID | 23 | #9 is the SMBIOS Type 1 UUID; #10 uses `LastBootUpTime` (no dedicated boot-ID registry value on all builds) |
| 11–14 | TPM EK, TPM SRK, persistent random ID, hardware-key certs | 23 | EK public material/hash only; SRK is non-exportable by design (reported as such); #13 is a derived hash of existing IDs — no file is created |
| 15–19 | CPU model/architecture/cores/revision/topology | 24 | Topology derived from WMI counts, not CPUID |
| 20–25 | Memory, GPU vendor/Device ID/driver, disk model, home-disk capacity | 24 |  |
| 26–30 | Motherboard, BIOS vendor/model, ACPI, SMBIOS | 24 | ACPI tables are not dumped (needs a dedicated tool); SMBIOS via `Win32_*` Type 0/1/2 |
| 31–32 | Displays, audio devices | 24 |  |
| 33–36 | Interfaces, IP table, TCP listeners, DNS config | 25 |  |
| 37–38 | System proxy, proxy resolution | 25 | DNS resolution only — no outbound connection; proxy URLs redacted |
| 39–40 | Clash, Sing-box fingerprints | 25 | Process/service/port + config **metadata only** (contents never read) |
| 41–43 | TLS cert environment, non-public roots, hosts watchlist | 25 | #42 is a heuristic (self-signed without O=/C=, DC= CA, expired) |
| 44–47 | RDP, SSH, domain join, Azure AD join | 25 | `dsregcmd /status` is a local query |
| 48–49 | Keyboard/mouse ops in 5 s | 26 | **Opt-in:** `-SampleInput` only (default `Not sampled`) |
| 50–60 | Uptime, idle bucket, lock, battery, remote session, session type, users/admins, environment, privilege, groups | 26 | #58 redacts sensitive-named variables; lock uses a logonui heuristic (WTS P/Invoke does not resolve on all builds) |
| 61–68 | OS version/build, started, license, KMS, developer mode, Insider, SecureBoot | 27 |  |
| 69–74 | TPM, BitLocker, Defender service/realtime/tamper/signatures | 27 | Needs Administrator for full TPM/BitLocker/Defender detail; unknowns recorded, never guessed |
| 75–78 | Third-party AV, Security Center providers, code integrity, test signing | 27 |  |
| 79–88 | VMware/VirtualBox/QEMU/Parallels/Xen/AWS/GCP/Azure, hypervisor flag, sandbox | 28 | Guest (BIOS/System) vs host-software presence are reported separately; cloud metadata endpoints are **never** queried |
| 89–109 | Client version/channel/build age/startup/autostart/admin/GPU/devtools/debugtools/command line/DLLs/data dir/secure storage/Node/Electron/injection/hook/headless/redirect/time-forgery | 29 | Target via `-ClientPattern` (default `Claude`); #92 is a process-age proxy, not a startup measurement; secure-storage files are metadata-only |

Every 23–29 row carries `Source` and `Confidence` (High/Medium/Low); `Unknown` is a valid result. Review with `python analysis/analyze_fingerprint.py <inventory-dir>`.

---

## Reviewing a snapshot / 判讀快照

A snapshot answers **facts**; judging them needs a baseline (`22_Metadata.template.json`).
Quick triage checklist:

1. `13_Binary_Forensics` → filter `SigStatus != Valid` and `Found == MISSING` (unsigned or vanished binaries still referenced by services/tasks/firewall rules)
2. `14_Accounts_Sessions` → unexpected members of `Administrators` / `Remote Desktop Users`
3. `15_Persistence_Full` + `09/10` → entries outside vendor-signed paths
4. `04/07` → listeners on `0.0.0.0 / ::` combined with inbound-allow rules that are `Any remote × Public profile`
5. `12_Dns_Resolutions` → confirm every remote endpoint maps to an expected hostname
6. `19_EventLog_Extract` → new services (7045), logons from unexpected sources, account changes
7. `99_Inventory_Errors` → which sections ran with reduced privileges

A companion Python triage toolkit (no dependencies, works offline) ships in `analysis/` of this repository.

快照提供「事實」，判讀需要基準（填妥 22 號問卷）。快速檢查清單：
先篩 13 檔非 Valid 簽章與 MISSING；查 14 檔兩個高權群組成員；比對 09/10/15 持久化路徑；
04×07 找綁定全介面＋Public×Any 入站規則；12 檔確認每個對外目的端都能對到預期主機名；
19 檔看新裝服務與異常來源登入；最後看 99 檔確認哪些段落因權限而降級。
本repository `analysis/` 提供免安裝的 Python 判讀工具（純標準庫、離線可用）。

---

## Analysis toolkit (analysis/) / 判讀工具箱

The repository ships a dependency-free Python toolkit for reviewing snapshots
(`analysis/`; see `analysis/README.md` for full documentation):

| Script | Purpose |
|---|---|
| `analyze_inventory.py` | Full-inventory review (sections 00–08) |
| `analyze_persistence.py` | 3-layer persistence review (tasks/startup + allowlist) |
| `client_security_review.py` | Customer delivery check: services/processes, ports/connections, schedules/startup |
| `isms_compare.py` | Approved-software list (docx) vs snapshot comparison with version rules |
| `analyze_prtg.py` | PRTG host-specific cross-reference |
| `verify_software.md` / `data_gaps.md` / `allowlist.txt` | SOP, data-gap checklist, confirmed-items registry |

## Security & privacy notes / 安全與隱私聲明

- **Read-only.** The tool never modifies system settings, registry, services or files. Collected commands are query-only (`Get-*`, `quser`, `netsh show`, `docker ps`, `wsl -l`).
- **No installation, no persistence** added by the tool itself.
- **No outbound connections.** Only reverse-DNS queries to the machine's own DNS servers. Cloud metadata endpoints (EC2/GCP/Azure) and external NTP are never queried.
- **Fingerprint sections stay within the same rules:** TPM handling is public-key/hash only (never private keys); secure-storage files are metadata-only; proxy configuration files and environment variables with sensitive names are never dumped; input sampling (#48/#49) is opt-in only (`-SampleInput`).
- **The CSV output is sensitive.** It contains account names, network topology, software and firewall posture. Store and transport snapshots according to your data-handling policy. Do not paste snapshots into public channels.
- Running as a standard user is supported: the tool degrades gracefully and records every privileged section it could not collect into `99_Inventory_Errors.log`.

本工具**唯讀**、不修改任何系統設定、不自行安裝或常駐、不對外連線（僅透過本機 DNS 做反查）。
**輸出 CSV 屬敏感資料**（含帳號、網路拓撲、軟體與防火牆狀態），請依貴方資料處理規範保管與傳輸。
非管理員執行時功能會自動降級，未能取得的段落會完整記錄於 99 錯誤檔，不會靜默遺漏。

---

## Version history / 版本

| Version | Highlights |
|---|---|
| 3.x | Sections 23–29: fingerprint / client-runtime coverage for the 109-item checklist (localization, identity, hardware, network & proxy, user behaviour, system & security, virtualization & cloud, client runtime); `analyze_fingerprint.py` triage |
| 2.x (formerly `WindowsServerInventory_Enhanced_v2.ps1`) | Sections 11–22 (binary forensics, accounts, persistence, drivers, events, posture); baseline metadata template; in-memory reuse for speed (~8 min full run) |
| 1.x (formerly `..._Enhanced.ps1`) | Sections 0–10 incl. scheduled tasks & startup items with persistence heuristics |
| 1.0 | Core 8-section inventory |

---

## Download / 取得

Download `WinSrvInventory.ps1` from **Releases**, or clone this repository.
Verify the download against the checksum published with each release:

```powershell
Get-FileHash .\WinSrvInventory.ps1 -Algorithm SHA256
```

從 **Releases** 下載主腳本，或 clone 本倉庫；每個 release 均附 SHA-256 供驗證。

---

## Support / 支援

Open an issue with: tool version, OS + PowerShell version (from the banner printed at start), and the relevant lines of `99_Inventory_Errors.log` — **redact host names and accounts** before posting.

提 issue 請附：工具版本、開機 banner 上的 OS/PS 版本、99 錯誤檔相關行；**貼文前請先去除主機名與帳號**。

---

## License / 授權

See [LICENSE](LICENSE). / 見 LICENSE 檔案。

---

<a name="繁體中文"></a>
# 繁體中文總覽（English 讀者可略過）

以上英文章節為完整說明，此處提供重點摘要：

1. **這是什麼**：單檔 PowerShell 盤點腳本，一次產出 29 類 CSV（服務/程式/網路/防火牆/排程/啟動項/二進位 hash 簽章/帳號/完整持久化/驅動/事件紀錄/容器 VM/安全基線＋v3 指紋/用戶端執行環境 23–29 段），供離線稽核使用。
2. **怎麼跑**：`.\WinSrvInventory.ps1`（建議管理員）；快速模式加 `-NoHash -SkipForensics`；參數見上方對照表。
3. **安全性**：唯讀、免安裝、不對外連線；輸出 CSV 屬敏感資料請自行保管。
4. **怎麼看**：先跑 `analysis/` 判讀工具或依上方七點檢查清單；填妥 `22_Metadata.template.json` 基準問卷後判讀最完整。
5. **權限**：一般身分可用但五類資料（帳號清單、Security log、WMI/BITS、SecureBoot/BitLocker、他人自啟項）需管理員；缺少的项目會寫入 99 錯誤檔。
