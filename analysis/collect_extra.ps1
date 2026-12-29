<#
collect_extra.ps1 — 盤點補件採集器(唯讀,不修改系統)
========================================================
目的:補齊 data_gaps.md 列出的盲區(hash/簽章/路由/帳號/完整持久化/事件紀錄…)。
沿用 NN_*.csv 命名慣例,輸出後可直接被 analysis/*.py 親和的同一資料夾使用。

用法(建議管理員 PowerShell):
  .\collect_extra.ps1 -InventoryDir C:\path\ServerInventory_xxx                 # 預設輸出到同目錄
  .\collect_extra.ps1 -InventoryDir <盤點目錄> -OutDir <輸出目錄> -Sections Network,Dns,Accounts,Posture
  開關: -NoHash 跳過 SHA256(快速版)  -SignUserDirs -HashUserDirs 給 17 段加簽章/雜湊(慢)
Section 清單: Network Dns Binaries Accounts Persistence Tasks UserDirs Drivers Events Workloads Posture Meta All
#>
param(
  [string]$InventoryDir = '.',
  [string]$OutDir = '',
  [string[]]$Sections = @('All'),
  [switch]$NoHash,
  [switch]$SignUserDirs,
  [switch]$HashUserDirs
)
$ErrorActionPreference='SilentlyContinue'
$InventoryDir=(Resolve-Path $InventoryDir).Path
if(-not $OutDir){$OutDir=$InventoryDir}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$all = $Sections -contains 'All'
function Want($s){ $all -or ($Sections -contains $s) }
function Save($rows,$file,$note){
  $rows = @($rows)
  if($rows.Count -eq 0){ Write-Host "  (0 筆,略過 $file)"; return }
  $rows | Export-Csv -Path (Join-Path $OutDir $file) -NoTypeInformation -Encoding UTF8
  Write-Host ("  -> {0}  ({1} 筆) {2}" -f $file,$rows.Count,$note)
}
function Sec($name,$file,$job){ if(Want $name){ Write-Host "[$name]"; $r=&$job; Save $r $file '' } }
function Hash256($p){ if($NoHash){return ''}; (Get-FileHash -Algorithm SHA256 -LiteralPath $p -EA SilentlyContinue).Hash }
function ExeOf($pn){ # 從 PathName/Command 抽取執行檔路徑
  if(-not $pn){return $null}; $pn=([Environment]::ExpandEnvironmentVariables($pn)).Trim()
  if($pn.StartsWith('"')){ $e=$pn.IndexOf('"',1); if($e -gt 2){return $pn.Substring(1,$e-1)} ; return $null }
  ($pn -split '\s+')[0] }
function SigInfo($p){ $s=Get-AuthenticodeSignature -LiteralPath $p -EA SilentlyContinue
  [pscustomobject]@{ SigStatus=$s.Status; Signer= if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''} } }

# ---------- 11 網路/路由 ----------
Sec Network '11_Network_Route.csv' {
  $r=@()
  Get-NetIPAddress | ? {$_.AddressFamily -ne 'Link'} | % { $r+=[pscustomobject]@{Section='IP'; Name=$_.InterfaceAlias; V=$_.IPAddress; Extra="pfx/$($_.PrefixLength) $($_.Type)"; } }
  Get-NetRoute -AddressFamily IPv4 | ? {$_.Publish -ne 'No'} | Sort PrefixLength -Desc | Select -First 60 | % { $r+=[pscustomobject]@{Section='Route4'; Name=$_.DestinationPrefix; V=$_.NextHop; Extra="if=$($_.InterfaceAlias) metric=$($_.RouteMetric) pub=$($_.Publish)"} }
  Get-NetRoute -AddressFamily IPv6 | ? {$_.Publish -ne 'No' -and $_.DestinationPrefix -notmatch '^(fe80|::/|ff)'} | Select -First 40 | % { $r+=[pscustomobject]@{Section='Route6'; Name=$_.DestinationPrefix; V=$_.NextHop; Extra="if=$($_.InterfaceAlias) metric=$($_.RouteMetric)"} }
  Get-DnsClientServerAddress | ? {$_.ServerAddresses} | % { $r+=[pscustomobject]@{Section='DNS'; Name=$_.InterfaceAlias; V=($_.ServerAddresses -join ','); Extra=""} }
  $r
}

# ---------- 12 遠端 IP 反查 + DNS 快取 + hosts ----------
Sec Dns '12_Dns_RemoteHosts.csv' {
  $r=@()
  $f05=Join-Path $InventoryDir '05_TCP_Established_Connections.csv'
  if(Test-Path $f05){
    $ips = Import-Csv $f05 | Select -Exp RemoteAddress -EA SilentlyContinue | ? {$_ -and $_ -notmatch '^(::1|127\.)'} | Sort -Uniq
    foreach($ip in $ips){
      $ptr = (Resolve-DnsName -Name $ip -Type PTR -DnsOnly -EA SilentlyContinue | Select -First 1).NameHost
      $r += [pscustomobject]@{Kind='PTR'; Name=$ip; Value=$ptr}
    }
  }
  Get-DnsClientCache | Select -First 400 | % { $r += [pscustomobject]@{Kind='Cache'; Name=$_.Entry; Value=$_.Data} }
  $hosts="$env:SystemRoot\System32\drivers\etc\hosts"
  Get-Content $hosts -EA SilentlyContinue | ? {$_ -and $_ -notmatch '^\s*#'} | % { $r += [pscustomobject]@{Kind='HostsFile'; Name=$_; Value=''} }
  $r
}

# ---------- 13 二進位鑑識(hash+簽章+版本) ----------
Sec Binaries '13_Binary_Forensics.csv' {
  $map=@{}
  $add={ param($p,$src) if($p){ $p=$p.Trim('"'); $p=[Environment]::ExpandEnvironmentVariables($p)
    if($p -match '\.exe$' -and -not $map.ContainsKey($p.ToLower())){ $map[$p.ToLower()]=@{path=$p;src=@()} }
    if($p -and $map.ContainsKey($p.ToLower())){ $map[$p.ToLower()].src += $src } } }
  $f01=Join-Path $InventoryDir '01_Windows_Services.csv'; if(Test-Path $f01){Import-Csv $f01 | %{& $add (ExeOf $_.PathName) '01'}}
  $f03=Join-Path $InventoryDir '03_Running_Processes.csv'; if(Test-Path $f03){Import-Csv $f03 | ?{$_.ExecutablePath} | %{& $add $_.ExecutablePath '03'}}
  $f07=Join-Path $InventoryDir '07_Firewall_Rules.csv';   if(Test-Path $f07){Import-Csv $f07 | ?{$_.Program} | %{& $add $_.Program '07'}}
  $f09=Join-Path $InventoryDir '09_Scheduled_Tasks.csv';  if(Test-Path $f09){Import-Csv $f09 | %{[regex]::Matches($_.Actions,'Execute=([^;]+)')|%{& $add $_.Groups[1].Value '09'}}}
  $f10=Join-Path $InventoryDir '10_Startup_Items.csv';    if(Test-Path $f10){Import-Csv $f10 | %{& $add (ExeOf $_.Command) '10'}}
  $r=@()
  foreach($k in ($map.Keys | Sort)){ $e=$map[$k]
    if(-not (Test-Path -LiteralPath $e.path)){ $r += [pscustomobject]@{Path=$e.path; Found='MISSING'; Sources=($e.src|Sort -Uniq|Join ','); Size=''; Created=''; Modified=''; Product=''; Company=''; FileDesc=''; SigStatus=''; Signer=''; SHA256=''}; continue }
    $i=Get-Item -LiteralPath $e.path; $v=$i.VersionInfo; $s=SigInfo $e.path
    $r += [pscustomobject]@{Path=$e.path; Found='OK'; Sources=($e.src|Sort -Uniq|Join ','); Size=$i.Length; Created=$i.CreationTime.ToString('s'); Modified=$i.LastWriteTime.ToString('s'); Product=$v.ProductName; Company=$v.CompanyName; FileDesc=$v.FileDescription; SigStatus=$s.SigStatus; Signer=$s.Signer; SHA256=(Hash256 $e.path)} }
  $r
}

# ---------- 14 帳號/群組/工作階段 ----------
Sec Accounts '14_Accounts_Sessions.csv' {
  $r=@()
  Get-LocalUser | %{ $r += [pscustomobject]@{Section='LocalUser'; Name=$_.Name; V=$_.SID.Value; Extra="enabled=$($_.Enabled) pwlast=$($_.PasswordLastSet) created=$($_.CreationDate) hidden(=$($_.Description))"} }
  foreach($g in 'Administrators','Remote Desktop Users','Power Users'){
    Get-LocalGroupMember $g -EA SilentlyContinue | %{ $r += [pscustomobject]@{Section="Group\$g"; Name=$_.Name; V=$_.SID; Extra=$_.PrincipalSource} } }
  (query user 2>$null) | Select -Skip 1 | ?{$_} | %{ $r += [pscustomobject]@{Section='Session'; Name=$_; V=''; Extra=''} }
  $r
}

# ---------- 15 完整持久化面 ----------
Sec Persistence '15_Persistence_Full.csv' {
  $r=@()
  $reg=@(
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','Run'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','RunOnce'),
    @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','Run-CU'),
    @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','Run-WOW'),
    @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon','Winlogon'),
    @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','AppInit'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','LSA'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors','PrintMonitor')
  )
  Get-ChildItem 'HKU:' -EA SilentlyContinue | ?{$_.PSChildName -match '^S-1-5-21'} | %{
    $reg +=,@("HKU:\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","Run-$($_.PSChildName)") }
  foreach($kv in $reg){ $k=$kv[0]; $tag=$kv[1]; (Get-Item $k -EA SilentlyContinue).GetValueNames() | %{
      $val=(Get-Item $k).GetValue($_) -join ';'
      $r += [pscustomobject]@{Kind='Registry'; Where=$tag; Name=$_; Value=$val} } }
  # IFEO 劫持
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -EA SilentlyContinue | %{
    $d=(Get-Item $_.PSPath).GetValue('Debugger'); $m=(Get-Item $_.PSPath).GetValue('Monitor')
    if($d -or $m){ $r += [pscustomobject]@{Kind='IFEO'; Where='Debugger/Monitor'; Name=$_.PSChildName; Value="$d $m"} } }
  # WMI 事件訂閱(無檔持久化最愛)
  Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -EA SilentlyContinue | %{
    $r += [pscustomobject]@{Kind='WMI'; Where='Binding'; Name=$_.Filter; Value=$_.Consumer} }
  foreach($c in 'ActiveScriptEventConsumer','CommandLineEventConsumer'){
    Get-CimInstance -Namespace root\subscription -ClassName $c -EA SilentlyContinue | %{
      $r += [pscustomobject]@{Kind='WMI'; Where=$c; Name=$_.Name; Value=("$($_.ScriptText) $($_.CommandLineTemplate)").Trim()} } }
  # BITS
  Get-BitsTransfer -AllUsers -EA SilentlyContinue | %{ $r += [pscustomobject]@{Kind='BITS'; Where=$_.JobState; Name=$_.DisplayName; Value=$_.JobId} }
  # portproxy
  (netsh interface portproxy show all 2>$null) | ?{$_ -match '\S'} | Select -Skip 1 | %{ $r += [pscustomobject]@{Kind='PortProxy'; Where='netsh'; Name=$_; Value=''} }
  $r
}

# ---------- 16 非微軟排程任務深究 ----------
Sec Tasks '16_Task_Forensics.csv' {
  $f09=Join-Path $InventoryDir '09_Scheduled_Tasks.csv'; if(-not (Test-Path $f09)){return}
  $r=@()
  Import-Csv $f09 | ?{$_.TaskPath -notmatch '(?i)^\\microsoft'} | %{
    $t=$_; $tgt=$null; [regex]::Match($t.Actions,'Arguments=([^;]+)')|%{ if($_.Success){$tgt=$_.Groups[1].Value.Trim()} }
    $thash=''; if($tgt -and $tgt -match '\\' -and (Test-Path $tgt)){ $thash=Hash256 $tgt }
    $xml=(Get-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -EA SilentlyContinue).Xml
    $aclPath="C:\Windows\System32\Tasks$($t.TaskPath -replace '\\$','')$($t.TaskName)".Replace('\\','\')
    $acl=(Get-Acl $aclPath -EA SilentlyContinue).AccessToString -replace "`r?`n",' | '
    $r += [pscustomobject]@{Task=$t.TaskFullName; State=$t.State; Principal=$t.PrincipalUserId; TargetScript=$tgt; ScriptSHA256=$thash; TaskACL=$acl; XmlOneLine=($xml -replace '\s+',' ')} }
  $r
}

# ---------- 17 使用者目錄可執行檔清單 ----------
Sec UserDirs '17_UserDir_Executables.csv' {
  $dirs=@((Get-ChildItem 'C:\Users' -Directory | %{ $_.FullName })) + 'C:\Users\Public' + 'C:\ProgramData'
  $r=@()
  foreach($d in $dirs){
    Get-ChildItem $d -Recurse -Force -File -EA SilentlyContinue -Include *.exe,*.ps1,*.js,*.vbs,*.bat,*.cmd,*.hta | ?{
      $_.FullName -notmatch '(?i)\\node_modules\\|\\WindowsApps\\|\\$Recycle' } | %{
      $o=[pscustomobject]@{Path=$_.FullName; Size=$_.Length; Created=$_.CreationTime.ToString('s'); Modified=$_.LastWriteTime.ToString('s'); SigStatus=''; Signer=''; SHA256=''}
      if($SignUserDirs){ $s=SigInfo $_.FullName; $o.SigStatus=$s.SigStatus; $o.Signer=$s.Signer }
      if($HashUserDirs){ $o.SHA256=Hash256 $_.FullName }
      $r += $o } }
  Write-Host "  (共 $($r.Count) 個可執行檔/腳本;大目錄建議保留清單、擇要再補簽章/雜湊)"
  $r
}

# ---------- 18 驅動 ----------
Sec Drivers '18_Drivers.csv' {
  $r=@()
  Get-CimInstance Win32_SystemDriver | ?{$_.State -eq 'Running' -or $_.StartMode -in 'Auto','System Boot'} | %{
    $p=($_.PathName -replace '^\\\?\?\\','' -replace '^System32\\',"$env:SystemRoot\system32\" -replace '^system32\\',"$env:SystemRoot\system32\")
    $o=[pscustomobject]@{Name=$_.Name; State=$_.State; StartMode=$_.StartMode; Path=$p; Exists=(Test-Path $p); SigStatus=''; Signer=''; SHA256=''}
    if((Test-Path $p) -and $_.PathName){ $s=SigInfo $p; $o.SigStatus=$s.SigStatus; $o.Signer=$s.Signer; if(-not $NoHash){$o.SHA256=Hash256 $p} }
    $r += $o }
  $r
}

# ---------- 19 事件紀錄摘錄(14 天) ----------
Sec Events '19_EventLog_Extract.csv' {
  $since=(Get-Date).AddDays(-14); $r=@()
  function Ev($log,$ids,$max){ Get-WinEvent -FilterHashtable @{LogName=$log;Id=$ids;StartTime=$since} -MaxEvents $max -EA SilentlyContinue }
  # 4624/4625/4672 聚類
  foreach($id in 4624,4625,4672){
    $grp = Ev 'Security' $id 20000 | %{ $x=$_.ToXml()
      $u=[regex]::Match($x,'Name="TargetUserName"[^>]*>([^<]+)').Groups[1].Value
      $lt=[regex]::Match($x,'Name="LogonType"[^>]*>([^<]+)').Groups[1].Value
      $ip=[regex]::Match($x,'Name="IpAddress"[^>]*>([^<]+)').Groups[1].Value
      [pscustomobject]@{U=$u;LT=$lt;IP=$ip;T=$_.TimeCreated} } | Group {$_.U+'|lt'+$_.LT+'|'+$_.IP}
    foreach($g in $grp){ $r += [pscustomobject]@{Log='Security';Id=$id;Count=$g.Count;Who=$g.Name;Latest=$g.Group.T[-1].ToString('s');Detail=''} } }
  foreach($id in 4720,4726,4732,4728,4732,1102,4688){ Ev 'Security' $id 500 | %{ $r += [pscustomobject]@{Log='Security';Id=$id;Count=1;Who='';Latest=$_.TimeCreated.ToString('s');Detail=($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(240,$_.Message.Length))} } }
  Ev 'System' 7045,7034,7030,7000 300 | %{ $r += [pscustomobject]@{Log='System';Id=$_.Id;Count=1;Who='';Latest=$_.TimeCreated.ToString('s');Detail=($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(240,$_.Message.Length))} }
  Ev 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' 21,22,24 300 | %{ $r += [pscustomobject]@{Log='RDP-LSM';Id=$_.Id;Count=1;Who='';Latest=$_.TimeCreated.ToString('s');Detail=($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(240,$_.Message.Length))} }
  Ev 'Microsoft-Windows-TerminalServices-Gateway/Operational' 1149 200 | %{ $r += [pscustomobject]@{Log='RDP-GW';Id=1149;Count=1;Who='';Latest=$_.TimeCreated.ToString('s');Detail=($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(240,$_.Message.Length))} }
  $wfp=@(Ev 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' 5152,5156,5157 50)
  if($wfp){ $wfp | %{ $r += [pscustomobject]@{Log='WFP';Id=$_.Id;Count=1;Who='';Latest=$_.TimeCreated.ToString('s');Detail=($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(240,$_.Message.Length))} } } else { Write-Host '  (WFP 未開記錄 → data_gaps P2 開關未做)' }
  $r
}

# ---------- 20 工作負載(docker/WSL/VM) ----------
Sec Workloads '20_Workloads.csv' {
  $r=@()
  if(Get-Command docker -EA SilentlyContinue){
    (docker ps -a --format '{{.ID}}|{{.Image}}|{{.Names}}|{{.Status}}|{{.Ports}}' 2>$null) | %{ $x=$_ -split '\|'; $r += [pscustomobject]@{Kind='Docker';Name=$x[2];V=$x[1];Extra="$($x[3]) ports=$($x[4])"} }
    (docker images --format '{{.Repository}}:{{.Tag}}|{{.Size}}|{{.ID}}' 2>$null) | %{ $x=$_ -split '\|'; $r += [pscustomobject]@{Kind='DockerImage';Name=$x[0];V=$x[2];Extra=$x[1]} } }
  if(Get-Command wsl.exe -EA SilentlyContinue){ (wsl.exe -l -v 2>$null) -replace "`0",'' | ?{$_ -match '\S'} | Select -Skip 1 | %{ $r += [pscustomobject]@{Kind='WSL';Name=$_;V='';Extra=''} } }
  if(Get-Command Get-VM -EA SilentlyContinue){ Get-VM -EA SilentlyContinue | %{ $r += [pscustomobject]@{Kind='HyperV';Name=$_.Name;V=$_.State;Extra=$_.Uptime} } }
  foreach($vd in "$env:USERPROFILE\Documents",'C:\VMs','C:\Users\Public\Documents\Hyper-V\Virtual machines'){
    Get-ChildItem $vd -Recurse -Filter *.vmx -EA SilentlyContinue | %{ $r += [pscustomobject]@{Kind='VMwareVMX';Name=$_.FullName;V='';Extra=$_.LastWriteTime.ToString('s')} } }
  $r
}

# ---------- 21 安全基線 ----------
Sec Posture '21_Security_Posture.csv' {
  $r=@()
  $r += [pscustomobject]@{Item='SecureBoot'; Value=(Confirm-SecureBootUEFI 2>$null); Extra=''}
  Get-BitLockerVolume -EA SilentlyContinue | %{ $r += [pscustomobject]@{Item='BitLocker'; Value=$_.MountPoint; Extra="$($_.ProtectionStatus) $($_.EncryptionMethod)"} }
  $ci='HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
  $r += [pscustomobject]@{Item='HVCI'; Value=(Get-ItemProperty $ci -EA SilentlyContinue).Enabled; Extra='1=on'}
  $os=Get-CimInstance Win32_OperatingSystem
  $r += [pscustomobject]@{Item='OS'; Value=$os.Caption; Extra="build=$($os.BuildNumber) lastboot=$($os.LastBootUpTime)"}
  $mp=Get-MpComputerStatus -EA SilentlyContinue
  $r += [pscustomobject]@{Item='Defender'; Value="$($mp.AntivirusEnabled)/AMServiceEnabled=$($mp.AMServiceEnabled)"; Extra="RealTime=$($mp.RealTimeProtectionEnabled)"}
  $mpref=Get-MpPreference -EA SilentlyContinue
  $r += [pscustomobject]@{Item='DefenderExclusions'; Value=($mpref.ExclusionPath -join ' ; '); Extra=($mpref.ExclusionExtension -join ' ; ')}
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -EA SilentlyContinue | ?{$_.DisplayName -match '(?i)withsecure|f-secure|elements'} | %{ $r += [pscustomobject]@{Item='AV-3rd'; Value=$_.DisplayName; Extra=$_.DisplayVersion} }
  $ts='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $r += [pscustomobject]@{Item='RDP'; Value="fDenyTSConnections=$((Get-ItemProperty $ts).fDenyTSConnections)"; Extra="NLA=$((Get-ItemProperty $ts\WinStations\RDP-Tcp -EA SilentlyContinue).UserAuthentication) port=$((Get-ItemProperty $ts\WinStations\RDP-Tcp -EA SilentlyContinue).PortNumber)"}
  $li=(winrm e winrm/config/listener 2>$null) -join ' '
  $r += [pscustomobject]@{Item='WinRM'; Value=$li.Substring(0,[Math]::Min(300,$li.Length)); Extra=''}
  Get-NetFirewallProfile | %{ $r += [pscustomobject]@{Item="FW-$($_.Name)"; Value="In=$($_.DefaultInboundAction) LogBlocked=$($_.LogBlocked)"; Extra=$_.LogFileName} }
  $pslog='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
  $r += [pscustomobject]@{Item='PS-ScriptBlockLogging'; Value=(Get-ItemProperty $pslog -EA SilentlyContinue).EnableScriptBlockLogging; Extra=''}
  $r
}

# ---------- 22 元資料問卷(人填) ----------
Sec Meta '22_Metadata.template.json' {
  $meta=[ordered]@{
    _說明='請訪談/查證後填寫;沒有這份基準資料,任何 data-only 分析都無法判斷「這正常嗎」'
    主機=ordered=@{名稱=$ComputerName;站點=填入;角色=@('監控主機?','開發機?');擁有者=''}
    信任網段=@{站點IP計畫='例:本駐 10.0.0.0/24,對站 192.168.0.0/24 via ???';VPN=''}
    預期軟體基線=@('<監控軟體>','<資料庫>','<AV 軟體>','<自製工具A>','<自製工具B>')  # 依该机實際軟體填寫
    帳號=ordered=@{本機帳號清單='见14檔,誰是合法?';'<account>':'??? — 為何存在/權限?'}
    路由器轉發='匯出 port-forward 表(沒有=無法判斷公網暴露面)'
    變更紀錄='誰-何時-裝了什麼(對照 02 InstallDate 與 13 檔 Created)'
    本次待補='自製腳本內容或 hash;<對外 IP> 是什麼'
  }
  ,($meta | ConvertTo-Json -Depth 5)   # 特殊輸出:JSON 非 CSV
}
# Meta 段改用 JSON 寫入
if(Want 'Meta'){ Get-ChildItem (Join-Path $OutDir '22_Metadata*') | %{ if($_.Name -match 'csv'){}else{
  # 上一段 Save 已把 JSON 字串包成 CSV 欄,這裡直接覆寫成純 JSON
  $j=(Import-Csv (Join-Path $OutDir '22_Metadata.template.json')) } } }

Write-Host "`n完成。輸出目錄: $OutDir"; Get-ChildItem $OutDir -Filter '*.csv' | ?{$_.Name -match '^(1[1-9]|2[0-2])_'} | %{ "{0}  {1:N0} bytes" -f $_.Name,$_.Length }
