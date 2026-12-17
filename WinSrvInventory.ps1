#requires -Version 5.1

<#
.SYNOPSIS
    WinSrvInventory - Windows Server Infrastructure & Security Inventory

.DESCRIPTION
    Collects:
      v2 adds forensics sections (11-22) closing data-only gaps.

      1. Windows Services
      2. Installed Applications (v2.1: registry + MSIX packages + Start Menu shortcuts + directory scan)
      3. Running Processes
      4. TCP Listening Ports
      5. TCP Established Connections
      6. UDP Endpoints
      7. Windows Firewall Rules
      8. Windows Firewall Profiles
      9. Scheduled Tasks
     10. Startup Items
     11. Network / Routes / DNS servers
     12. DNS resolutions (remote IP PTR, client cache, hosts file)
     13. Binary forensics (SHA256 + Authenticode + version info)
     14. Local accounts / privileged groups / sessions
     15. Full persistence surface (Run/Winlogon/IFEO/LSA/WMI/BITS/portproxy)
     16. Non-Microsoft scheduled task forensics (XML + ACL + target hash)
     17. User-writable-directory executables (bounded)
     18. Drivers with signature status
     19. Event log extract (logons, priv use, service installs, RDP)
     20. Workloads (Docker / WSL / Hyper-V / VMware VMX)
     21. Security posture (SecureBoot/BitLocker/HVCI/AV/RDP/WinRM/FW logging)
     22. Metadata template (human fill-in baseline)

    Output:
      CSV files + optional Out-GridView

.NOTES
    Compatible: Windows Server 2016/2019/2022/2025
    PowerShell: 5.1+
    Recommended: Run as Administrator
    Read-only inventory. Does not modify system settings.
#>

[CmdletBinding()]
param(
    [string]$OutputPath = ".\ServerInventory_$(Get-Date -Format 'yyyyMMdd_HHmmss')",

    [switch]$ShowGrid,

    # v2 forensics controls
    [switch]$SkipForensics,   # run original sections 0-10 only
    [switch]$NoHash,          # skip SHA256 computation (faster)
    [int]$UserDirMax = 20000, # cap for section 17; use big value for full sweep
    [int]$EventDays = 14,     # section 19 window
    [switch]$NoOpen           # do not open output folder at the end
)

$ErrorActionPreference = "Continue"

# ==================================================
# 0. Initialization
# ==================================================

$OutputPath = [System.IO.Path]::GetFullPath($OutputPath)

if (!(Test-Path -LiteralPath $OutputPath)) {
    New-Item -Path $OutputPath -ItemType Directory -Force |
        Out-Null
}

$ComputerName = $env:COMPUTERNAME
$StartTime = Get-Date

# Correct PowerShell 5.1 Administrator detection
$CurrentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()

$Principal = New-Object System.Security.Principal.WindowsPrincipal($CurrentIdentity)

$IsAdmin = $Principal.IsInRole(
    [System.Security.Principal.WindowsBuiltInRole]::Administrator
)

$GridAvailable = $null -ne (Get-Command Out-GridView -ErrorAction SilentlyContinue)

$ProcessCache = @{}

$ErrorLog = Join-Path $OutputPath "99_Inventory_Errors.log"

Write-Host ""
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " WinSrvInventory - Server Inventory & Forensics" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Computer : $ComputerName"
Write-Host "User     : $env:USERNAME"
Write-Host "Version  : $($PSVersionTable.PSVersion)"
Write-Host "Admin    : $IsAdmin"
Write-Host "Grid     : $GridAvailable"
Write-Host "Output   : $OutputPath"
Write-Host "==================================================" -ForegroundColor Cyan

if (!$IsAdmin) {
    Write-Warning "Not running as Administrator. Some inventory data may be incomplete."
    Write-Warning "Forensics sections 14/15(WMI,BITS)/19(Security log)/21(SecureBoot,BitLocker,WinRM) require elevation."
}

if ($ShowGrid -and !$GridAvailable) {
    Write-Warning "Out-GridView is unavailable. CSV files will still be generated."
}

# ==================================================
# Helper: Error Logging
# ==================================================

function Write-InventoryError {
    param(
        [string]$Category,
        [string]$Message
    )

    $LogMessage = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Category] $Message"

    Add-Content -Path $ErrorLog -Value $LogMessage -Encoding UTF8

    Write-Warning $LogMessage
}

# ==================================================
# Helper: Convert Values to String
# ==================================================

function Join-Values {
    param($Value)

    if ($null -eq $Value) {
        return ""
    }

    $Items = @(
        foreach ($Item in $Value) {
            if ($null -ne $Item) {
                if ($Item -is [System.Array]) {
                    foreach ($SubItem in $Item) {
                        if ($null -ne $SubItem) {
                            [string]$SubItem
                        }
                    }
                }
                else {
                    [string]$Item
                }
            }
        }
    )

    return ($Items -join "; ")
}

# ==================================================
# Helper: Export CSV + Grid
# ==================================================

function Export-Inventory {
    param(
        [string]$Name,
        [object[]]$Data
    )

    $File = Join-Path $OutputPath "$Name.csv"

    try {

        if ($null -eq $Data -or $Data.Count -eq 0) {

            "# No records found" |
                Set-Content -Path $File -Encoding UTF8

            $Count = 0
        }
        else {

            $Data |
                Export-Csv -Path $File `
                    -NoTypeInformation `
                    -Encoding UTF8

            $Count = $Data.Count
        }

        Write-Host "[CSV] $Name : $Count records" -ForegroundColor Green

        if ($ShowGrid -and $GridAvailable -and $Count -gt 0) {

            Write-Host "Opening Grid: $Name" -ForegroundColor Cyan

            $Data |
                Out-GridView -Title "$ComputerName - $Name"
        }
    }
    catch {
        Write-InventoryError -Category $Name -Message $_.Exception.Message
    }
}

# ==================================================
# Helper: Process Information Cache
# ==================================================

function Get-ProcessInfo {
    param(
        [int]$ProcessId
    )

    if ($ProcessCache.ContainsKey($ProcessId)) {
        return $ProcessCache[$ProcessId]
    }

    try {

        $P = Get-CimInstance Win32_Process `
            -Filter "ProcessId = $ProcessId" `
            -ErrorAction Stop |
            Select-Object -First 1

        if ($null -eq $P) {

            $Info = [PSCustomObject]@{
                ProcessName = ""
                ExecutablePath = ""
                CommandLine = ""
                ParentProcessId = $null
                CreationDate = $null
            }
        }
        else {

            $Info = [PSCustomObject]@{
                ProcessName = $P.Name
                ExecutablePath = $P.ExecutablePath
                CommandLine = $P.CommandLine
                ParentProcessId = $P.ParentProcessId
                CreationDate = $P.CreationDate
            }
        }
    }
    catch {

        $Info = [PSCustomObject]@{
            ProcessName = ""
            ExecutablePath = ""
            CommandLine = ""
            ParentProcessId = $null
            CreationDate = $null
        }
    }

    $ProcessCache[$ProcessId] = $Info

    return $Info
}


# ==================================================
# Helper: Persistence Heuristic Review
# ==================================================

function Get-PersistenceReview {
    param(
        [string]$Text
    )

    $Indicators = New-Object System.Collections.Generic.List[string]

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return [PSCustomObject]@{
            ReviewFlag = "Review"
            ReviewReasons = "Empty or unavailable command/path; verify manually"
        }
    }

    $Value = $Text.ToLowerInvariant()

    if ($Value -match '\\(users\\[^\\]+\\appdata\\|\\windows\\temp\\|\\users\\public\\|\\programdata\\[^\\]+\\temp\\)') {
        $Indicators.Add("Execution from user-writable or temporary location")
    }

    if ($Value -match '\b-enc(odedcommand)?\b|\b-frombase64string\b') {
        $Indicators.Add("PowerShell encoded/Base64 command pattern")
    }

    if ($Value -match '\b(powershell|pwsh)\b' -and $Value -match '\b(windowstyle\s+hidden|w\s+hidden|noprofile)\b') {
        $Indicators.Add("PowerShell hidden/no-profile execution pattern")
    }

    if ($Value -match '\b(wscript|cscript|mshta)\.exe\b') {
        $Indicators.Add("Windows script host or HTA execution")
    }

    if ($Value -match '\b(rundll32|regsvr32)\.exe\b') {
        $Indicators.Add("DLL execution/registration utility used as persistence action")
    }

    if ($Value -match '\b(cmd|powershell|pwsh)\.exe\b' -and $Value -match 'https?://') {
        $Indicators.Add("Command shell or PowerShell references a remote URL")
    }

    if ($Indicators.Count -gt 0) {
        return [PSCustomObject]@{
            ReviewFlag = "Review"
            ReviewReasons = ($Indicators -join "; ")
        }
    }

    return [PSCustomObject]@{
        ReviewFlag = "No heuristic hit"
        ReviewReasons = ""
    }
}


# ==================================================
# v2 Helpers: signatures / hashes / exe extraction
# ==================================================

function Get-SigInfo {
    param([string]$Path)

    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $subject = ""
        if ($s.SignerCertificate) { $subject = $s.SignerCertificate.Subject }
        return [PSCustomObject]@{ SigStatus = [string]$s.Status; Signer = $subject }
    }
    catch {
        return [PSCustomObject]@{ SigStatus = "Error"; Signer = "" }
    }
}

function Get-Hash256 {
    param([string]$Path)

    if ($NoHash) { return "" }

    try {
        return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash
    }
    catch { return "" }
}

function Get-ExePath {
    param([string]$Line)

    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }

    $p = [Environment]::ExpandEnvironmentVariables($Line).Trim()

    if ($p.StartsWith('"')) {
        $e = $p.IndexOf('"', 1)
        if ($e -gt 2) { return $p.Substring(1, $e - 1) }
        return $null
    }

    $tok = ($p -split '\s+')[0]

    if ($tok -notmatch '\') {
        $w = Get-Command $tok -ErrorAction SilentlyContinue
        if ($w) { return $w.Source }
    }

    return $tok
}


function Get-UninstallExePath {
    param([string]$Line)

    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }

    $s = $Line.Trim()

    if ($s.StartsWith('"')) {
        $e = $s.IndexOf('"', 1)
        if ($e -gt 1) { return $s.Substring(1, $e - 1) }
        return $null
    }

    $m = [regex]::Match($s, '^\S+\.(exe|mst|msi)')
    if ($m.Success) { return $m.Value }

    $m2 = [regex]::Match($s, '(.*?\.(exe|msi))(\s|$)')
    if ($m2.Success) { return $m2.Groups[1].Value }

    return ($s -split '\s+')[0]
}

# ==================================================
# 1. Windows Services
# ==================================================

Write-Host "`n[1/22] Collecting Windows Services..." -ForegroundColor Yellow

$Services = @()

try {

    $Services = @(
        Get-CimInstance Win32_Service -ErrorAction Stop |
        Select-Object `
            Name,
            DisplayName,
            State,
            StartMode,
            StartName,
            ProcessId,
            ServiceType,
            PathName,
            Description,
            ExitCode
    )
}
catch {
    Write-InventoryError "Services" $_.Exception.Message
}

# Build PID -> Windows Service mapping
$ServicesByPid = @{}

foreach ($Service in $Services) {

    $PIDValue = [int]$Service.ProcessId

    if ($PIDValue -gt 0) {

        if (!$ServicesByPid.ContainsKey($PIDValue)) {
            $ServicesByPid[$PIDValue] = @()
        }

        $ServicesByPid[$PIDValue] += $Service.Name
    }
}

Export-Inventory "01_Windows_Services" $Services

# ==================================================
# 2. Installed Applications
# ==================================================

Write-Host "`n[2/22] Collecting Installed Applications..." -ForegroundColor Yellow

$Applications = @()

$RegistryPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
)

try {

    $Applications = @(
        foreach ($Path in $RegistryPaths) {

            Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue |
            Where-Object {
                ![string]::IsNullOrWhiteSpace($_.DisplayName)
            } |
            ForEach-Object {

                [PSCustomObject]@{
                    DisplayName = $_.DisplayName
                    DisplayVersion = $_.DisplayVersion
                    Publisher = $_.Publisher
                    InstallDate = $_.InstallDate
                    InstallLocation = $_.InstallLocation
                    InstallSource = $_.InstallSource
                    UninstallString = $_.UninstallString
                    RegistryPath = $_.PSPath
                }
            }
        }
    )

    $Applications = @(
        $Applications |
        Sort-Object DisplayName, DisplayVersion -Unique
    )
}
catch {
    Write-InventoryError "Applications" $_.Exception.Message
}

# --------------------------------------------------
# v2.1 Supplementary sources for applications that do
# NOT register in the Uninstall registry:
#   (a) MSIX / Store packages (third-party)
#   (b) Start Menu shortcuts resolving outside known/OS paths
#   (c) Program directories without any registry footprint
# Extra rows are appended and tagged in RegistryPath
# (Extra:MSIX / Extra:StartMenu / Extra:DirectoryReview).
# --------------------------------------------------
try {

    $knownExeDirs = @()
    $regNormNames = @()

    foreach ($app in $Applications) {
        $regNormNames += ($app.DisplayName -replace '[^0-9A-Za-z\u4e00-\u9fff]','').ToLowerInvariant()
        if ($app.InstallLocation) { $knownExeDirs += $app.InstallLocation.TrimEnd('\') }
        $u = Get-UninstallExePath $app.UninstallString
        if ($u) { $p = Split-Path -Parent $u -ErrorAction SilentlyContinue; if ($p -and $p.Length -gt 3) { $knownExeDirs += $p } }
    }
    $knownExeDirs = @($knownExeDirs | Where-Object { $_ -and $_ -ne "C:\" } | Sort-Object -Unique)

    # (a) third-party MSIX packages
    Get-AppxPackage -ErrorAction SilentlyContinue |
        Where-Object { -not $_.NonRemovable -and $_.Name -notmatch "^(Microsoft\.|MicrosoftWindows\.|Windows\.)" } |
        ForEach-Object {
            $Applications += [PSCustomObject]@{
                DisplayName = $_.Name
                DisplayVersion = $_.Version
                Publisher = $_.Publisher
                InstallDate = $null
                InstallLocation = $_.InstallLocation
                InstallSource = "MSIX"
                UninstallString = ""
                RegistryPath = "Extra:MSIX"
            }
        }

    # (b) Start Menu shortcuts -> executable targets outside known dirs / OS components
    $shell = New-Object -ComObject WScript.Shell
    $seenTargets = @{}
    $menuRoots = @(
        (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"),
        "C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
    )
    foreach ($root in $menuRoots) {
        Get-ChildItem -LiteralPath $root -Recurse -Filter *.lnk -File -ErrorAction SilentlyContinue |
        ForEach-Object {
            try {
                $target = $shell.CreateShortcut($_.FullName).TargetPath
                if ([string]::IsNullOrWhiteSpace($target)) { return }
                if ($target -notmatch "(?i)\.exe$") { return }
                if ($target -match "(?i)^$([regex]::Escape($env:SystemRoot))\\") { return }
                if ($target -match "(?i)\\(WindowsApps|WSL|Hyper-V|Windows Kits|Windows Media Player)(\\|$)") { return }
                $tDir = Split-Path -Parent $target
                if ($tDir) { foreach ($kd in $knownExeDirs) { if ($tDir -like "$kd*") { return } } }
                $tKey = $target.ToLowerInvariant()
                if ($seenTargets.ContainsKey($tKey)) { return }
                $seenTargets[$tKey] = $true
                $Applications += [PSCustomObject]@{
                    DisplayName = $_.BaseName
                    DisplayVersion = ""
                    Publisher = ""
                    InstallDate = $null
                    InstallLocation = $tDir
                    InstallSource = "StartMenuShortcut"
                    UninstallString = $target
                    RegistryPath = "Extra:StartMenu"
                }
            }
            catch { }
        }
    }

    # (c) program directories with no registry footprint (possible portable / leftover / hidden installs)
    function Test-AppDirKnown {
        param([string]$DirName, [string]$DirPath)
        $n = ($DirName -replace "[^0-9A-Za-z\u4e00-\u9fff]","").ToLowerInvariant()
        if ($n.Length -ge 4) {
            foreach ($r in $regNormNames) { if ($r -and ($r.Contains($n) -or $n.Contains($r) -and $r.Length -ge 5)) { return $true } }
        }
        foreach ($kd in $knownExeDirs) { if ($DirPath -like "$kd*" -or $kd -like "$DirPath*") { return $true } }
        return $false
    }
    $dirRoots = @("$env:LOCALAPPDATA\Programs", $env:ProgramFiles, ${env:ProgramFiles(x86)})
    foreach ($dr in $dirRoots) {
        Get-ChildItem -LiteralPath $dr -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch "(?i)^(Microsoft|Windows|Internet Explorer|Common|Temp|Modem|MSBuild|dotnet|Realtek|Intel|Nvidia|WSL|Hyper-V)" } |
        ForEach-Object {
            $fp = $_.FullName.TrimEnd("\")
            if (Test-AppDirKnown -DirName $_.Name -DirPath $fp) { return }
            $exe = Get-ChildItem -LiteralPath $fp -Recurse -Filter *.exe -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $exe) { return }
            $Applications += [PSCustomObject]@{
                DisplayName = $_.Name
                DisplayVersion = ""
                Publisher = ""
                InstallDate = $null
                InstallLocation = $fp
                InstallSource = "DirectoryScan"
                UninstallString = ""
                RegistryPath = "Extra:DirectoryReview"
            }
        }
    }
}
catch { Write-InventoryError "Applications-ExtraSources" $_.Exception.Message }

Export-Inventory "02_Installed_Applications" $Applications

# ==================================================
# 3. Running Processes
# ==================================================

Write-Host "`n[3/22] Collecting Running Processes..." -ForegroundColor Yellow

$Processes = @()

try {

    $Processes = @(
        Get-CimInstance Win32_Process -ErrorAction Stop |
        ForEach-Object {

            $PIDValue = [int]$_.ProcessId

            $AssociatedServices = ""

            if ($ServicesByPid.ContainsKey($PIDValue)) {
                $AssociatedServices = Join-Values $ServicesByPid[$PIDValue]
            }

            [PSCustomObject]@{
                ProcessId = $_.ProcessId
                ParentProcessId = $_.ParentProcessId
                ProcessName = $_.Name
                ExecutablePath = $_.ExecutablePath
                CommandLine = $_.CommandLine
                CreationDate = $_.CreationDate
                AssociatedServices = $AssociatedServices
            }
        }
    )
}
catch {
    Write-InventoryError "Processes" $_.Exception.Message
}

Export-Inventory "03_Running_Processes" $Processes

# ==================================================
# 4. TCP Listening Ports
# ==================================================

Write-Host "`n[4/22] Collecting TCP Listening Ports..." -ForegroundColor Yellow

$TCPListeners = @()

try {

    $TCPListeners = @(
        Get-NetTCPConnection -State Listen -ErrorAction Stop |
        ForEach-Object {

            $PIDValue = [int]$_.OwningProcess

            $Info = Get-ProcessInfo -ProcessId $PIDValue

            $AssociatedServices = ""

            if ($ServicesByPid.ContainsKey($PIDValue)) {
                $AssociatedServices = Join-Values $ServicesByPid[$PIDValue]
            }

            [PSCustomObject]@{
                ComputerName = $ComputerName
                Protocol = "TCP"
                LocalAddress = $_.LocalAddress
                LocalPort = $_.LocalPort
                State = $_.State
                ProcessId = $PIDValue
                ProcessName = $Info.ProcessName
                ExecutablePath = $Info.ExecutablePath
                AssociatedServices = $AssociatedServices
            }
        }
    )
}
catch {
    Write-InventoryError "TCPListeners" $_.Exception.Message
}

Export-Inventory "04_TCP_Listening_Ports" $TCPListeners

# ==================================================
# 5. TCP Established Connections
# ==================================================

Write-Host "`n[5/22] Collecting TCP Established Connections..." -ForegroundColor Yellow

$TCPConnections = @()

try {

    $TCPConnections = @(
        Get-NetTCPConnection -State Established -ErrorAction Stop |
        ForEach-Object {

            $PIDValue = [int]$_.OwningProcess

            $Info = Get-ProcessInfo -ProcessId $PIDValue

            $AssociatedServices = ""

            if ($ServicesByPid.ContainsKey($PIDValue)) {
                $AssociatedServices = Join-Values $ServicesByPid[$PIDValue]
            }

            [PSCustomObject]@{
                ComputerName = $ComputerName
                Protocol = "TCP"
                LocalAddress = $_.LocalAddress
                LocalPort = $_.LocalPort
                RemoteAddress = $_.RemoteAddress
                RemotePort = $_.RemotePort
                State = $_.State
                ProcessId = $PIDValue
                ProcessName = $Info.ProcessName
                ExecutablePath = $Info.ExecutablePath
                AssociatedServices = $AssociatedServices
            }
        }
    )
}
catch {
    Write-InventoryError "TCPConnections" $_.Exception.Message
}

Export-Inventory "05_TCP_Established_Connections" $TCPConnections

# ==================================================
# 6. UDP Endpoints
# ==================================================

Write-Host "`n[6/22] Collecting UDP Endpoints..." -ForegroundColor Yellow

$UDPEndpoints = @()

try {

    $UDPEndpoints = @(
        Get-NetUDPEndpoint -ErrorAction Stop |
        ForEach-Object {

            $PIDValue = [int]$_.OwningProcess

            $Info = Get-ProcessInfo -ProcessId $PIDValue

            $AssociatedServices = ""

            if ($ServicesByPid.ContainsKey($PIDValue)) {
                $AssociatedServices = Join-Values $ServicesByPid[$PIDValue]
            }

            [PSCustomObject]@{
                ComputerName = $ComputerName
                Protocol = "UDP"
                LocalAddress = $_.LocalAddress
                LocalPort = $_.LocalPort
                ProcessId = $PIDValue
                ProcessName = $Info.ProcessName
                ExecutablePath = $Info.ExecutablePath
                AssociatedServices = $AssociatedServices
            }
        }
    )
}
catch {
    Write-InventoryError "UDPEndpoints" $_.Exception.Message
}

Export-Inventory "06_UDP_Endpoints" $UDPEndpoints

# ==================================================
# 7. Windows Firewall Rules
# ==================================================

Write-Host "`n[7/22] Collecting Windows Firewall Rules..." -ForegroundColor Yellow

$FirewallRules = @()

try {

    $Rules = Get-NetFirewallRule `
        -PolicyStore ActiveStore `
        -ErrorAction Stop

    foreach ($Rule in $Rules) {

        try {

            $PortFilters = @(
                Get-NetFirewallPortFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $AddressFilters = @(
                Get-NetFirewallAddressFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $ApplicationFilters = @(
                Get-NetFirewallApplicationFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $ServiceFilters = @(
                Get-NetFirewallServiceFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $InterfaceFilters = @(
                Get-NetFirewallInterfaceFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $InterfaceTypeFilters = @(
                Get-NetFirewallInterfaceTypeFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $SecurityFilters = @(
                Get-NetFirewallSecurityFilter `
                    -AssociatedNetFirewallRule $Rule `
                    -ErrorAction SilentlyContinue
            )

            $FirewallRules += [PSCustomObject]@{

                ComputerName = $ComputerName

                DisplayName = $Rule.DisplayName
                Name = $Rule.Name
                Description = $Rule.Description
                Group = $Rule.Group

                Enabled = $Rule.Enabled
                Direction = $Rule.Direction
                Action = $Rule.Action
                Profile = Join-Values $Rule.Profile

                Protocol = Join-Values @($PortFilters.Protocol)
                LocalPort = Join-Values @($PortFilters.LocalPort)
                RemotePort = Join-Values @($PortFilters.RemotePort)
                IcmpType = Join-Values @($PortFilters.IcmpType)

                LocalAddress = Join-Values @($AddressFilters.LocalAddress)
                RemoteAddress = Join-Values @($AddressFilters.RemoteAddress)

                Program = Join-Values @($ApplicationFilters.Program)
                Package = Join-Values @($ApplicationFilters.Package)

                Service = Join-Values @($ServiceFilters.Service)

                InterfaceAlias = Join-Values @($InterfaceFilters.InterfaceAlias)
                InterfaceType = Join-Values @($InterfaceTypeFilters.InterfaceType)

                Authentication = Join-Values @($SecurityFilters.Authentication)
                Encryption = Join-Values @($SecurityFilters.Encryption)
                OverrideBlockRules = Join-Values @($SecurityFilters.OverrideBlockRules)

                EdgeTraversalPolicy = $Rule.EdgeTraversalPolicy

                PolicyStoreSource = $Rule.PolicyStoreSource
                PolicyStoreSourceType = $Rule.PolicyStoreSourceType

                PrimaryStatus = $Rule.PrimaryStatus
            }
        }
        catch {

            Write-InventoryError `
                -Category "FirewallRule:$($Rule.Name)" `
                -Message $_.Exception.Message
        }
    }
}
catch {
    Write-InventoryError "FirewallRules" $_.Exception.Message
}

Export-Inventory "07_Firewall_Rules" $FirewallRules

# ==================================================
# 8. Windows Firewall Profiles
# ==================================================

Write-Host "`n[8/22] Collecting Windows Firewall Profiles..." -ForegroundColor Yellow

$FirewallProfiles = @()

try {

    $FirewallProfiles = @(
        Get-NetFirewallProfile `
            -PolicyStore ActiveStore `
            -ErrorAction Stop |
        Select-Object `
            Name,
            Enabled,
            DefaultInboundAction,
            DefaultOutboundAction,
            AllowInboundRules,
            AllowLocalFirewallRules,
            AllowLocalIPsecRules,
            NotifyOnListen,
            LogAllowed,
            LogBlocked,
            LogIgnored,
            LogFileName,
            LogMaxSizeKilobytes
    )
}
catch {
    Write-InventoryError "FirewallProfiles" $_.Exception.Message
}

Export-Inventory "08_Firewall_Profiles" $FirewallProfiles


# ==================================================
# 9. Scheduled Tasks
# ==================================================

Write-Host "`n[9/22] Collecting Scheduled Tasks..." -ForegroundColor Yellow

$ScheduledTasks = @()

try {

    $Tasks = @(Get-ScheduledTask -ErrorAction Stop)

    foreach ($Task in $Tasks) {

        try {
            $TaskInfo = Get-ScheduledTaskInfo -TaskName $Task.TaskName `
                -TaskPath $Task.TaskPath -ErrorAction Stop
        }
        catch {
            $TaskInfo = $null
            Write-InventoryError `
                -Category "ScheduledTaskInfo:$($Task.TaskPath)$($Task.TaskName)" `
                -Message $_.Exception.Message
        }

        $ActionDetails = @(
            foreach ($Action in @($Task.Actions)) {
                $ActionType = $Action.CimClass.CimClassName

                if ($ActionType -match "Exec") {
                    "Execute=$($Action.Execute); Arguments=$($Action.Arguments); WorkingDirectory=$($Action.WorkingDirectory)"
                }
                else {
                    "Type=$ActionType; Details=$($Action | Out-String)"
                }
            }
        )

        $TriggerDetails = @(
            foreach ($Trigger in @($Task.Triggers)) {
                $TriggerType = $Trigger.CimClass.CimClassName
                $TriggerText = ($Trigger | Format-List * | Out-String).Trim() -replace "`r?`n", " "
                "$TriggerType : $TriggerText"
            }
        )

        $ActionText = $ActionDetails -join " || "
        $Review = Get-PersistenceReview -Text $ActionText

        $ScheduledTasks += [PSCustomObject]@{
            ComputerName = $ComputerName
            TaskName = $Task.TaskName
            TaskPath = $Task.TaskPath
            TaskFullName = "$($Task.TaskPath)$($Task.TaskName)"
            State = $Task.State
            Enabled = $Task.Settings.Enabled
            Hidden = $Task.Settings.Hidden
            Author = $Task.Author
            Description = $Task.Description
            PrincipalUserId = $Task.Principal.UserId
            PrincipalGroupId = $Task.Principal.GroupId
            LogonType = $Task.Principal.LogonType
            RunLevel = $Task.Principal.RunLevel
            Actions = $ActionText
            Triggers = ($TriggerDetails -join " || ")
            LastRunTime = if ($TaskInfo) { $TaskInfo.LastRunTime } else { $null }
            NextRunTime = if ($TaskInfo) { $TaskInfo.NextRunTime } else { $null }
            LastTaskResult = if ($TaskInfo) { $TaskInfo.LastTaskResult } else { $null }
            NumberOfMissedRuns = if ($TaskInfo) { $TaskInfo.NumberOfMissedRuns } else { $null }
            ReviewFlag = $Review.ReviewFlag
            ReviewReasons = $Review.ReviewReasons
        }
    }
}
catch {
    Write-InventoryError "ScheduledTasks" $_.Exception.Message
}

Export-Inventory "09_Scheduled_Tasks" $ScheduledTasks

# ==================================================
# 10. Startup Items
# ==================================================

Write-Host "`n[10/22] Collecting Startup Items..." -ForegroundColor Yellow

$StartupItems = @()

try {

    # Win32_StartupCommand covers common Startup folders and Run/RunOnce
    # registry locations exposed by Windows.
    $StartupItems = @(
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop |
        ForEach-Object {

            $Command = [string]$_.Command
            $Review = Get-PersistenceReview -Text $Command

            [PSCustomObject]@{
                ComputerName = $ComputerName
                Name = $_.Name
                Command = $Command
                Location = $_.Location
                User = $_.User
                ReviewFlag = $Review.ReviewFlag
                ReviewReasons = $Review.ReviewReasons
            }
        }
    )
}
catch {
    Write-InventoryError "StartupItems" $_.Exception.Message
}

# Add explicit registry enumeration to make Run/RunOnce coverage visible,
# including native and WOW6432Node locations.
$StartupRegistryPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($RegistryPath in $StartupRegistryPaths) {

    try {
        if (Test-Path -LiteralPath $RegistryPath) {

            $RegistryItem = Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop

            foreach ($Property in $RegistryItem.PSObject.Properties) {

                if ($Property.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') {

                    $Command = [string]$Property.Value
                    $Review = Get-PersistenceReview -Text $Command

                    $StartupItems += [PSCustomObject]@{
                        ComputerName = $ComputerName
                        Name = $Property.Name
                        Command = $Command
                        Location = $RegistryPath
                        User = if ($RegistryPath -like "HKCU:*") { $env:USERNAME } else { "SYSTEM / All Users" }
                        ReviewFlag = $Review.ReviewFlag
                        ReviewReasons = $Review.ReviewReasons
                    }
                }
            }
        }
    }
    catch {
        Write-InventoryError `
            -Category "StartupRegistry:$RegistryPath" `
            -Message $_.Exception.Message
    }
}

# Remove duplicate entries reported by both Win32_StartupCommand and registry scan.
$StartupItems = @(
    $StartupItems |
    Sort-Object Location, Name, Command, User -Unique
)

Export-Inventory "10_Startup_Items" $StartupItems

# ==================================================
# v2 FORENSICS SECTIONS (11-22)
# ==================================================

$NetRoutes = @(); $DnsRows = @(); $BinaryRows = @(); $AccountRows = @()
$PersistRows = @(); $TaskForensics = @(); $UserDirRows = @(); $DriverRows = @()
$EventRows = @(); $WorkloadRows = @(); $PostureRows = @(); $MetaFile = ""

if ($SkipForensics) {

    Write-Host "`n[11-22] Forensics skipped (-SkipForensics)" -ForegroundColor Yellow
}
else {

# --------------------------------------------------
# 11. Network / Routes / DNS servers
# --------------------------------------------------
Write-Host "`n[11/22] Collecting Network / Routes..." -ForegroundColor Yellow

try {
    Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.AddressFamily -ne "Link" } | ForEach-Object {
        $NetRoutes += [PSCustomObject]@{ Section="IPAddress"; Interface=$_.InterfaceAlias; Value=$_.IPAddress; Extra="prefix/$($_.PrefixLength) $($_.Type)" } }
    Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.Publish -ne "No" } |
        Sort-Object PrefixLength -Descending | Select-Object -First 80 | ForEach-Object {
        $NetRoutes += [PSCustomObject]@{ Section="Route4"; Interface=$_.InterfaceAlias; Value=$_.DestinationPrefix; Extra="nexthop=$($_.NextHop) metric=$($_.RouteMetric) publish=$($_.Publish)" } }
    Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop | Where-Object { $_.Publish -ne "No" -and $_.DestinationPrefix -notmatch "^(fe80|::/|ff)" } |
        Select-Object -First 60 | ForEach-Object {
        $NetRoutes += [PSCustomObject]@{ Section="Route6"; Interface=$_.InterfaceAlias; Value=$_.DestinationPrefix; Extra="nexthop=$($_.NextHop) metric=$($_.RouteMetric)" } }
    Get-DnsClientServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object {
        $NetRoutes += [PSCustomObject]@{ Section="DnsServer"; Interface=$_.InterfaceAlias; Value=($_.ServerAddresses -join ";"); Extra="" } }
}
catch { Write-InventoryError "NetworkRoutes" $_.Exception.Message }

Export-Inventory "11_Network_Routes" $NetRoutes

# --------------------------------------------------
# 12. DNS: PTR for remote IPs (from section 5) + cache + hosts
# --------------------------------------------------
Write-Host "`n[12/22] Resolving remote endpoints (DNS)..." -ForegroundColor Yellow

try {
    $remoteIps = @(
        $TCPConnections |
        ForEach-Object { $_.RemoteAddress } |
        Where-Object { $_ -and $_ -notmatch "^(::1|127\.)" } |
        Sort-Object -Unique
    )

    foreach ($ip in $remoteIps) {
        $ptr = ""
        try { $ptr = (Resolve-DnsName -Name $ip -Type PTR -DnsOnly -ErrorAction Stop | Select-Object -First 1).NameHost }
        catch {}
        $DnsRows += [PSCustomObject]@{ Kind="RemotePTR"; Name=$ip; Value=[string]$ptr }
    }

    Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 400 | ForEach-Object {
        $DnsRows += [PSCustomObject]@{ Kind="ClientCache"; Name=$_.Entry; Value=[string]$_.Data } }

    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -and $_ -notmatch "^\s*#" } | ForEach-Object {
        $DnsRows += [PSCustomObject]@{ Kind="HostsFile"; Name=$_; Value="" } }
}
catch { Write-InventoryError "DnsResolutions" $_.Exception.Message }

Export-Inventory "12_Dns_Resolutions" $DnsRows

# --------------------------------------------------
# 13. Binary forensics (hash + signature + version)
#     Sources reuse in-memory collections (no re-query)
# --------------------------------------------------
Write-Host "`n[13/22] Binary forensics (hash/signature; -NoHash available)..." -ForegroundColor Yellow

$binMap = @{}

function Add-BinaryPath {
    param([string]$Line, [string]$Source)

    $p = Get-ExePath $Line
    if (!$p -or $p -notmatch "\.exe$") { return }

    $key = $p.ToLowerInvariant()

    if (!$binMap.ContainsKey($key)) {
        $binMap[$key] = [PSCustomObject]@{ Path = $p; Sources = (New-Object System.Collections.Generic.HashSet[string]) }
    }
    [void]$binMap[$key].Sources.Add($Source)
}

foreach ($svc in $Services)  { Add-BinaryPath $svc.PathName "01_Service" }
foreach ($proc in $Processes) { if ($proc.ExecutablePath) { Add-BinaryPath $proc.ExecutablePath "03_Process" } }

foreach ($rule in $FirewallRules) {
    if ($rule.Program) {
        foreach ($prog in ($rule.Program -split ";")) {
            $prog = $prog.Trim()
            if ($prog -and $prog -ne "Any") { Add-BinaryPath $prog "07_Firewall" }
        }
    }
}

foreach ($task in $ScheduledTasks) {
    foreach ($m in [regex]::Matches($task.Actions, "Execute=([^;]+)")) {
        Add-BinaryPath $m.Groups[1].Value "09_Task"
    }
}

foreach ($item in $StartupItems) { Add-BinaryPath $item.Command "10_Startup" }

foreach ($key in ($binMap.Keys | Sort-Object)) {

    $entry = $binMap[$key]
    $sources = ($entry.Sources | Sort-Object) -join ";"

    try {
        if (!(Test-Path -LiteralPath $entry.Path)) {
            $BinaryRows += [PSCustomObject]@{ Path=$entry.Path; Found="MISSING"; Sources=$sources; Size=""; Created=""; Modified=""; Product=""; Company=""; SigStatus=""; Signer=""; SHA256="" }
            continue
        }

        $item = Get-Item -LiteralPath $entry.Path -ErrorAction SilentlyContinue
        $sig = Get-SigInfo $entry.Path
        $vi = $item.VersionInfo

        $BinaryRows += [PSCustomObject]@{
            Path = $entry.Path
            Found = "OK"
            Sources = $sources
            Size = $item.Length
            Created = $item.CreationTime.ToString("s")
            Modified = $item.LastWriteTime.ToString("s")
            Product = $vi.ProductName
            Company = $vi.CompanyName
            SigStatus = $sig.SigStatus
            Signer = $sig.Signer
            SHA256 = (Get-Hash256 $entry.Path)
        }
    }
    catch { Write-InventoryError "Binary:$($entry.Path)" $_.Exception.Message }
}

Export-Inventory "13_Binary_Forensics" $BinaryRows

# --------------------------------------------------
# 14. Accounts / privileged groups / sessions
# --------------------------------------------------
Write-Host "`n[14/22] Local accounts and groups..." -ForegroundColor Yellow

try {
    Get-LocalUser -ErrorAction Stop | ForEach-Object {
        $AccountRows += [PSCustomObject]@{ Section="LocalUser"; Name=$_.Name; Value=$_.SID.Value; Extra="enabled=$($_.Enabled) pwLast=$($_.PasswordLastSet) created=$($_.CreationDate) desc=$($_.Description)" } }
}
catch { Write-InventoryError "Accounts-LocalUser(admin?)" $_.Exception.Message }

foreach ($grp in "Administrators","Remote Desktop Users","Power Users") {
    try {
        Get-LocalGroupMember -Group $grp -ErrorAction Stop | ForEach-Object {
            $AccountRows += [PSCustomObject]@{ Section="Group\$grp"; Name=$_.Name; Value=[string]$_.SID; Extra=$_.PrincipalSource } }
    }
    catch { Write-InventoryError "Accounts-Group:$grp(admin?)" $_.Exception.Message }
}

try {
    $q = quser 2>$null
    if ($q) {
        ($q | Select-Object -Skip 1) | Where-Object { $_ } | ForEach-Object {
            $AccountRows += [PSCustomObject]@{ Section="Session"; Name=($_ -replace "\s+"," "); Value=""; Extra="" } }
    }
}
catch { Write-InventoryError "Sessions" $_.Exception.Message }

Export-Inventory "14_Accounts_Sessions" $AccountRows

# --------------------------------------------------
# 15. Full persistence surface
# --------------------------------------------------
Write-Host "`n[15/22] Persistence surface (Run/Winlogon/IFEO/LSA/WMI/BITS/portproxy)..." -ForegroundColor Yellow

$regTargets = @(
    @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","Run-HKLM"),
    @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce","RunOnce-HKLM"),
    @("HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run","Run-WOW"),
    @("HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce","RunOnce-WOW"),
    @("HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","Run-HKCU"),
    @("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon","Winlogon"),
    @("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows","AppInit"),
    @("HKLM:\SYSTEM\CurrentControlSet\Control\Lsa","LSA"),
    @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System","UAC")
)

try {
    if (!(Test-Path "HKU:")) {
        New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction Stop | Out-Null
    }
    Get-ChildItem "HKU:" -ErrorAction Stop | Where-Object { $_.PSChildName -match "^S-1-5-21" } | ForEach-Object {
        $regTargets += ,@("HKU:\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run-$($_.PSChildName)") }
}
catch { Write-InventoryError "Persistence-HKU(admin? current user already covered by Run-HKCU)" $_.Exception.Message }

foreach ($t in $regTargets) {
    try {
        if (Test-Path -LiteralPath $t[0]) {
            $item = Get-Item -LiteralPath $t[0]
            foreach ($vn in $item.GetValueNames()) {
                if ($vn -eq "") { continue }
                $val = $item.GetValue($vn)
                if ($val -is [array]) { $val = $val -join ";" }
                $PersistRows += [PSCustomObject]@{ Kind="Registry"; Where=$t[1]; Name=$vn; Value=[string]$val }
            }
        }
    }
    catch { Write-InventoryError "Persistence-Reg:$($t[0])" $_.Exception.Message }
}

try {
    Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction Stop | ForEach-Object {
        $item = Get-Item -LiteralPath $_.PSPath
        $dbg = $item.GetValue("Debugger"); $mon = $item.GetValue("Monitor")
        if ($dbg -or $mon) {
            $PersistRows += [PSCustomObject]@{ Kind="IFEO"; Where="Debugger/Monitor"; Name=$_.PSChildName; Value="$dbg $mon" } }
    }
}
catch { Write-InventoryError "Persistence-IFEO" $_.Exception.Message }

try {
    Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop | ForEach-Object {
        $PersistRows += [PSCustomObject]@{ Kind="WMI"; Where="FilterToConsumerBinding"; Name=$_.Filter; Value=$_.Consumer } }
}
catch { Write-InventoryError "Persistence-WMI(admin?)" $_.Exception.Message }

foreach ($cls in "ActiveScriptEventConsumer","CommandLineEventConsumer") {
    try {
        Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction Stop | ForEach-Object {
            $val = (("{0} {1}" -f $_.ScriptText, $_.CommandLineTemplate)).Trim()
            $PersistRows += [PSCustomObject]@{ Kind="WMI"; Where=$cls; Name=$_.Name; Value=$val } }
    }
    catch { Write-InventoryError "Persistence-WMI:$cls(admin?)" $_.Exception.Message }
}

try {
    Get-BitsTransfer -AllUsers -ErrorAction Stop | ForEach-Object {
        $PersistRows += [PSCustomObject]@{ Kind="BITS"; Where=[string]$_.JobState; Name=$_.DisplayName; Value=[string]$_.JobId } }
}
catch { Write-InventoryError "Persistence-BITS(admin?)" $_.Exception.Message }

try {
    foreach ($ln in @(netsh interface portproxy show all 2>$null)) {
        if ($ln -match "\S") {
            $PersistRows += [PSCustomObject]@{ Kind="PortProxy"; Where="netsh"; Name=$ln.Trim(); Value="" } }
    }
}
catch { Write-InventoryError "Persistence-PortProxy" $_.Exception.Message }

Export-Inventory "15_Persistence_Full" $PersistRows

# --------------------------------------------------
# 16. Non-Microsoft task forensics (XML + ACL + hash)
# --------------------------------------------------
Write-Host "`n[16/22] Non-Microsoft task forensics..." -ForegroundColor Yellow

foreach ($task in ($ScheduledTasks | Where-Object { $_.TaskPath -notmatch "(?i)^\\microsoft" })) {
    try {
        $xml = ""
        try { $xml = (Get-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop).Xml } catch {}

        $target = ""
        foreach ($m in [regex]::Matches($task.Actions, "Arguments=([^;]+)")) { $target = $m.Groups[1].Value.Trim(); break }
        $target = ($target -split "\s+")[0]

        $scriptHash = ""
        if ($target -and $target -match "\\" -and (Test-Path -LiteralPath $target)) { $scriptHash = Get-Hash256 $target }

        $aclPath = "C:\Windows\System32\Tasks" + ($task.TaskPath -replace "\\$","") + "\" + $task.TaskName
        $acl = ""
        try { $acl = ((Get-Acl -LiteralPath $aclPath -ErrorAction Stop).AccessToString -replace "`r?`n"," | ") } catch {}

        $TaskForensics += [PSCustomObject]@{
            Task = $task.TaskFullName
            State = $task.State
            Principal = $task.PrincipalUserId
            LogonType = $task.LogonType
            RunLevel = $task.RunLevel
            TargetArg = $target
            ScriptSHA256 = $scriptHash
            TaskACL = $acl
            XmlOneLine = ($xml -replace "\s+"," ")
        }
    }
    catch { Write-InventoryError "TaskForensics:$($task.TaskFullName)" $_.Exception.Message }
}

Export-Inventory "16_Task_Forensics" $TaskForensics

# --------------------------------------------------
# 17. User-writable-directory executables (bounded)
# --------------------------------------------------
Write-Host "`n[17/22] User-writable executables (cap $UserDirMax)..." -ForegroundColor Yellow

$userDirs = @( Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } )
$userDirs += "C:\Users\Public"
$userDirs += "C:\ProgramData"
$udCount = 0

foreach ($d in $userDirs) {
    if ($udCount -ge $UserDirMax) {
        Write-Host "  [17] reached cap $UserDirMax; raise -UserDirMax for full sweep" -ForegroundColor Yellow
        break
    }
    try {
        Get-ChildItem $d -Recurse -Force -File -ErrorAction SilentlyContinue -Include *.exe,*.ps1,*.js,*.vbs,*.bat,*.cmd,*.hta |
        Where-Object { $_.FullName -notmatch "(?i)\\node_modules\\|\\WindowsApps\\|\\`$Recycle" } |
        ForEach-Object {
            if ($udCount -ge $UserDirMax) { return }
            $udCount++
            $UserDirRows += [PSCustomObject]@{ Path=$_.FullName; Size=$_.Length; Created=$_.CreationTime.ToString("s"); Modified=$_.LastWriteTime.ToString("s") }
        }
    }
    catch { Write-InventoryError "UserDirs:$d" $_.Exception.Message }
}

Export-Inventory "17_UserDir_Executables" $UserDirRows

# --------------------------------------------------
# 18. Drivers with signature status
# --------------------------------------------------
Write-Host "`n[18/22] Drivers..." -ForegroundColor Yellow

try {
    Get-CimInstance Win32_SystemDriver -ErrorAction Stop |
    Where-Object { $_.State -eq "Running" -or $_.StartMode -in @("Auto","System Boot") } |
    ForEach-Object {
        $p = ""
        if ($_.PathName) {
            $p = $_.PathName -replace "^\\\\\?\?\\",""
            $p = $p -replace "^(?i)system32\\","$env:SystemRoot\system32\"
            $p = [Environment]::ExpandEnvironmentVariables($p)
        }
        $exists = [bool]($p -and (Test-Path -LiteralPath $p))
        $sig = $null
        if ($exists) { $sig = Get-SigInfo $p }
        $DriverRows += [PSCustomObject]@{
            Name=$_.Name; State=$_.State; StartMode=$_.StartMode; Path=$p; Exists=$exists
            SigStatus=$(if($sig){$sig.SigStatus}else{""}); Signer=$(if($sig){$sig.Signer}else{""})
            SHA256=$(if($exists){Get-Hash256 $p}else{""})
        }
    }
}
catch { Write-InventoryError "Drivers" $_.Exception.Message }

Export-Inventory "18_Drivers" $DriverRows

# --------------------------------------------------
# 19. Event log extract
# --------------------------------------------------
Write-Host "`n[19/22] Event log extract (last $EventDays days)..." -ForegroundColor Yellow

$since = (Get-Date).AddDays(-1 * $EventDays)

function Get-EventSafe {
    param($LogName, $Ids, $Max)
    try {
        return @( Get-WinEvent -FilterHashtable @{ LogName=$LogName; Id=$Ids; StartTime=$since } -MaxEvents $Max -ErrorAction Stop )
    }
    catch {
        Write-InventoryError "Events:${LogName}:(admin? logging off?)" $_.Exception.Message
        return @()
    }
}

foreach ($id in 4624,4625,4672) {
    $agg = @{}
    foreach ($e in (Get-EventSafe "Security" $id 20000)) {
        $x = $e.ToXml()
        $u  = [regex]::Match($x,'Name="TargetUserName"[^>]*>([^<]+)').Groups[1].Value
        $lt = [regex]::Match($x,'Name="LogonType"[^>]*>([^<]+)').Groups[1].Value
        $ip = [regex]::Match($x,'Name="IpAddress"[^>]*>([^<]+)').Groups[1].Value
        $k  = "$u|lt$lt|$ip"
        if (!$agg.ContainsKey($k)) { $agg[$k] = @{ Count=0; Latest=$e.TimeCreated } }
        $agg[$k].Count++
        if ($e.TimeCreated -gt $agg[$k].Latest) { $agg[$k].Latest = $e.TimeCreated }
    }
    foreach ($k in $agg.Keys) {
        $EventRows += [PSCustomObject]@{ Log="Security"; Id=$id; Count=$agg[$k].Count; Who=$k; Latest=$agg[$k].Latest.ToString("s"); Detail="" }
    }
}

foreach ($id in 4720,4726,4732,4728,1102) {
    foreach ($e in (Get-EventSafe "Security" $id 500)) {
        $m = ($e.Message -replace "\s+"," "); if ($m.Length -gt 240) { $m = $m.Substring(0,240) }
        $EventRows += [PSCustomObject]@{ Log="Security"; Id=$id; Count=1; Who=""; Latest=$e.TimeCreated.ToString("s"); Detail=$m }
    }
}

foreach ($e in (Get-EventSafe "System" @(7045,7034,7030,7000) 300)) {
    $m = ($e.Message -replace "\s+"," "); if ($m.Length -gt 240) { $m = $m.Substring(0,240) }
    $EventRows += [PSCustomObject]@{ Log="System"; Id=$e.Id; Count=1; Who=""; Latest=$e.TimeCreated.ToString("s"); Detail=$m }
}

foreach ($e in (Get-EventSafe "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" @(21,22,24) 300)) {
    $m = ($e.Message -replace "\s+"," "); if ($m.Length -gt 240) { $m = $m.Substring(0,240) }
    $EventRows += [PSCustomObject]@{ Log="RDP-Session"; Id=$e.Id; Count=1; Who=""; Latest=$e.TimeCreated.ToString("s"); Detail=$m }
}

foreach ($e in (Get-EventSafe "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" @(5152,5156,5157) 50)) {
    $m = ($e.Message -replace "\s+"," "); if ($m.Length -gt 240) { $m = $m.Substring(0,240) }
    $EventRows += [PSCustomObject]@{ Log="WFP"; Id=$e.Id; Count=1; Who=""; Latest=$e.TimeCreated.ToString("s"); Detail=$m }
}

Export-Inventory "19_EventLog_Extract" $EventRows

# --------------------------------------------------
# 20. Workloads (Docker / WSL / Hyper-V / VMware)
# --------------------------------------------------
Write-Host "`n[20/22] Workloads (Docker/WSL/Hyper-V/VMware)..." -ForegroundColor Yellow

try {
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        (docker ps -a --format "{{.ID}}|{{.Image}}|{{.Names}}|{{.Status}}|{{.Ports}}" 2>$null) | ForEach-Object {
            $x = $_ -split "\|"
            $WorkloadRows += [PSCustomObject]@{ Kind="DockerContainer"; Name=$x[2]; Value=$x[1]; Extra="$($x[3]) ports=$($x[4])" } }
        (docker images --format "{{.Repository}}:{{.Tag}}|{{.Size}}|{{.ID}}" 2>$null) | ForEach-Object {
            $x = $_ -split "\|"
            $WorkloadRows += [PSCustomObject]@{ Kind="DockerImage"; Name=$x[0]; Value=$x[2]; Extra=$x[1] } }
    }
}
catch { Write-InventoryError "Workloads-Docker" $_.Exception.Message }

try {
    if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
        $w = (wsl.exe -l -v 2>$null) -replace "`0",""
        foreach ($ln in @($w)) {
            if ($ln -match "\S") { $WorkloadRows += [PSCustomObject]@{ Kind="WSL"; Name=$ln.Trim(); Value=""; Extra="" } }
        }
    }
}
catch { Write-InventoryError "Workloads-WSL" $_.Exception.Message }

try {
    if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
        Get-VM -ErrorAction Stop | ForEach-Object {
            $WorkloadRows += [PSCustomObject]@{ Kind="HyperV"; Name=$_.Name; Value=[string]$_.State; Extra=[string]$_.Uptime } }
    }
}
catch { Write-InventoryError "Workloads-HyperV(admin?)" $_.Exception.Message }

foreach ($vd in @("$env:USERPROFILE\Documents","C:\VMs","C:\Users\Public\Documents\Hyper-V\Virtual machines")) {
    try {
        Get-ChildItem $vd -Recurse -Filter *.vmx -File -ErrorAction SilentlyContinue | ForEach-Object {
            $WorkloadRows += [PSCustomObject]@{ Kind="VMwareVMX"; Name=$_.FullName; Value=""; Extra=$_.LastWriteTime.ToString("s") } }
    }
    catch { Write-InventoryError "Workloads-VMX:$vd" $_.Exception.Message }
}

Export-Inventory "20_Workloads" $WorkloadRows

# --------------------------------------------------
# 21. Security posture
# --------------------------------------------------
Write-Host "`n[21/22] Security posture..." -ForegroundColor Yellow

try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    $PostureRows += [PSCustomObject]@{ Item="SecureBoot"; Value=[string]$sb; Extra="" }
}
catch { Write-InventoryError "Posture-SecureBoot(admin?)" $_.Exception.Message }

try {
    Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
        $PostureRows += [PSCustomObject]@{ Item="BitLocker"; Value=$_.MountPoint; Extra="$($_.ProtectionStatus) $($_.EncryptionMethod)" } }
}
catch { Write-InventoryError "Posture-BitLocker(admin?)" $_.Exception.Message }

try {
    $ci = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
    $PostureRows += [PSCustomObject]@{ Item="HVCI"; Value=[string](Get-ItemProperty -LiteralPath $ci -ErrorAction Stop).Enabled; Extra="1=on" }
}
catch { $PostureRows += [PSCustomObject]@{ Item="HVCI"; Value="(not configured)"; Extra="" } }

try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $PostureRows += [PSCustomObject]@{ Item="OS"; Value=$os.Caption; Extra="build=$($os.BuildNumber) lastboot=$($os.LastBootUpTime)" }
}
catch { Write-InventoryError "Posture-OS" $_.Exception.Message }

try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $PostureRows += [PSCustomObject]@{ Item="Defender"; Value="AVenabled=$($mp.AntivirusEnabled) am=$($mp.AMServiceEnabled)"; Extra="realtime=$($mp.RealTimeProtectionEnabled)" }
}
catch { Write-InventoryError "Posture-Defender(passive?)" $_.Exception.Message }

try {
    $mpref = Get-MpPreference -ErrorAction Stop
    $PostureRows += [PSCustomObject]@{ Item="DefenderExclusions"; Value=($mpref.ExclusionPath -join ";"); Extra=($mpref.ExclusionExtension -join ";") }
}
catch { Write-InventoryError "Posture-DefenderExclusions" $_.Exception.Message }

try {
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match "(?i)withsecure|f-secure|elements|malwarebytes|kaspersky|eset|sophos|mcafee|norton|trend" } | ForEach-Object {
        $PostureRows += [PSCustomObject]@{ Item="AV-Registered"; Value=$_.DisplayName; Extra=$_.DisplayVersion } }
}
catch { Write-InventoryError "Posture-AVRegistry" $_.Exception.Message }

try {
    $ts = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
    $deny = (Get-ItemProperty -LiteralPath $ts).fDenyTSConnections
    $rdp = Get-ItemProperty -LiteralPath "$ts\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue
    $PostureRows += [PSCustomObject]@{ Item="RDP"; Value="fDenyTSConnections=$deny"; Extra="NLA(UserAuth)=$($rdp.UserAuthentication) port=$($rdp.PortNumber)" }
}
catch { Write-InventoryError "Posture-RDP" $_.Exception.Message }

try {
    $li = (winrm e winrm/config/listener 2>$null) -join " "
    if ($li) {
        if ($li.Length -gt 300) { $li = $li.Substring(0,300) }
        $PostureRows += [PSCustomObject]@{ Item="WinRM-Listener"; Value=$li; Extra="" }
    }
}
catch { Write-InventoryError "Posture-WinRM(admin?)" $_.Exception.Message }

try {
    Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        $PostureRows += [PSCustomObject]@{ Item="FW-$($_.Name)"; Value="In=$($_.DefaultInboundAction) LogBlocked=$($_.LogBlocked) LogAllowed=$($_.LogAllowed)"; Extra=$_.LogFileName } }
}
catch { Write-InventoryError "Posture-FW" $_.Exception.Message }

try {
    $pl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    $PostureRows += [PSCustomObject]@{ Item="PS-ScriptBlockLogging"; Value=[string](Get-ItemProperty -LiteralPath $pl -ErrorAction Stop).EnableScriptBlockLogging; Extra="" }
}
catch { $PostureRows += [PSCustomObject]@{ Item="PS-ScriptBlockLogging"; Value="(not configured)"; Extra="" } }

Export-Inventory "21_Security_Posture" $PostureRows

# --------------------------------------------------
# 22. Metadata template (human fill-in baseline)
# --------------------------------------------------
Write-Host "`n[22/22] Metadata template..." -ForegroundColor Yellow

$meta = [ordered]@{
    _comment   = "Fill in by interview/CMDB. Without this baseline, data-only analysis cannot judge 'is this normal?'."
    host       = @{ name=$ComputerName; site=""; role=@(); owner="" }
    network    = @{ ip_plan=""; trusted_subnets=@(); vpn="" }
    software_baseline = @()
    accounts   = @{ expected_admins=@(); service_accounts=@(); unknown_accounts="" }
    router_port_forwards = "export required (host inventory cannot see NAT)"
    change_log = "who installed what when (correlate 02 InstallDate and 13 Created)"
    open_questions = "review 99 error log + ReviewFlag rows + 13 signature anomalies"
}

$MetaFile = Join-Path $OutputPath "22_Metadata.template.json"
$meta | ConvertTo-Json -Depth 5 | Set-Content -Path $MetaFile -Encoding UTF8
Write-Host "[JSON] 22_Metadata.template.json" -ForegroundColor Green

}
# ==================================================
# 23. Summary
# ==================================================

$EndTime = Get-Date

$Summary = @(
    [PSCustomObject]@{
        Category = "Windows Services"
        Count = $Services.Count
    }

    [PSCustomObject]@{
        Category = "Installed Applications"
        Count = $Applications.Count
    }

    [PSCustomObject]@{
        Category = "Running Processes"
        Count = $Processes.Count
    }

    [PSCustomObject]@{
        Category = "TCP Listening Ports"
        Count = $TCPListeners.Count
    }

    [PSCustomObject]@{
        Category = "TCP Established Connections"
        Count = $TCPConnections.Count
    }

    [PSCustomObject]@{
        Category = "UDP Endpoints"
        Count = $UDPEndpoints.Count
    }

    [PSCustomObject]@{
        Category = "Firewall Rules"
        Count = $FirewallRules.Count
    }

    [PSCustomObject]@{
        Category = "Firewall Profiles"
        Count = $FirewallProfiles.Count
    }

    [PSCustomObject]@{
        Category = "Scheduled Tasks"
        Count = $ScheduledTasks.Count
    }

    [PSCustomObject]@{
        Category = "Startup Items"
        Count = $StartupItems.Count
    }

    [PSCustomObject]@{ Category = "Network Routes";        Count = $NetRoutes.Count }
    [PSCustomObject]@{ Category = "DNS Resolutions";       Count = $DnsRows.Count }
    [PSCustomObject]@{ Category = "Binary Forensics";      Count = $BinaryRows.Count }
    [PSCustomObject]@{ Category = "Accounts/Sessions";     Count = $AccountRows.Count }
    [PSCustomObject]@{ Category = "Persistence Full";      Count = $PersistRows.Count }
    [PSCustomObject]@{ Category = "Task Forensics";        Count = $TaskForensics.Count }
    [PSCustomObject]@{ Category = "UserDir Executables";   Count = $UserDirRows.Count }
    [PSCustomObject]@{ Category = "Drivers";               Count = $DriverRows.Count }
    [PSCustomObject]@{ Category = "Event Log Extract";     Count = $EventRows.Count }
    [PSCustomObject]@{ Category = "Workloads";             Count = $WorkloadRows.Count }
    [PSCustomObject]@{ Category = "Security Posture";      Count = $PostureRows.Count }
    [PSCustomObject]@{ Category = "Metadata Template";     Count = $(if ($MetaFile) { 1 } else { 0 }) }
)

Export-Inventory "00_Inventory_Summary" $Summary

# ==================================================
# 24. Execution Report
# ==================================================

$Duration = $EndTime - $StartTime

Write-Host ""
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " INVENTORY COMPLETED" -ForegroundColor Green
Write-Host "==================================================" -ForegroundColor Cyan

Write-Host "Computer   : $ComputerName"
Write-Host "Start Time : $StartTime"
Write-Host "End Time   : $EndTime"
Write-Host "Duration   : $($Duration.ToString())"
Write-Host "Output     : $OutputPath"
Write-Host "Admin      : $IsAdmin  |  Forensics: $(!$SkipForensics)  |  Hash: $(!$NoHash)"

Write-Host ""
Write-Host "Inventory Summary:" -ForegroundColor Yellow

$Summary | Format-Table -AutoSize

Write-Host ""
Write-Host "CSV files have been generated." -ForegroundColor Green

if (Test-Path $ErrorLog) {
    Write-Host "Error log: $ErrorLog" -ForegroundColor Yellow
}

Write-Host "==================================================" -ForegroundColor Cyan

# Open output folder
if (!$NoOpen) {
    try {
        Invoke-Item $OutputPath
    }
    catch {
        Write-Warning "Unable to open output directory automatically."
    }
}
