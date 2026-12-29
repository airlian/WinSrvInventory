
#requires -Version 5.1

<#
.SYNOPSIS
    WinSrvInventory - Windows Server Infrastructure & Security Inventory

.DESCRIPTION
    Collects:
      v2 adds forensics sections (11-22) closing data-only gaps.
      v3 adds fingerprint / client-runtime sections (23-29) for checklist #1-#109.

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
     23. Localization & device identity (#1-#14)
     24. Hardware (#15-#32)
     25. Network & proxy (#33-#47)
     26. User behaviour (#48-#60)
     27. System & security (#61-#78)
     28. Virtualization & cloud (#79-#88)
     29. Client runtime (#89-#109; target set by -ClientPattern)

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
    [switch]$NoOpen,          # do not open output folder at the end
    [switch]$SkipFingerprint, # skip sections 23-29 (v3 fingerprint / client runtime)
    [switch]$SampleInput,     # OPT-IN: 5-second keyboard/mouse sampling for #48/#49 (default: not sampled)
    [string]$ClientPattern = "Claude",  # client to fingerprint in section 29 (process / install name)
    [string[]]$WatchDomains = @("anthropic.com", "claude.ai", "api.anthropic.com", "microsoft.com", "windowsupdate.com", "update.microsoft.com", "google.com", "ntp.org", "pool.ntp.org")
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
    Write-Warning "Fingerprint sections 23/27 (TPM EK, BitLocker, Defender details) also degrade without elevation; unknowns are recorded, never guessed."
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

Write-Host "`n[1/29] Collecting Windows Services..." -ForegroundColor Yellow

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

Write-Host "`n[2/29] Collecting Installed Applications..." -ForegroundColor Yellow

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

Write-Host "`n[3/29] Collecting Running Processes..." -ForegroundColor Yellow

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

Write-Host "`n[4/29] Collecting TCP Listening Ports..." -ForegroundColor Yellow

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

Write-Host "`n[5/29] Collecting TCP Established Connections..." -ForegroundColor Yellow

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

Write-Host "`n[6/29] Collecting UDP Endpoints..." -ForegroundColor Yellow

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

Write-Host "`n[7/29] Collecting Windows Firewall Rules..." -ForegroundColor Yellow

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

Write-Host "`n[8/29] Collecting Windows Firewall Profiles..." -ForegroundColor Yellow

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

Write-Host "`n[9/29] Collecting Scheduled Tasks..." -ForegroundColor Yellow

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

Write-Host "`n[10/29] Collecting Startup Items..." -ForegroundColor Yellow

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
Write-Host "`n[11/29] Collecting Network / Routes..." -ForegroundColor Yellow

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
Write-Host "`n[12/29] Resolving remote endpoints (DNS)..." -ForegroundColor Yellow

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
Write-Host "`n[13/29] Binary forensics (hash/signature; -NoHash available)..." -ForegroundColor Yellow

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
Write-Host "`n[14/29] Local accounts and groups..." -ForegroundColor Yellow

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
Write-Host "`n[15/29] Persistence surface (Run/Winlogon/IFEO/LSA/WMI/BITS/portproxy)..." -ForegroundColor Yellow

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
Write-Host "`n[16/29] Non-Microsoft task forensics..." -ForegroundColor Yellow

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
Write-Host "`n[17/29] User-writable executables (cap $UserDirMax)..." -ForegroundColor Yellow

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
Write-Host "`n[18/29] Drivers..." -ForegroundColor Yellow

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
Write-Host "`n[19/29] Event log extract (last $EventDays days)..." -ForegroundColor Yellow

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
Write-Host "`n[20/29] Workloads (Docker/WSL/Hyper-V/VMware)..." -ForegroundColor Yellow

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
Write-Host "`n[21/29] Security posture..." -ForegroundColor Yellow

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
Write-Host "`n[22/29] Metadata template..." -ForegroundColor Yellow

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
# 23-29. Fingerprint / client runtime (v3, checklist #1-#109)
# ==================================================
# Design rules (same as the rest of this tool):
#  - Read-only: no registry/file writes, no persistent random file is created.
#    #13 is a derived pseudonymous hash of existing identifiers, labelled as such.
#  - No outbound network: cloud/NT P metadata endpoints are NEVER queried.
#    Proxy hosts are resolved via the local DNS server only.
#  - No private key / secret material: TPM handling is public-key/hash only
#    (SRK is non-exportable by design and is reported as such), secure-storage
#    files are inventoried by metadata only, proxy/secret env values are redacted.
#  - Input sampling (#48/#49) is OPT-IN only (-SampleInput, 5-second window);
#    the default run reports "Not sampled".
#  - Every row carries Source + Confidence (High/Medium/Low). "Unknown" is a
#    valid result - never fabricate a value the OS does not expose.
# ==================================================
$LocRows = @(); $HwRows = @(); $NetProxyRows = @(); $UserRows = @()
$SecRows = @(); $VirtRows = @(); $ClientRows = @()

if ($SkipFingerprint) {
    Write-Host "`n[23-29] Fingerprint sections skipped (-SkipFingerprint)" -ForegroundColor Yellow
}
else {

# ---- v3 helpers ---------------------------------------------------------
function Get-RegValueSafe {
    param([string]$Path, [string]$Name)
    try {
        if (Test-Path -LiteralPath $Path) {
            if ($null -eq $Name) { return (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop) }
            return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
        }
    } catch {}
    return $null
}
function Get-PropSafe {
    param($Obj, [string]$Name)
    try {
        if ($null -ne $Obj -and $Obj.PSObject.Properties.Name -contains $Name) { return $Obj.$Name }
    } catch {}
    return $null
}
function Get-Sha256HexBytes {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return "" }
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return (-join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString("x2") }))
    } catch { return "" }
}
function Get-Sha256HexText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    return (Get-Sha256HexBytes ([System.Text.Encoding]::UTF8.GetBytes($Text)))
}
function Get-FileMetaString {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or !(Test-Path -LiteralPath $Path -PathType Leaf)) { return "missing" }
    try {
        $i = Get-Item -LiteralPath $Path -ErrorAction Stop
        $s = "size=$($i.Length) modified=$($i.LastWriteTime.ToString('s'))"
        $h = Get-Hash256 $Path
        if ($h) { $s += " sha256=$h" }
        return $s
    } catch { return "unreadable" }
}
function Find-RunningProcess {
    param([string]$Pattern)
    if ([string]::IsNullOrWhiteSpace($Pattern)) { return $null }
    foreach ($p in $Processes) {
        if ($p.ProcessName -and ($p.ProcessName -like "*$Pattern*")) { return $p }
        if ($p.ExecutablePath -and ($p.ExecutablePath -like "*$Pattern*")) { return $p }
    }
    return $null
}
function Get-ListeningPortInfo {
    param([int]$Port)
    $found = @($TCPListeners | Where-Object { $_.LocalPort -eq $Port })
    if ($found.Count -eq 0) { return "not listening" }
    return (($found | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid=$($_.ProcessId) $($_.ProcessName)" }) -join "; ")
}
function Test-SensitiveEnvName {
    param([string]$Name)
    return ($Name -match '(?i)(key|token|secret|password|passwd|\bpwd\b|credential|auth|cookie|session|private)')
}
function Redact-ProxyUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return "" }
    if ($Url -match '@') {
        $parts = $Url -split '@', 2
        return "***@$($parts[1])"
    }
    return $Url
}

# Shared snapshot objects reused by several fingerprint sections.
$FpOs = $null; $FpCs = $null; $FpBios = $null
try { $FpOs = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { Write-InventoryError "Fingerprint-OS" $_.Exception.Message }
try { $FpCs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { Write-InventoryError "Fingerprint-ComputerSystem" $_.Exception.Message }
try { $FpBios = Get-CimInstance Win32_BIOS -ErrorAction Stop } catch { Write-InventoryError "Fingerprint-BIOS" $_.Exception.Message }

# ---- Native helpers (idle / lock / elevation / modules; lazy, best-effort) --
$FpNativeOk = $false
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
[StructLayout(LayoutKind.Sequential)]
public class WinSrvFpLastInput { public uint cbSize; public uint dwTime; }
[StructLayout(LayoutKind.Sequential)]
public struct WinSrvFpPoint { public int X; public int Y; }
public static class WinSrvFpNative {
    [DllImport("user32.dll", SetLastError = true)] public static extern bool GetLastInputInfo(ref WinSrvFpLastInput plii);
    [DllImport("user32.dll", SetLastError = true)] public static extern short GetAsyncKeyState(int vKey);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool GetCursorPos(ref WinSrvFpPoint lpPoint);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr hObject);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool OpenProcessToken(IntPtr hProcess, uint dwDesiredAccess, out IntPtr phToken);
    [DllImport("advapi32.dll", SetLastError = true)] public static extern bool GetTokenInformation(IntPtr hToken, int tokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);
    [DllImport("psapi.dll", SetLastError = true)] public static extern bool EnumProcessModulesEx(IntPtr hProcess, IntPtr[] lphModule, uint cb, out int lpcbNeeded, uint dwFilterFlag);
    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern uint GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule, StringBuilder lpBaseName, int nSize);
}
'@ -ErrorAction Stop
    $FpNativeOk = $true
} catch { Write-InventoryError "Fingerprint-NativeHelpers" $_.Exception.Message }

# WTS P/Invoke (wtsapi32!WtsQuerySessionInformation) does not resolve on this
# Windows 11 build, so #52/#54/#55 use session-environment + logonui heuristics
# and are labelled Low/Medium confidence instead of claiming WTS data.
function Test-ProcessElevated {
    param([int]$ProcessId)
    if (-not $FpNativeOk) { return $null }
    $h = [IntPtr]::Zero; $tok = [IntPtr]::Zero; $ptr = [IntPtr]::Zero
    try {
        $h = [WinSrvFpNative]::OpenProcess(0x0400, $false, $ProcessId)
        if ($h -eq [IntPtr]::Zero) { return $null }
        if (-not [WinSrvFpNative]::OpenProcessToken($h, 0x0008, [ref]$tok)) { return $null }
        $ptr = [Runtime.InteropServices.Marshal]::AllocHGlobal(4)
        [int]$retLen = 0
        if ([WinSrvFpNative]::GetTokenInformation($tok, 20, $ptr, 4, [ref]$retLen)) {
            return ([Runtime.InteropServices.Marshal]::ReadInt32($ptr) -ne 0)
        }
        return $null
    } catch { return $null }
    finally {
        if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($ptr) }
        if ($tok -ne [IntPtr]::Zero) { [void][WinSrvFpNative]::CloseHandle($tok) }
        if ($h -ne [IntPtr]::Zero) { [void][WinSrvFpNative]::CloseHandle($h) }
    }
}
function Get-ProcessModulePaths {
    param([int]$ProcessId, [int]$Max = 200)
    if (-not $FpNativeOk) { return $null }
    $h = [IntPtr]::Zero
    try {
        $h = [WinSrvFpNative]::OpenProcess(0x0410, $false, $ProcessId)
        if ($h -eq [IntPtr]::Zero) { return $null }
        [int]$needed = 0
        $emptyMods = New-Object IntPtr[] 0
        if (-not [WinSrvFpNative]::EnumProcessModulesEx($h, $emptyMods, 0, [ref]$needed, 3)) { return $null }
        $count = [int]($needed / [IntPtr]::Size)
        if ($count -le 0) { return @() }
        $mods = New-Object IntPtr[] $count
        if (-not [WinSrvFpNative]::EnumProcessModulesEx($h, $mods, $count * [IntPtr]::Size, [ref]$needed, 3)) { return $null }
        $paths = @()
        foreach ($m in $mods) {
            if ($paths.Count -ge $Max) { break }
            if ($m -eq [IntPtr]::Zero) { continue }
            $sb = New-Object System.Text.StringBuilder 1024
            if ([WinSrvFpNative]::GetModuleFileNameExW($h, $m, $sb, $sb.Capacity) -gt 0) { $paths += $sb.ToString() }
        }
        return $paths
    } catch { return $null }
    finally { if ($h -ne [IntPtr]::Zero) { [void][WinSrvFpNative]::CloseHandle($h) } }
}

# ==================================================
# 23. Localization & device identity  (#1-#14)
# ==================================================
Write-Host "`n[23/29] Collecting localization & device identity (#1-#14)..." -ForegroundColor Yellow

try {
    $loc = (Get-WinSystemLocale -ErrorAction Stop).Name
    $cult = (Get-Culture).Name
    $ui = ""
    try { $ui = (Get-SystemPreferredUILanguage -ErrorAction Stop) } catch {}
    $LocRows += [PSCustomObject]@{ Item="1_SystemLanguage"; Value=$loc; Detail="culture=$cult preferredUI=$ui"; Source="Get-WinSystemLocale/Get-Culture"; Confidence="High" }
} catch {
    $LocRows += [PSCustomObject]@{ Item="1_SystemLanguage"; Value="Unknown"; Detail=$_.Exception.Message; Source="Get-WinSystemLocale"; Confidence="Unknown" }
}

try {
    $hl = Get-WinHomeLocation -ErrorAction Stop
    $LocRows += [PSCustomObject]@{ Item="2_CountryRegion"; Value="$($hl.HomeLocation)"; Detail="GeoId=$($hl.GeoId)"; Source="Get-WinHomeLocation"; Confidence="High" }
} catch {
    $LocRows += [PSCustomObject]@{ Item="2_CountryRegion"; Value="Unknown"; Detail=$_.Exception.Message; Source="Get-WinHomeLocation"; Confidence="Unknown" }
}

try {
    $tz = Get-TimeZone -ErrorAction Stop
    $LocRows += [PSCustomObject]@{ Item="3_TimeZone"; Value=$tz.Id; Detail="display=$($tz.DisplayName) baseOffset=$($tz.BaseUtcOffset)"; Source="Get-TimeZone"; Confidence="High" }
} catch {
    $LocRows += [PSCustomObject]@{ Item="3_TimeZone"; Value="Unknown"; Detail=$_.Exception.Message; Source="Get-TimeZone"; Confidence="Unknown" }
}

try {
    $svc = Get-Service w32time -ErrorAction Stop
    $statusOut = ""
    try { $statusOut = ((w32tm /query /status 2>&1) -join " ") -replace "\s+", " "; if ($statusOut.Length -gt 320) { $statusOut = $statusOut.Substring(0, 320) } } catch {}
    $srvText = ""
    try {
        $serversObj = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DateTime\Servers" -ErrorAction Stop
        $srvText = (($serversObj.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | Sort-Object { [int]$_.Name } | ForEach-Object { $_.Value }) -join ";")
    } catch {}
    $LocRows += [PSCustomObject]@{ Item="4_NTPSync"; Value="service=$($svc.Status) start=$($svc.StartType)"; Detail="configuredServers=$srvText localStatus=$statusOut"; Source="Get-Service w32time / w32tm /query /status (local query only, no sync)"; Confidence="Medium" }
} catch { Write-InventoryError "Identity-NTPSync" $_.Exception.Message }

$mg = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Cryptography" "MachineGuid"
$LocRows += [PSCustomObject]@{ Item="5_MachineGuid"; Value=$(if ($mg) { $mg } else { "Unknown" }); Detail=""; Source="HKLM\SOFTWARE\Microsoft\Cryptography"; Confidence=$(if ($mg) { "High" } else { "Unknown" }) }

$sqm = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\SQMClient" "MachineId"
$LocRows += [PSCustomObject]@{ Item="6_SQM_MachineId"; Value=$(if ($sqm) { $sqm } else { "Unknown" }); Detail=""; Source="HKLM\SOFTWARE\Microsoft\SQMClient"; Confidence=$(if ($sqm) { "High" } else { "Unknown" }) }

$prodId = ""
if ($FpOs -and $FpOs.SerialNumber) { $prodId = $FpOs.SerialNumber }
$dpid = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "DigitalProductId"
$LocRows += [PSCustomObject]@{ Item="7_ProductId"; Value=$(if ($prodId) { $prodId } else { "Unknown" }); Detail=$(if ($null -ne $dpid) { "DigitalProductId present (bytes=$($dpid.Length), not decoded)" } else { "DigitalProductId not readable" }); Source="Win32_OperatingSystem.SerialNumber"; Confidence=$(if ($prodId) { "High" } else { "Unknown" }) }

$LocRows += [PSCustomObject]@{ Item="8_InstallDate"; Value=$(if ($FpOs -and $FpOs.InstallDate) { $FpOs.InstallDate.ToString("s") } else { "Unknown" }); Detail=""; Source="Win32_OperatingSystem.InstallDate"; Confidence=$(if ($FpOs) { "High" } else { "Unknown" }) }

try {
    $uuid = (Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID
    $LocRows += [PSCustomObject]@{ Item="9_HardwareConfigGuid"; Value=$uuid; Detail="SMBIOS Type 1 UUID (Win32_ComputerSystemProduct); no dedicated 'hardware configuration file GUID' registry value exists on this OS"; Source="Win32_ComputerSystemProduct.UUID (SMBIOS)"; Confidence="Medium" }
} catch {
    $LocRows += [PSCustomObject]@{ Item="9_HardwareConfigGuid"; Value="Unknown"; Detail=$_.Exception.Message; Source="Win32_ComputerSystemProduct"; Confidence="Unknown" }
}

$bootSession = Get-RegValueSafe "HKLM:\SYSTEM\CurrentControlSet\Control" "BootSessionId"
$bootDetail = "BootSessionId registry value: $(if ($null -ne $bootSession) { $bootSession } else { 'not present' })"
if ($FpOs -and $FpOs.LastBootUpTime) {
    try { $bootDetail += " uptime=$([math]::Round(((Get-Date) - $FpOs.LastBootUpTime).TotalHours, 2))h" } catch {}
    $LocRows += [PSCustomObject]@{ Item="10_SystemBootId"; Value=$FpOs.LastBootUpTime.ToString("s"); Detail=$bootDetail; Source="Win32_OperatingSystem.LastBootUpTime (unique per boot)"; Confidence="Medium" }
} else {
    $LocRows += [PSCustomObject]@{ Item="10_SystemBootId"; Value="Unknown"; Detail=$bootDetail; Source="Win32_OperatingSystem.LastBootUpTime"; Confidence="Unknown" }
}

try {
    if (Get-Command Get-TpmEndorsementKeyInfo -ErrorAction SilentlyContinue) {
        $ek = Get-TpmEndorsementKeyInfo -ErrorAction Stop
        if ($ek -is [byte[]]) {
            $LocRows += [PSCustomObject]@{ Item="11_TPM_EndorsementKey"; Value="present (public material only)"; Detail="EK blob length=$($ek.Length) SHA256=$((Get-Sha256HexBytes $ek))"; Source="Get-TpmEndorsementKeyInfo (public key/hash only, never private)"; Confidence="Medium" }
        } elseif ($ek -is [string]) {
            # Non-admin runs return an error string instead of throwing on some builds.
            $LocRows += [PSCustomObject]@{ Item="11_TPM_EndorsementKey"; Value="Unknown"; Detail="cmdlet returned a string (likely requires Administrator) instead of key material"; Source="Get-TpmEndorsementKeyInfo"; Confidence="Unknown" }
        } else {
            $parts = @()
            foreach ($prop in $ek.PSObject.Properties) {
                if ($prop.Value -is [byte[]]) { $parts += "$($prop.Name)=SHA256:$((Get-Sha256HexBytes $prop.Value))" }
                elseif ($prop.Value -ne $null) { $v = "$($prop.Value)"; if ($v.Length -gt 160) { $v = $v.Substring(0, 160) }; $parts += "$($prop.Name)=$v" }
            }
            $LocRows += [PSCustomObject]@{ Item="11_TPM_EndorsementKey"; Value=$(if ($parts.Count) { "present (public material only)" } else { "Unknown" }); Detail=($parts -join "; "); Source="Get-TpmEndorsementKeyInfo (public key/hash only, never private)"; Confidence="Medium" }
        }
    } else {
        $LocRows += [PSCustomObject]@{ Item="11_TPM_EndorsementKey"; Value="Unknown"; Detail="Get-TpmEndorsementKeyInfo unavailable in this PowerShell"; Source="TrustedPlatformModule"; Confidence="Unknown" }
    }
} catch {
    $LocRows += [PSCustomObject]@{ Item="11_TPM_EndorsementKey"; Value="Unknown"; Detail="requires Administrator: $($_.Exception.Message)"; Source="Get-TpmEndorsementKeyInfo"; Confidence="Unknown" }
}

try {
    $srkObj = Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftTPM" -ClassName "MSFT_TPM" -ErrorAction Stop
    $parts = @()
    foreach ($prop in $srkObj.PSObject.Properties) {
        if ($prop.Value -is [byte[]] -and $prop.Value.Length -gt 0) { $parts += "$($prop.Name)=SHA256:$((Get-Sha256HexBytes $prop.Value))" }
    }
    if ($parts.Count) {
        $LocRows += [PSCustomObject]@{ Item="12_TPM_StorageRootKey"; Value="present (public material only)"; Detail=($parts -join "; "); Source="root\CIMV2\Security\MicrosoftTPM\MSFT_TPM"; Confidence="Low" }
    } else {
        $LocRows += [PSCustomObject]@{ Item="12_TPM_StorageRootKey"; Value="Unknown"; Detail="SRK public key not exposed by this API (TCG SRK is non-exportable by design); EK is in #11"; Source="MSFT_TPM"; Confidence="Unknown" }
    }
} catch {
    $LocRows += [PSCustomObject]@{ Item="12_TPM_StorageRootKey"; Value="Unknown"; Detail="SRK not exposed by public PowerShell/WMI API (non-exportable by design); CIM attempt failed: $($_.Exception.Message)"; Source="MSFT_TPM"; Confidence="Unknown" }
}

$derivedSeed = "$mg|$sqm"
try { $derivedSeed += "|" + (Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID } catch {}
if ($FpOs -and $FpOs.SerialNumber) { $derivedSeed += "|" + $FpOs.SerialNumber }
$derivedId = (Get-Sha256HexText $derivedSeed)
if ($derivedId.Length -gt 32) { $derivedId = $derivedId.Substring(0, 32) }
$LocRows += [PSCustomObject]@{ Item="13_LocalPersistentRandomId"; Value=$derivedId; Detail="DERIVED pseudonymous ID = SHA256(MachineGuid|SQM|SMBIOS UUID|ProductId) truncated; no persistent file created (tool is read-only)"; Source="Derived from #5/#6/#9/#7"; Confidence="Low" }

$hwKeyCerts = 0
foreach ($store in @("Cert:\LocalMachine\My", "Cert:\CurrentUser\My")) {
    try {
        $i = 0
        Get-ChildItem $store -ErrorAction SilentlyContinue | ForEach-Object {
            if ($i -ge 10) { return }
            $i++
            $hwKeyCerts++
            $LocRows += [PSCustomObject]@{ Item="14_HardwareKey_Cert"; Value=$_.Thumbprint; Detail="store=$store subject=$($_.Subject) sigAlg=$($_.SignatureAlgorithm.FriendlyName) notAfter=$($_.NotAfter.ToString('s')) hasPrivateKey=$($_.HasPrivateKey) certSHA256=$((Get-Sha256HexBytes $_.RawData)) KSP/TPM=Unknown (not exposed by Cert:\ provider; verify in certlm)"; Source=$store; Confidence="Low" }
        }
    } catch { Write-InventoryError "Identity-HardwareKey:$store" $_.Exception.Message }
}
$LocRows += [PSCustomObject]@{ Item="14_HardwareKey_Summary"; Value=$(if ($hwKeyCerts -gt 0) { "$hwKeyCerts cert(s) with private keys in My stores (see 14_HardwareKey_Cert)" } else { "No certs in My stores; TPM-backed key presence unknown" }); Detail="Private keys never exported; only thumbprint + whole-certificate hash"; Source="Cert:\LocalMachine\My, Cert:\CurrentUser\My"; Confidence="Low" }

Export-Inventory "23_Localization_Identity" $LocRows

# ==================================================
# 24. Hardware  (#15-#32)
# ==================================================
Write-Host "`n[24/29] Collecting hardware (#15-#32)..." -ForegroundColor Yellow

$cpuArr = @(); try { $cpuArr = @(Get-CimInstance Win32_Processor -ErrorAction Stop) } catch { Write-InventoryError "Hardware-CPU" $_.Exception.Message }
$archMap = @{ 0="x86"; 1="MIPS"; 2="Alpha"; 3="IA64"; 5="ARM"; 9="x64 (AMD64)"; 12="ARM64" }
foreach ($cpu in $cpuArr) {
    $archName = if ($archMap.ContainsKey([int]$cpu.Architecture)) { $archMap[[int]$cpu.Architecture] } else { "code=$($cpu.Architecture)" }
    $HwRows += [PSCustomObject]@{ Item="15_CPU_Model"; Value=$cpu.Name; Detail="count=$($cpuArr.Count) socket=$($cpu.SocketDesignation)"; Source="Win32_Processor.Name"; Confidence="High" }
    $HwRows += [PSCustomObject]@{ Item="16_CPU_Architecture"; Value=$archName; Detail="archCode=$($cpu.Architecture) addressWidth=$($cpu.AddressWidth)-bit systemType=$($FpCs.SystemType)"; Source="Win32_Processor.Architecture"; Confidence="High" }
    $HwRows += [PSCustomObject]@{ Item="17_CPU_Cores"; Value="cores=$($cpu.NumberOfCores) logical=$($cpu.NumberOfLogicalProcessors)"; Detail="L2=$($cpu.L2CacheSize)KB L3=$($cpu.L3CacheSize)KB maxClock=$($cpu.MaxClockSpeed)MHz"; Source="Win32_Processor"; Confidence="High" }
    $HwRows += [PSCustomObject]@{ Item="18_CPU_Revision"; Value=$(if ($cpu.ProcessorId) { $cpu.ProcessorId } else { "not reported" }); Detail="stepping=$($cpu.Stepping) family=$($cpu.Family) model=$($cpu.Model)"; Source="Win32_Processor.ProcessorId"; Confidence="Medium" }
    $ht = if ($cpu.NumberOfLogicalProcessors -gt $cpu.NumberOfCores) { "hyperthreading=Yes (logical>cores)" } else { "hyperthreading=No/unknown" }
    $HwRows += [PSCustomObject]@{ Item="19_CPU_Topology"; Value="$($cpuArr.Count) socket(s), $($cpu.NumberOfCores) core(s) each, $($cpu.NumberOfLogicalProcessors) logical processor(s)"; Detail="$ht (CPUID topology not queried; derived from WMI counts)"; Source="Win32_Processor counts"; Confidence="Medium" }
}
if ($cpuArr.Count -eq 0) { $HwRows += [PSCustomObject]@{ Item="15_CPU_Model"; Value="Unknown"; Detail=""; Source="Win32_Processor"; Confidence="Unknown" } }

$memTotal = ""
if ($FpCs -and $FpCs.TotalPhysicalMemory) { $memTotal = "$([math]::Round($FpCs.TotalPhysicalMemory / 1GB, 2)) GB ($($FpCs.TotalPhysicalMemory) bytes)" }
$HwRows += [PSCustomObject]@{ Item="20_Memory_Total"; Value=$memTotal; Detail=""; Source="Win32_ComputerSystem.TotalPhysicalMemory"; Confidence="High" }
try {
    Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="20_Memory_Module"; Value="$([math]::Round($_.Capacity / 1MB, 0)) MB @ $($_.DeviceLocator)"; Detail="manufacturer=$($_.Manufacturer) part=$($_.PartNumber) speed=$($_.Speed)MHz formFactor=$($_.FormFactor)"; Source="Win32_PhysicalMemory"; Confidence="High" }
    }
} catch { Write-InventoryError "Hardware-MemoryModules" $_.Exception.Message }

try {
    Get-CimInstance Win32_VideoController -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="21_GPU_Vendor"; Value=$(if ($_.Manufacturer) { $_.Manufacturer } else { $_.VideoProcessor }); Detail="videoProcessor=$($_.VideoProcessor) caption=$($_.Caption)"; Source="Win32_VideoController.Manufacturer"; Confidence="High" }
        $HwRows += [PSCustomObject]@{ Item="22_GPU_DeviceId"; Value=$_.PNPDeviceID; Detail="deviceId=$($_.DeviceID)"; Source="Win32_VideoController.PNPDeviceID"; Confidence="High" }
        $HwRows += [PSCustomObject]@{ Item="23_GPU_Driver"; Value=$_.DriverVersion; Detail="driverDate=$($_.DriverDate) adapterRAM=$($_.AdapterRAM)"; Source="Win32_VideoController.DriverVersion"; Confidence="High" }
    }
} catch { Write-InventoryError "Hardware-GPU" $_.Exception.Message }

try {
    Get-CimInstance Win32_DiskDrive -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="24_Disk_Model"; Value=$_.Model; Detail="serial=$($_.SerialNumber) interface=$($_.InterfaceType) media=$($_.MediaType) size=$([math]::Round($_.Size / 1GB, 1))GB"; Source="Win32_DiskDrive"; Confidence="High" }
    }
} catch { Write-InventoryError "Hardware-Disks" $_.Exception.Message }

try {
    $homeDrive = ([System.IO.Path]::GetPathRoot($env:USERPROFILE)).TrimEnd('\')
    $psd = Get-PSDrive -Name $homeDrive.TrimEnd(':') -ErrorAction Stop
    $HwRows += [PSCustomObject]@{ Item="25_HomeDisk_Capacity"; Value="free=$([math]::Round($psd.Free / 1GB, 2)) GB / total=$([math]::Round(($psd.Free + $psd.Used) / 1GB, 2)) GB"; Detail="home=$env:USERPROFILE root=$homeDrive used=$([math]::Round($psd.Used / 1GB, 2)) GB"; Source="Get-PSDrive"; Confidence="High" }
} catch {
    $HwRows += [PSCustomObject]@{ Item="25_HomeDisk_Capacity"; Value="Unknown"; Detail=$_.Exception.Message; Source="Get-PSDrive"; Confidence="Unknown" }
}

try {
    $bb = Get-CimInstance Win32_BaseBoard -ErrorAction Stop | Select-Object -First 1
    $HwRows += [PSCustomObject]@{ Item="26_Motherboard"; Value="$($bb.Manufacturer) $($bb.Product)"; Detail="serial=$($bb.SerialNumber) version=$($bb.Version)"; Source="Win32_BaseBoard"; Confidence="High" }
} catch { Write-InventoryError "Hardware-Motherboard" $_.Exception.Message }

if ($FpBios) {
    $HwRows += [PSCustomObject]@{ Item="27_BIOS_Vendor"; Value=$FpBios.Manufacturer; Detail=""; Source="Win32_BIOS.Manufacturer"; Confidence="High" }
    $HwRows += [PSCustomObject]@{ Item="28_BIOS_Model"; Value=$FpBios.SMBIOSBIOSVersion; Detail="serial=$($FpBios.SerialNumber) release=$($FpBios.ReleaseDate)"; Source="Win32_BIOS.SMBIOSBIOSVersion"; Confidence="High" }
} else {
    $HwRows += [PSCustomObject]@{ Item="27_BIOS_Vendor"; Value="Unknown"; Detail=""; Source="Win32_BIOS"; Confidence="Unknown" }
}

try {
    $enc = Get-CimInstance Win32_SystemEnclosure -ErrorAction Stop | Select-Object -First 1
    $HwRows += [PSCustomObject]@{ Item="29_ACPI_Firmware"; Value="BIOS $($FpBios.SMBIOSBIOSVersion) / enclosure $($enc.Model)"; Detail="enclosureManufacturer=$($enc.Manufacturer) chassis=$($enc.ChassisTypes) serial=$($enc.SerialNumber) - ACPI tables (DSDT/SSDT) not dumped; requires a dedicated ACPI tool/driver"; Source="Win32_BIOS + Win32_SystemEnclosure"; Confidence="Low" }
} catch { Write-InventoryError "Hardware-ACPI" $_.Exception.Message }

try {
    $csProd = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    $bb2 = Get-CimInstance Win32_BaseBoard -ErrorAction Stop | Select-Object -First 1
    $HwRows += [PSCustomObject]@{ Item="30_SMBIOS_Type1_System"; Value="$($csProd.Vendor) $($csProd.Name) $($csProd.Version)"; Detail="UUID=$($csProd.UUID) serial=$($csProd.SerialNumber) sku=$($csProd.SKUNumber)"; Source="Win32_ComputerSystemProduct (SMBIOS Type 1)"; Confidence="High" }
    $HwRows += [PSCustomObject]@{ Item="30_SMBIOS_Type2_BaseBoard"; Value="$($bb2.Manufacturer) $($bb2.Product)"; Detail="serial=$($bb2.SerialNumber) version=$($bb2.Version)"; Source="Win32_BaseBoard (SMBIOS Type 2)"; Confidence="High" }
    $HwRows += [PSCustomObject]@{ Item="30_SMBIOS_Type0_BIOS"; Value="$($FpBios.Manufacturer) $($FpBios.SMBIOSBIOSVersion)"; Detail="serial=$($FpBios.SerialNumber) release=$($FpBios.ReleaseDate)"; Source="Win32_BIOS (SMBIOS Type 0)"; Confidence="High" }
} catch { Write-InventoryError "Hardware-SMBIOS" $_.Exception.Message }

try {
    Get-CimInstance Win32_DesktopMonitor -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="31_Display"; Value=$_.Caption; Detail="resolution=$($_.ScreenWidth)x$($_.ScreenHeight) type=$($_.MonitorType) pnp=$($_.PNPDeviceID) serial=$($_.SerialNumber)"; Source="Win32_DesktopMonitor"; Confidence="High" }
    }
} catch { Write-InventoryError "Hardware-Displays" $_.Exception.Message }
try {
    Get-CimInstance -Namespace "root\WMI" -ClassName "WmiMonitorID" -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="31_Display_WmiMonitorID"; Value="$($_.ManufacturerName) $($_.ProductCodeID)"; Detail="serial=$($_.SerialNumberID) year=$($_.YearOfManufacture) week=$($_.WeekOfManufacture)"; Source="root\WMI\WmiMonitorID"; Confidence="Medium" }
    }
} catch { Write-InventoryError "Hardware-WmiMonitorID(not supported on all builds)" $_.Exception.Message }

try {
    Get-CimInstance Win32_SoundDevice -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="32_AudioDevice"; Value=$_.Name; Detail="manufacturer=$($_.Manufacturer) status=$($_.Status)"; Source="Win32_SoundDevice"; Confidence="High" }
    }
} catch { Write-InventoryError "Hardware-Audio" $_.Exception.Message }
try {
    Get-PnpDevice -PresentOnly -Class AudioEndpoint -ErrorAction Stop | ForEach-Object {
        $HwRows += [PSCustomObject]@{ Item="32_AudioEndpoint"; Value=$_.FriendlyName; Detail="status=$($_.Status) instance=$($_.InstanceId)"; Source="Get-PnpDevice -Class AudioEndpoint"; Confidence="Medium" }
    }
} catch {}

Export-Inventory "24_Hardware" $HwRows

# ==================================================
# 25. Network & proxy  (#33-#47)
# ==================================================
Write-Host "`n[25/29] Collecting network & proxy (#33-#47)..." -ForegroundColor Yellow

try {
    Get-NetAdapter -ErrorAction Stop | ForEach-Object {
        $NetProxyRows += [PSCustomObject]@{ Item="33_Interface"; Value="$($_.Name) [$($_.Status)]"; Detail="description=$($_.InterfaceDescription) mac=$($_.MacAddress) speed=$($_.LinkSpeed) type=$($_.InterfaceType) driver=$($_.DriverVersion)"; Source="Get-NetAdapter"; Confidence="High" }
    }
} catch { Write-InventoryError "NetworkProxy-Adapters" $_.Exception.Message }

try {
    Get-NetIPAddress -ErrorAction Stop | ForEach-Object {
        $NetProxyRows += [PSCustomObject]@{ Item="34_LocalIp"; Value=$_.IPAddress; Detail="interface=$($_.InterfaceAlias) family=$($_.AddressFamily) prefix/$($_.PrefixLength) type=$($_.Type)"; Source="Get-NetIPAddress (all, incl. loopback/link)"; Confidence="High" }
    }
} catch { Write-InventoryError "NetworkProxy-IPs" $_.Exception.Message }

if ($TCPListeners -and $TCPListeners.Count -gt 0) {
    foreach ($ln in $TCPListeners) {
        $NetProxyRows += [PSCustomObject]@{ Item="35_TCP_Listening"; Value="$($ln.LocalAddress):$($ln.LocalPort)"; Detail="pid=$($ln.ProcessId) $($ln.ProcessName) $($ln.ExecutablePath) (see 04_TCP_Listening_Ports)"; Source="Get-NetTCPConnection -State Listen"; Confidence="High" }
    }
} else {
    $NetProxyRows += [PSCustomObject]@{ Item="35_TCP_Listening"; Value="none captured"; Detail="see 04_TCP_Listening_Ports"; Source="Get-NetTCPConnection"; Confidence="Unknown" }
}

try {
    Get-DnsClientServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object {
        $NetProxyRows += [PSCustomObject]@{ Item="36_DnsServer"; Value=($_.ServerAddresses -join ";"); Detail="interface=$($_.InterfaceAlias) family=$($_.AddressFamily)"; Source="Get-DnsClientServerAddress"; Confidence="High" }
    }
} catch { Write-InventoryError "NetworkProxy-DnsServers" $_.Exception.Message }

$proxyHosts = @()
try {
    $ie = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop
    $NetProxyRows += [PSCustomObject]@{ Item="37_SystemProxy_User"; Value="enabled=$($ie.ProxyEnable) server=$(Redact-ProxyUrl $ie.ProxyServer)"; Detail="autoConfig=$(Redact-ProxyUrl $ie.AutoConfigURL) autoDetect=$($ie.AutoDetect)"; Source="HKCU Internet Settings"; Confidence="High" }
    if ($ie.ProxyServer) { $proxyHosts += $ie.ProxyServer }
    if ($ie.AutoConfigURL) { $proxyHosts += $ie.AutoConfigURL }
} catch { Write-InventoryError "NetworkProxy-InternetSettings" $_.Exception.Message }
try {
    $wh = ((netsh winhttp show proxy 2>&1) -join " ") -replace "\s+", " "
    if ($wh.Length -gt 300) { $wh = $wh.Substring(0, 300) }
    $NetProxyRows += [PSCustomObject]@{ Item="37_SystemProxy_WinHTTP"; Value=$wh; Detail=""; Source="netsh winhttp show proxy"; Confidence="High" }
} catch {}
foreach ($envName in @("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy")) {
    $ev = [System.Environment]::GetEnvironmentVariable($envName)
    if ($ev) {
        $NetProxyRows += [PSCustomObject]@{ Item="37_SystemProxy_Env"; Value=$envName; Detail="value=$(Redact-ProxyUrl $ev)"; Source="Process environment"; Confidence="High" }
        if ($envName -match '(?i)^https?proxy') { $proxyHosts += $ev }
    }
}

try {
    $seenHosts = @{}
    foreach ($raw in ($proxyHosts | Where-Object { $_ })) {
        $hostPart = ($raw -split '/')[0] -replace '^https?://', ''
        $hostPart = ($hostPart -split ':')[0]
        if ([string]::IsNullOrWhiteSpace($hostPart) -or $seenHosts.ContainsKey($hostPart)) { continue }
        $seenHosts[$hostPart] = $true
        $resolved = "unresolved"
        try { $resolved = ((Resolve-DnsName -Name $hostPart -Type A -DnsOnly -ErrorAction Stop | Select-Object -First 1).IPAddress) } catch {}
        $NetProxyRows += [PSCustomObject]@{ Item="38_ProxyResolution"; Value=$hostPart; Detail="resolved=$resolved (DNS lookup only, no outbound connection)"; Source="Resolve-DnsName -DnsOnly"; Confidence="Medium" }
    }
    if ($seenHosts.Count -eq 0) {
        $NetProxyRows += [PSCustomObject]@{ Item="38_ProxyResolution"; Value="No proxy configured"; Detail="nothing to resolve"; Source="37_SystemProxy_*"; Confidence="High" }
    }
} catch { Write-InventoryError "NetworkProxy-ProxyResolution" $_.Exception.Message }

function Add-ProxyToolCheck {
    param([string]$Item, [string[]]$ProcPatterns, [int[]]$Ports, [string[]]$ConfigDirs, [string[]]$ServicePatterns)
    $evidence = @()
    foreach ($pat in $ProcPatterns) {
        $proc = Find-RunningProcess $pat
        if ($proc) { $evidence += "process $($proc.ProcessName) pid=$($proc.ProcessId)" }
    }
    foreach ($sp in $ServicePatterns) {
        try { Get-Service -Name "*$sp*" -ErrorAction Stop | ForEach-Object { $evidence += "service $($_.Name) $($_.Status)" } } catch {}
    }
    foreach ($port in $Ports) {
        $info = Get-ListeningPortInfo $port
        if ($info -ne "not listening") { $evidence += "port $port $info" }
    }
    foreach ($dir in $ConfigDirs) {
        if (Test-Path -LiteralPath $dir) {
            $evidence += "configDir $dir exists"
            Get-ChildItem -LiteralPath $dir -File -Include *.yaml,*.yml,*.json -ErrorAction SilentlyContinue | Select-Object -First 5 | ForEach-Object {
                $evidence += "configFile $($_.FullName) $(Get-FileMetaString $_.FullName) (content not read)"
            }
        }
    }
    $detected = $evidence.Count -gt 0
    $script:NetProxyRows += [PSCustomObject]@{ Item=$Item; Value=$(if ($detected) { "Detected" } else { "Not detected" }); Detail=$(if ($detected) { $evidence -join "; " } else { "checked: processes, services, listening ports, config directories (contents not read)" }); Source="Processes/Services/Ports/Config metadata"; Confidence="Medium" }
    return $detected
}
$clashDetected = Add-ProxyToolCheck -Item "39_Clash" -ProcPatterns @("clash", "mihomo") -Ports @(7890, 7891, 9090) -ServicePatterns @("clash", "mihomo") -ConfigDirs @("$env:APPDATA\clash", "$env:APPDATA\mihomo", "$env:USERPROFILE\.config\clash", "$env:USERPROFILE\.config\mihomo", "$env:LOCALAPPDATA\Programs\Clash for Windows", "$env:LOCALAPPDATA\Programs\Clash Verge Rev")
$singboxDetected = Add-ProxyToolCheck -Item "40_SingBox" -ProcPatterns @("sing-box") -Ports @(2080, 1080) -ServicePatterns @("sing-box", "singbox") -ConfigDirs @("$env:USERPROFILE\.config\sing-box", "$env:APPDATA\sing-box", "$env:LOCALAPPDATA\sing-box", "$env:ProgramFiles\sing-box")

try {
    $counts = @()
    foreach ($store in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\CA", "Cert:\LocalMachine\My", "Cert:\CurrentUser\Root", "Cert:\CurrentUser\My")) {
        try { $counts += "$store=$(@(Get-ChildItem $store -ErrorAction SilentlyContinue).Count)" } catch {}
    }
    $NetProxyRows += [PSCustomObject]@{ Item="41_TLSCertEnvironment_Stores"; Value=($counts -join "; "); Detail="counts only; individual certificates listed only under #42"; Source="Cert:\ stores"; Confidence="High" }
    try {
        $suiteNames = @(Get-TlsCipherSuite -ErrorAction Stop | ForEach-Object { $_.Name })
        $NetProxyRows += [PSCustomObject]@{ Item="41_TLSCertEnvironment_CipherSuites"; Value="$($suiteNames.Count) suite(s) enabled"; Detail=(($suiteNames | Select-Object -First 5) -join "; "); Source="Get-TlsCipherSuite"; Confidence="High" }
    } catch { $NetProxyRows += [PSCustomObject]@{ Item="41_TLSCertEnvironment_CipherSuites"; Value="Unknown"; Detail=$_.Exception.Message; Source="Get-TlsCipherSuite"; Confidence="Unknown" } }
    try {
        Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols" -ErrorAction Stop | ForEach-Object {
            $proto = $_.PSChildName
            foreach ($side in @("Client", "Server")) {
                $en = Get-RegValueSafe "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$proto\$side" "Enabled"
                $NetProxyRows += [PSCustomObject]@{ Item="41_TLSCertEnvironment_Protocol"; Value="$proto/$side"; Detail=$(if ($null -eq $en) { "no explicit setting (OS default)" } else { "Enabled=$en" }); Source="SCHANNEL Protocols registry"; Confidence="High" }
            }
        }
    } catch {}
} catch { Write-InventoryError "NetworkProxy-TLS" $_.Exception.Message }

# Heuristic: public roots are self-signed too, so 'self-signed' alone flags everything.
# Private/local roots typically have NO organization/country component (CN=<host> only)
# or are enterprise DC= CAs; expired roots are flagged separately.
$nonPublicCount = 0
foreach ($store in @("Cert:\LocalMachine\Root", "Cert:\CurrentUser\Root")) {
    try {
        $n = 0
        Get-ChildItem $store -ErrorAction SilentlyContinue | ForEach-Object {
            $n++
            if ($n -gt 200) { return }
            $reasons = @()
            if ($_.Subject -eq $_.Issuer -and ($_.Subject -notmatch 'O=') -and ($_.Subject -notmatch 'C=')) { $reasons += "self-signed with no O=/C= organization component (likely private/local root)" }
            if ($_.Subject -match 'DC=') { $reasons += "enterprise DC= CA" }
            if ($_.NotAfter -lt (Get-Date)) { $reasons += "expired" }
            if ($reasons.Count) {
                $nonPublicCount++
                $NetProxyRows += [PSCustomObject]@{ Item="42_RootCert_NonPublicHeuristic"; Value=$_.Thumbprint; Detail="store=$store subject=$($_.Subject) issuer=$($_.Issuer) notAfter=$($_.NotAfter.ToString('s')) - heuristic flag only: $($reasons -join '; ')"; Source=$store; Confidence="Low" }
            }
        }
    } catch {}
}
if ($nonPublicCount -eq 0) {
    $NetProxyRows += [PSCustomObject]@{ Item="42_RootCert_NonPublicHeuristic"; Value="None flagged"; Detail="no self-signed root without O=/C=, no DC= CA, none expired (heuristic)"; Source="Cert:\LocalMachine\Root, Cert:\CurrentUser\Root"; Confidence="Low" }
}

$hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$hostsFound = $false
try {
    Get-Content $hostsPath -ErrorAction Stop | Where-Object { $_ -and $_ -notmatch '^\s*#' } | ForEach-Object {
        $parts = ($_ -replace '#.*$', '') -split '\s+'
        $doms = @($parts | Select-Object -Skip 1)
        $hit = $false
        foreach ($d in $doms) {
            foreach ($w in $WatchDomains) {
                if ($d -eq $w -or $d.EndsWith(".$w")) { $hit = $true }
            }
        }
        $hostsFound = $true
        $NetProxyRows += [PSCustomObject]@{ Item="43_HostsEntry"; Value=$_; Detail=$(if ($hit) { "MATCHES watchlist ($($WatchDomains -join ', ')) - review manually" } else { "no watchlist match" }); Source="System32\drivers\etc\hosts"; Confidence="High" }
    }
} catch { Write-InventoryError "NetworkProxy-Hosts" $_.Exception.Message }
if (-not $hostsFound) {
    $NetProxyRows += [PSCustomObject]@{ Item="43_HostsEntry"; Value="No non-comment entries"; Detail="watchlist: $($WatchDomains -join ', ')"; Source="System32\drivers\etc\hosts"; Confidence="High" }
}

try {
    $tsSvc = Get-Service TermService -ErrorAction Stop
    $deny = Get-RegValueSafe "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
    $rdpTcp = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    $NetProxyRows += [PSCustomObject]@{ Item="44_RDP"; Value="service=$($tsSvc.Status) fDenyTSConnections=$deny"; Detail="NLA(UserAuthentication)=$(Get-RegValueSafe $rdpTcp 'UserAuthentication') port=$(Get-RegValueSafe $rdpTcp 'PortNumber') securityLayer=$(Get-RegValueSafe $rdpTcp 'SecurityLayer') listening3389=$(Get-ListeningPortInfo 3389)"; Source="TermService + Terminal Server registry + listeners"; Confidence="High" }
} catch { Write-InventoryError "NetworkProxy-RDP" $_.Exception.Message }

try {
    $sshSvc = "not installed"
    try { $sshSvc = (Get-Service sshd -ErrorAction Stop).Status } catch {}
    $cap = "unknown"
    try { $cap = (Get-WindowsCapability -Name "OpenSSH.Server*" -Online -ErrorAction Stop | Select-Object -First 1).State } catch {}
    $NetProxyRows += [PSCustomObject]@{ Item="45_SSH"; Value="sshd=$sshSvc capability=$cap"; Detail="listening22=$(Get-ListeningPortInfo 22)"; Source="Get-Service sshd / Get-WindowsCapability"; Confidence="High" }
} catch { Write-InventoryError "NetworkProxy-SSH" $_.Exception.Message }

if ($FpCs) {
    $roleMap = @{ 0="Standalone Workstation"; 1="Member Workstation"; 2="Primary Domain Controller"; 3="Backup Domain Controller"; 4="Standalone Server"; 5="Member Server" }
    $roleName = if ($roleMap.ContainsKey([int]$FpCs.DomainRole)) { $roleMap[[int]$FpCs.DomainRole] } else { "code=$($FpCs.DomainRole)" }
    $NetProxyRows += [PSCustomObject]@{ Item="46_DomainJoin"; Value=$(if ($FpCs.PartOfDomain) { "DomainJoined: $($FpCs.Domain)" } else { "Workgroup: $($FpCs.Workgroup)" }); Detail="domainRole=$roleName partOfDomain=$($FpCs.PartOfDomain)"; Source="Win32_ComputerSystem"; Confidence="High" }
} else {
    $NetProxyRows += [PSCustomObject]@{ Item="46_DomainJoin"; Value="Unknown"; Detail=""; Source="Win32_ComputerSystem"; Confidence="Unknown" }
}

try {
    $ds = ((dsregcmd /status 2>&1) -join "`n")
    $aad = [regex]::Match($ds, 'AzureAdJoined\s*:\s*(\S+)').Groups[1].Value
    $ent = [regex]::Match($ds, 'EnterpriseJoined\s*:\s*(\S+)').Groups[1].Value
    $dom = [regex]::Match($ds, 'DomainJoined\s*:\s*(\S+)').Groups[1].Value
    $tenant = [regex]::Match($ds, 'TenantName\s*:\s*([^\r\n]+)').Groups[1].Value.Trim()
    if ($tenant -match '^\?+$') { $tenant = '' }
    $NetProxyRows += [PSCustomObject]@{ Item="47_AzureADJoin"; Value="AzureAdJoined=$aad EnterpriseJoined=$ent DomainJoined=$dom"; Detail=$(if ($tenant) { "tenant=$tenant" } else { "" }); Source="dsregcmd /status (local query only)"; Confidence="Medium" }
} catch {
    $NetProxyRows += [PSCustomObject]@{ Item="47_AzureADJoin"; Value="Unknown"; Detail=$_.Exception.Message; Source="dsregcmd /status"; Confidence="Unknown" }
}

Export-Inventory "25_Network_Proxy" $NetProxyRows

# ==================================================
# 26. User behaviour  (#48-#60)
# ==================================================
Write-Host "`n[26/29] Collecting user behaviour (#48-#60)..." -ForegroundColor Yellow

$kbdCount = $null; $mouseCount = $null; $mouseClicks = $null; $inputSampled = $false
if ($SampleInput -and $FpNativeOk) {
    try {
        $kbdCount = 0; $mouseCount = 0; $mouseClicks = 0
        $prevKeys = @{}
        foreach ($vk in @(8, 9, 13, 32) + (48..57) + (65..90) + (112..123)) { $prevKeys[$vk] = 0 }
        $prevMouse = @{ 1 = 0; 2 = 0; 4 = 0 }
        $prevX = $null; $prevY = $null
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline) {
            foreach ($vk in @($prevKeys.Keys)) {
                $st = [WinSrvFpNative]::GetAsyncKeyState([int]$vk)
                if ($prevKeys[$vk] -ge 0 -and $st -lt 0) { $kbdCount++ }
                $prevKeys[$vk] = $st
            }
            foreach ($vk in @($prevMouse.Keys)) {
                $st = [WinSrvFpNative]::GetAsyncKeyState([int]$vk)
                if ($prevMouse[$vk] -ge 0 -and $st -lt 0) { $mouseClicks++ }
                $prevMouse[$vk] = $st
            }
            $pt = New-Object WinSrvFpPoint
            if ([WinSrvFpNative]::GetCursorPos([ref]$pt)) {
                if ($null -ne $prevX -and ($pt.X -ne $prevX -or $pt.Y -ne $prevY)) { $mouseCount++ }
                $prevX = $pt.X; $prevY = $pt.Y
            }
            Start-Sleep -Milliseconds 100
        }
        $UserRows += [PSCustomObject]@{ Item="48_KeyboardOps_5s"; Value="$kbdCount key-press transitions"; Detail="polled GetAsyncKeyState every 100ms for 5s (letters/digits/space/enter/tab/esc/F-keys)"; Source="user32!GetAsyncKeyState (-SampleInput)"; Confidence="Medium" }
        $UserRows += [PSCustomObject]@{ Item="49_MouseOps_5s"; Value="$mouseCount movement polls, $mouseClicks button presses"; Detail="cursor position change per 100ms poll + button transitions for 5s"; Source="user32!GetCursorPos/GetAsyncKeyState (-SampleInput)"; Confidence="Medium" }
        $inputSampled = $true
    } catch { Write-InventoryError "UserBehavior-InputSampling" $_.Exception.Message }
}
if (-not $inputSampled) {
    $UserRows += [PSCustomObject]@{ Item="48_KeyboardOps_5s"; Value="Not sampled"; Detail="opt-in only: rerun with -SampleInput (5-second window)"; Source="Not collected by default"; Confidence="Unknown" }
    $UserRows += [PSCustomObject]@{ Item="49_MouseOps_5s"; Value="Not sampled"; Detail="opt-in only: rerun with -SampleInput (5-second window)"; Source="Not collected by default"; Confidence="Unknown" }
}

if ($FpOs -and $FpOs.LastBootUpTime) {
    $up = (Get-Date) - $FpOs.LastBootUpTime
    $UserRows += [PSCustomObject]@{ Item="50_Uptime"; Value="$([math]::Round($up.TotalDays, 2)) days ($([math]::Round($up.TotalHours, 1)) h)"; Detail="lastBoot=$($FpOs.LastBootUpTime.ToString('s'))"; Source="Win32_OperatingSystem.LastBootUpTime"; Confidence="High" }
} else {
    $UserRows += [PSCustomObject]@{ Item="50_Uptime"; Value="Unknown"; Detail=""; Source="Win32_OperatingSystem"; Confidence="Unknown" }
}

try {
    if ($FpNativeOk) {
        $lii = New-Object WinSrvFpLastInput
        $lii.cbSize = [Runtime.InteropServices.Marshal]::SizeOf($lii)
        if ([WinSrvFpNative]::GetLastInputInfo([ref]$lii)) {
            $tick = [System.Environment]::TickCount
            try { $tick = [System.Environment]::TickCount64 } catch {}
            $idleSec = [math]::Round(($tick - $lii.dwTime) / 1000.0, 1)
            $bucket = if ($idleSec -lt 60) { "<1min" } elseif ($idleSec -lt 300) { "1-5min" } elseif ($idleSec -lt 900) { "5-15min" } elseif ($idleSec -lt 3600) { "15-60min" } else { ">60min" }
            $UserRows += [PSCustomObject]@{ Item="51_IdleBucket"; Value=$bucket; Detail="idleSeconds=$idleSec"; Source="user32!GetLastInputInfo"; Confidence="High" }
        } else { $UserRows += [PSCustomObject]@{ Item="51_IdleBucket"; Value="Unknown"; Detail="GetLastInputInfo returned false (cbSize=$($lii.cbSize))"; Source="user32!GetLastInputInfo"; Confidence="Unknown" } }
    } else {
        $UserRows += [PSCustomObject]@{ Item="51_IdleBucket"; Value="Unknown"; Detail="native helpers unavailable"; Source="user32!GetLastInputInfo"; Confidence="Unknown" }
    }
} catch { Write-InventoryError "UserBehavior-Idle" $_.Exception.Message }

$logonui = @(Get-Process logonui -ErrorAction SilentlyContinue)
$UserRows += [PSCustomObject]@{ Item="52_LockedScreen"; Value=$(if ($logonui.Count -gt 0) { "Likely locked (heuristic)" } else { "Unknown" }); Detail="logonui process present=$($logonui.Count -gt 0) (WTS query not used on this build)"; Source="logonui heuristic"; Confidence="Low" }

try {
    $bat = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
    if ($bat) {
        $onBattery = ($bat.BatteryStatus -in @(1, 3))  # 1=Discharging, 3=Critical; 2/4/5/6/8 = charging states
        $UserRows += [PSCustomObject]@{ Item="53_OnBattery"; Value=[string]$onBattery; Detail="batteryStatus=$($bat.BatteryStatus) chargeRemaining=$($bat.EstimatedChargeRemaining)%"; Source="Win32_Battery"; Confidence="High" }
    } else {
        $UserRows += [PSCustomObject]@{ Item="53_OnBattery"; Value="No battery reported"; Detail=""; Source="Win32_Battery"; Confidence="High" }
    }
} catch {
    $UserRows += [PSCustomObject]@{ Item="53_OnBattery"; Value="Unknown"; Detail=$_.Exception.Message; Source="Win32_Battery"; Confidence="Unknown" }
}

$isRemote = $false
if ($env:SESSIONNAME -match '^RDP-Tcp') { $isRemote = $true }
if ($env:LOGONSERVER) { $isRemote = $true }
$UserRows += [PSCustomObject]@{ Item="54_RemoteSession"; Value=[string]$isRemote; Detail="session=$($env:SESSIONNAME) logonServer=$($env:LOGONSERVER)"; Source="Session environment"; Confidence="Medium" }

$UserRows += [PSCustomObject]@{ Item="55_SessionType"; Value=$(if ($env:SESSIONNAME) { $env:SESSIONNAME } else { "Unknown" }); Detail="session=$($env:SESSIONNAME)"; Source="SESSIONNAME"; Confidence="High" }

$ident = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$UserRows += [PSCustomObject]@{ Item="56_LocalUserName"; Value="$($env:USERDOMAIN)\$($env:USERNAME)"; Detail="identity=$($ident.Name) authType=$($ident.AuthenticationType)"; Source="$env:USERNAME / WindowsIdentity"; Confidence="High" }

try {
    Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | ForEach-Object {
        $UserRows += [PSCustomObject]@{ Item="57_AdminUser"; Value=$_.Name; Detail="sid=$($_.SID) source=$($_.PrincipalSource)"; Source="Get-LocalGroupMember Administrators"; Confidence="High" }
    }
} catch {
    $UserRows += [PSCustomObject]@{ Item="57_AdminUser"; Value="Unknown (requires Administrator)"; Detail=$_.Exception.Message; Source="Get-LocalGroupMember Administrators"; Confidence="Unknown" }
}

$envScopes = @()
try {
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Environment" -ErrorAction Stop | ForEach-Object {
        $_.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -ne $null } | ForEach-Object {
            $envScopes += [PSCustomObject]@{ Scope = "Machine"; Name = $_.Name; Val = "$($_.Value)" }
        }
    }
} catch {}
try {
    Get-ItemProperty "HKCU:\Environment" -ErrorAction Stop | ForEach-Object {
        $_.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Value -ne $null } | ForEach-Object {
            $envScopes += [PSCustomObject]@{ Scope = "User"; Name = $_.Name; Val = "$($_.Value)" }
        }
    }
} catch {}
foreach ($kv in Get-ChildItem Env: -ErrorAction SilentlyContinue) {
    $envScopes += [PSCustomObject]@{ Scope = "Process"; Name = $kv.Name; Val = "$($kv.Value)" }
}
$redactedCount = 0
foreach ($e in $envScopes) {
    if (Test-SensitiveEnvName $e.Name) {
        $redactedCount++
        $UserRows += [PSCustomObject]@{ Item="58_EnvironmentVariable_$($e.Scope)"; Value=$e.Name; Detail="value=<redacted, length=$($e.Val.Length)> (sensitive name)"; Source="Registry / Process environment"; Confidence="High" }
    } else {
        $UserRows += [PSCustomObject]@{ Item="58_EnvironmentVariable_$($e.Scope)"; Value=$e.Name; Detail="value=$(Redact-ProxyUrl $e.Val)"; Source="Registry / Process environment"; Confidence="High" }
    }
}
$UserRows += [PSCustomObject]@{ Item="58_EnvironmentVariable_Summary"; Value="$($envScopes.Count) variable(s), $redactedCount redacted"; Detail="sensitive names (key/token/secret/password/credential/auth/cookie/session/private) are never dumped"; Source="58_EnvironmentVariable_*"; Confidence="High" }

$principal = New-Object System.Security.Principal.WindowsPrincipal($ident)
$isAdminUser = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$UserRows += [PSCustomObject]@{ Item="59_CurrentUserPrivilege"; Value=$(if ($isAdminUser) { "Administrator" } else { "Standard" }); Detail="identity=$($ident.Name) authType=$($ident.AuthenticationType)"; Source="WindowsPrincipal.IsInRole"; Confidence="High" }

try {
    $gCount = 0
    foreach ($sid in $ident.Groups) {
        if ($gCount -ge 50) { break }
        $gCount++
        $acct = $sid.Value
        try { $acct = ([System.Security.Principal.SecurityIdentifier]::new($sid.Value)).Translate([System.Security.Principal.NTAccount]).Value } catch {}
        $UserRows += [PSCustomObject]@{ Item="60_Group"; Value=$acct; Detail="sid=$($sid.Value)"; Source="WindowsIdentity.Groups (SecurityIdentifier.Translate)"; Confidence="High" }
    }
} catch { Write-InventoryError "UserBehavior-Groups" $_.Exception.Message }

Export-Inventory "26_User_Behavior" $UserRows

# ==================================================
# 27. Windows system & security  (#61-#78)
# ==================================================
Write-Host "`n[27/29] Collecting system & security (#61-#78)..." -ForegroundColor Yellow

if ($FpOs) {
    $SecRows += [PSCustomObject]@{ Item="61_OSVersion"; Value=$FpOs.Caption; Detail="version=$($FpOs.Version)"; Source="Win32_OperatingSystem.Caption"; Confidence="High" }
    $ubr = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "UBR"
    $disp = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "DisplayVersion"
    $ed = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "EditionID"
    $SecRows += [PSCustomObject]@{ Item="62_BuildNumber"; Value="$($FpOs.BuildNumber)"; Detail="UBR=$ubr displayVersion=$disp edition=$ed"; Source="Win32_OperatingSystem.BuildNumber"; Confidence="High" }
    $SecRows += [PSCustomObject]@{ Item="63_WindowsStarted"; Value=$(if ($FpOs.LastBootUpTime) { "Started (lastBoot=$($FpOs.LastBootUpTime.ToString('s')))" } else { "Unknown" }); Detail=""; Source="Win32_OperatingSystem.LastBootUpTime"; Confidence="High" }
} else {
    $SecRows += [PSCustomObject]@{ Item="61_OSVersion"; Value="Unknown"; Detail=""; Source="Win32_OperatingSystem"; Confidence="Unknown" }
}

$licStatusMap = @{ 0="Unlicensed"; 1="Licensed"; 2="OOBGrace"; 3="OutOfToleranceGrace"; 4="NonGenuineGrace"; 5="Notification"; 6="PartialProductKey"; 7="MultipleProductKeys" }
$FpLicProducts = @()
try { $FpLicProducts = @(Get-CimInstance SoftwareLicensingProduct -ErrorAction Stop) } catch { Write-InventoryError "Security-License" $_.Exception.Message }
$licRowsFound = 0
try {
    $FpLicProducts | Where-Object { $_.Name -match 'Windows' } | Select-Object -First 5 | ForEach-Object {
        $licRowsFound++
        $st = if ($licStatusMap.ContainsKey([int]$_.LicenseStatus)) { $licStatusMap[[int]$_.LicenseStatus] } else { "code=$($_.LicenseStatus)" }
        $SecRows += [PSCustomObject]@{ Item="64_LicenseStatus"; Value=$st; Detail="product=$($_.Name) channel=$($_.Channel)"; Source="SoftwareLicensingProduct"; Confidence="High" }
    }
} catch { Write-InventoryError "Security-License" $_.Exception.Message }
if ($licRowsFound -eq 0) {
    $SecRows += [PSCustomObject]@{ Item="64_LicenseStatus"; Value="Unknown"; Detail="no Windows licensing products returned"; Source="SoftwareLicensingProduct"; Confidence="Unknown" }
}
$kmsFound = $false
try {
    $FpLicProducts | Where-Object { $_.Channel -match 'KMS' } | ForEach-Object {
        $kmsFound = $true
        $SecRows += [PSCustomObject]@{ Item="65_KMS"; Value="KMS channel present"; Detail="product=$($_.Name) channel=$($_.Channel) licenseStatus=$($_.LicenseStatus)"; Source="SoftwareLicensingProduct.Channel"; Confidence="High" }
    }
} catch {}
if (-not $kmsFound) {
    $SecRows += [PSCustomObject]@{ Item="65_KMS"; Value="No KMS-channel product found"; Detail="checked SoftwareLicensingProduct.Channel (slmgr not run)"; Source="SoftwareLicensingProduct"; Confidence="Medium" }
}

$devMode = Get-RegValueSafe "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "DeveloperMode"
$allowDev = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" "AllowDevelopmentWithoutDevLicense"
$SecRows += [PSCustomObject]@{ Item="66_DeveloperMode"; Value=$(if ($devMode -eq 1 -or $allowDev -eq 1) { "On" } else { "Off/unknown" }); Detail="userDeveloperMode=$devMode allowDevWithoutLicense=$allowDev"; Source="Explorer\Advanced / AppModelUnlock"; Confidence="High" }

$flight = Get-RegValueSafe "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UpdateFlightSettings" "FlightRing"
$SecRows += [PSCustomObject]@{ Item="67_Insider"; Value=$(if ($null -ne $flight) { "FlightRing=$flight" } else { "Unknown (no UpdateFlightSettings key)" }); Detail="insider enrollment is not exposed by a reliable public API on all builds"; Source="HKLM\...\UpdateFlightSettings"; Confidence="Low" }

try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    $SecRows += [PSCustomObject]@{ Item="68_SecureBoot"; Value=[string]$sb; Detail=""; Source="Confirm-SecureBootUEFI"; Confidence="High" }
} catch {
    $SecRows += [PSCustomObject]@{ Item="68_SecureBoot"; Value="Unknown"; Detail=$_.Exception.Message; Source="Confirm-SecureBootUEFI"; Confidence="Unknown" }
}

try {
    $tpmInfo = Get-Tpm -ErrorAction Stop
    if ($tpmInfo -is [string]) {
        $SecRows += [PSCustomObject]@{ Item="69_TPMStatus"; Value="Unknown"; Detail="cmdlet returned a string (likely requires Administrator) instead of TPM info"; Source="Get-Tpm"; Confidence="Unknown" }
    } else {
        $parts = @()
        foreach ($prop in $tpmInfo.PSObject.Properties) {
            if ($prop.Name -notmatch '^PS' -and $prop.Value -ne $null -and -not ($prop.Value -is [byte[]])) {
                $v = "$($prop.Value)"; if ($v.Length -gt 80) { $v = $v.Substring(0, 80) }; $parts += "$($prop.Name)=$v"
            } elseif ($prop.Value -is [byte[]] -and $prop.Value.Length -gt 0) { $parts += "$($prop.Name)=SHA256:$((Get-Sha256HexBytes $prop.Value))" }
        }
        $SecRows += [PSCustomObject]@{ Item="69_TPMStatus"; Value=$(if ($parts.Count) { "present" } else { "Unknown" }); Detail=($parts -join "; "); Source="Get-Tpm"; Confidence="Medium" }
    }
} catch {
    $SecRows += [PSCustomObject]@{ Item="69_TPMStatus"; Value="Unknown"; Detail="requires Administrator: $($_.Exception.Message)"; Source="Get-Tpm"; Confidence="Unknown" }
}

try {
    Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
        $protectors = ""
        try { $protectors = ($_.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join "," } catch {}
        $SecRows += [PSCustomObject]@{ Item="70_BitLocker"; Value=$_.MountPoint; Detail="protection=$($_.ProtectionStatus) method=$($_.EncryptionMethod) volumeStatus=$($_.VolumeStatus) encryption=$($_.EncryptionPercentage)% protectors=$protectors"; Source="Get-BitLockerVolume"; Confidence="High" }
    }
} catch { Write-InventoryError "Security-BitLocker" $_.Exception.Message }

$FpMpStatus = $null
try {
    foreach ($svcName in @("WinDefend", "Sense", "SecurityHealthService", "wscsvc")) {
        try {
            $s = Get-Service $svcName -ErrorAction Stop
            $SecRows += [PSCustomObject]@{ Item="71_DefenderService"; Value=$svcName; Detail="status=$($s.Status) startType=$($s.StartType)"; Source="Get-Service"; Confidence="High" }
        } catch {}
    }
    if ($null -eq $FpMpStatus) { $FpMpStatus = Get-MpComputerStatus -ErrorAction Stop }
    $mpSt = $FpMpStatus
    $SecRows += [PSCustomObject]@{ Item="71_DefenderService"; Value="MpComputerStatus"; Detail="AMServiceEnabled=$($mpSt.AMServiceEnabled) AMRunningMode=$($mpSt.AMRunningMode)"; Source="Get-MpComputerStatus"; Confidence="High" }
} catch { Write-InventoryError "Security-DefenderService" $_.Exception.Message }

try {
    if ($null -eq $FpMpStatus) { $FpMpStatus = Get-MpComputerStatus -ErrorAction Stop }
    $mpSt = $FpMpStatus
    $SecRows += [PSCustomObject]@{ Item="72_DefenderRealtime"; Value="realtime=$($mpSt.RealTimeProtectionEnabled)"; Detail="behaviorMonitor=$($mpSt.BehaviorMonitorEnabled) NIS=$($mpSt.NISEnabled) onAccess=$($mpSt.OnAccessProtectionEnabled) antivirusEnabled=$($mpSt.AntivirusEnabled)"; Source="Get-MpComputerStatus"; Confidence="High" }
} catch { Write-InventoryError "Security-DefenderRealtime" $_.Exception.Message }

try {
    if ($null -eq $FpMpStatus) { $FpMpStatus = Get-MpComputerStatus -ErrorAction Stop }
    $mpSt = $FpMpStatus
    $tamperPref = ""
    try { $tamperPref = "DisableTamperProtection=$(Get-RegValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows Defender' 'DisableTamperProtection')" } catch {}
    $SecRows += [PSCustomObject]@{ Item="73_DefenderTamper"; Value="IsTamperProtected=$($mpSt.IsTamperProtected)"; Detail="source=$($mpSt.TamperProtectionSource) $tamperPref (Get-MpPreference often requires admin; status above is authoritative)"; Source="Get-MpComputerStatus"; Confidence="High" }
} catch { Write-InventoryError "Security-DefenderTamper" $_.Exception.Message }

try {
    if ($null -eq $FpMpStatus) { $FpMpStatus = Get-MpComputerStatus -ErrorAction Stop }
    $mpSt = $FpMpStatus
    $SecRows += [PSCustomObject]@{ Item="74_DefenderSignatures"; Value="version=$($mpSt.AntivirusSignatureVersion) age=$($mpSt.AntivirusSignatureAge)d outOfDate=$($mpSt.DefenderSignaturesOutOfDate)"; Detail="lastUpdated=$($mpSt.AntivirusSignatureLastUpdated) quickScanAge=$($mpSt.QuickScanAge)d fullScanAge=$($mpSt.FullScanAge)d"; Source="Get-MpComputerStatus"; Confidence="High" }
} catch { Write-InventoryError "Security-DefenderSignatures" $_.Exception.Message }

try {
    Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName "AntiVirusProduct" -ErrorAction Stop | ForEach-Object {
        $SecRows += [PSCustomObject]@{ Item="75_ThirdPartySecurity"; Value=$_.displayName; Detail="productState=$($_.productState) instanceGUID=$($_.instanceGuid)"; Source="root\SecurityCenter2\AntiVirusProduct"; Confidence="High" }
    }
} catch { Write-InventoryError "Security-ThirdPartyAV" $_.Exception.Message }
try {
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match '(?i)withsecure|f-secure|elements|malwarebytes|kaspersky|eset|sophos|mcafee|norton|trend|avast|avg|bitdefender|panda|360|huorong' } | ForEach-Object {
        $SecRows += [PSCustomObject]@{ Item="75_ThirdPartySecurity_Registered"; Value=$_.DisplayName; Detail="version=$($_.DisplayVersion) publisher=$($_.Publisher)"; Source="Uninstall registry (cross-check with SecurityCenter2 above)"; Confidence="Medium" }
    }
} catch {}

try {
    Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName "FirewallProduct" -ErrorAction Stop | ForEach-Object {
        $SecRows += [PSCustomObject]@{ Item="76_SecurityCenterProvider"; Value=$_.displayName; Detail="productState=$($_.productState)"; Source="root\SecurityCenter2\FirewallProduct"; Confidence="High" }
    }
} catch { Write-InventoryError "SecurityCenter-Firewall" $_.Exception.Message }
try {
    Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName "AntiVirusProduct" -ErrorAction Stop | ForEach-Object {
        $SecRows += [PSCustomObject]@{ Item="76_SecurityCenterProvider"; Value=$_.displayName; Detail="productState=$($_.productState)"; Source="root\SecurityCenter2\AntiVirusProduct"; Confidence="High" }
    }
} catch {}

try {
    $ciParts = @()
    try {
        (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -ErrorAction Stop).PSObject.Properties |
        Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $ciParts += "$($_.Name)=$($_.Value)" }
    } catch {}
    try {
        (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction Stop).PSObject.Properties |
        Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $ciParts += "DeviceGuard.$($_.Name)=$($_.Value)" }
    } catch {}
    $dg = ""
    try { $dgObj = Get-CimInstance Win32_DeviceGuard -ErrorAction Stop; $dg = "DeviceGuard class available" } catch { $dg = "Win32_DeviceGuard class unavailable on this build" }
    $SecRows += [PSCustomObject]@{ Item="77_CodeIntegrity"; Value=$(if ($ciParts.Count) { "policy keys present" } else { "no policy keys" }); Detail="$dg; $(($ciParts | Select-Object -First 8) -join '; ')"; Source="Control\CI\Policy + Control\DeviceGuard"; Confidence="Medium" }
} catch { Write-InventoryError "Security-CodeIntegrity" $_.Exception.Message }

try {
    $bcd = (bcdedit /enum '{current}' 2>$null)
    $ts = [regex]::Match(($bcd -join "`n"), '(?im)^\s*testsigning\s*:\s*(\S+)').Groups[1].Value
    $nic = [regex]::Match(($bcd -join "`n"), '(?im)^\s*nointegritychecks\s*:\s*(\S+)').Groups[1].Value
    $SecRows += [PSCustomObject]@{ Item="78_TestSigning"; Value=$(if ($ts -match '(?i)yes') { "ON" } else { "Off (not set / no)" }); Detail="testsigning=$ts nointegritychecks=$nic"; Source="bcdedit /enum {current}"; Confidence="Medium" }
} catch {
    $SecRows += [PSCustomObject]@{ Item="78_TestSigning"; Value="Unknown"; Detail=$_.Exception.Message; Source="bcdedit"; Confidence="Unknown" }
}

Export-Inventory "27_System_Security" $SecRows

# ==================================================
# 28. Virtualization & cloud  (#79-#88)
# ==================================================
Write-Host "`n[28/29] Collecting virtualization & cloud (#79-#88)..." -ForegroundColor Yellow

$virtHay = ""
if ($FpBios) { $virtHay += " BIOS=$($FpBios.Manufacturer) $($FpBios.SMBIOSBIOSVersion)" }
if ($FpCs) { $virtHay += " System=$($FpCs.Manufacturer) $($FpCs.Model) hypervisor=$($FpCs.HypervisorPresent)" }
$macList = @()
try { Get-NetAdapter -ErrorAction Stop | ForEach-Object { if ($_.MacAddress) { $macList += $_.MacAddress.ToUpperInvariant() } } } catch {}
$virtHay += " MACs=$($macList -join ',')"

$virtChecks = @(
    @{ Item = "79_VMware"; Markers = @('(?i)vmware'); MacPrefix = @('00-50-56'); Proc = @('vmware'); Reg = @() },
    @{ Item = "80_VirtualBox"; Markers = @('(?i)virtualbox', '(?i)innotek'); MacPrefix = @('08-00-27'); Proc = @('virtualbox'); Reg = @() },
    @{ Item = "81_QEMU"; Markers = @('(?i)qemu'); MacPrefix = @('52-54-00'); Proc = @('qemu'); Reg = @() },
    @{ Item = "82_Parallels"; Markers = @('(?i)parallels'); MacPrefix = @('00-1C-42'); Proc = @('prl'); Reg = @() },
    @{ Item = "83_Xen"; Markers = @('(?i)xen'); MacPrefix = @('00-16-3E'); Proc = @('xen'); Reg = @() },
    @{ Item = "84_AWS"; Markers = @('(?i)amazon', '(?i)ec2'); MacPrefix = @(); Proc = @('ssm-agent', 'amazon'); Reg = @('HKLM:\SOFTWARE\Amazon') },
    @{ Item = "85_GoogleCloud"; Markers = @('(?i)google compute', '(?i)^google$'); MacPrefix = @('42-01-0A'); Proc = @(); Reg = @('HKLM:\SOFTWARE\Google\Compute Engine') },
    @{ Item = "86_Azure"; Markers = @('(?i)virtual machine'); MacPrefix = @(); Proc = @('vmic'); Reg = @('HKLM:\SOFTWARE\Microsoft\Windows Azure') }
)
foreach ($chk in $virtChecks) {
    $guestEvidence = @()
    foreach ($m in $chk.Markers) { if ($virtHay -match $m) { $guestEvidence += "guest marker $m matched BIOS/System string" } }
    $presenceEvidence = @()
    foreach ($pre in $chk.MacPrefix) { if ($macList | Where-Object { $_ -like "$pre*" }) { $presenceEvidence += "MAC prefix $pre" } }
    foreach ($pp in $chk.Proc) {
        $pr = Find-RunningProcess $pp
        if ($pr) { $presenceEvidence += "process $($pr.ProcessName)" }
    }
    foreach ($rp in $chk.Reg) { if (Test-Path -LiteralPath $rp) { $presenceEvidence += "registry $rp exists" } }
    if ($guestEvidence.Count) {
        $VirtRows += [PSCustomObject]@{ Item=$chk.Item; Value="Detected (guest)"; Detail=($guestEvidence -join "; "); Source="BIOS/System heuristics"; Confidence="Medium" }
    } elseif ($presenceEvidence.Count) {
        $VirtRows += [PSCustomObject]@{ Item=$chk.Item; Value="Presence only (not guest)"; Detail="host software/network evidence only, no BIOS/System guest marker: $($presenceEvidence -join '; ')"; Source="MAC/Process/Registry heuristics"; Confidence="Low" }
    } else {
        $VirtRows += [PSCustomObject]@{ Item=$chk.Item; Value="Not detected"; Detail="no marker matched (checked BIOS/System, MAC OUI, processes, registry); cloud metadata endpoints are never queried"; Source="BIOS/System/MAC/Process/Registry heuristics"; Confidence="Medium" }
    }
}

$VirtRows += [PSCustomObject]@{ Item="87_HypervisorFlag"; Value=$(if ($FpCs -and $null -ne $FpCs.HypervisorPresent) { [string]$FpCs.HypervisorPresent } else { "Unknown" }); Detail="Win32_ComputerSystem.HypervisorPresent"; Source="Win32_ComputerSystem"; Confidence="High" }

$sandboxEvidence = @()
foreach ($pp in @('sandboxie', 'sandbox')) {
    $pr = Find-RunningProcess $pp
    if ($pr) { $sandboxEvidence += "process $($pr.ProcessName)" }
}
foreach ($rp in @('HKLM:\SOFTWARE\Microsoft\Windows Sandbox', 'HKLM:\SOFTWARE\Sandboxie')) {
    if (Test-Path -LiteralPath $rp) { $sandboxEvidence += "registry $rp" }
}
if (Test-Path -LiteralPath "C:\Sandbox") { $sandboxEvidence += "C:\Sandbox exists" }
$VirtRows += [PSCustomObject]@{ Item="88_Sandbox"; Value=$(if ($sandboxEvidence.Count) { "Detected (heuristic)" } else { "Not detected" }); Detail=$(if ($sandboxEvidence.Count) { $sandboxEvidence -join "; " } else { "no Sandboxie/Windows Sandbox marker matched; heuristic only" }); Source="Process/Registry/Path heuristics"; Confidence="Low" }

Export-Inventory "28_Virtualization_Cloud" $VirtRows

# ==================================================
# 29. Client runtime  (#89-#109)
# ==================================================
Write-Host "`n[29/29] Collecting client runtime (#89-#109, target: $ClientPattern)..." -ForegroundColor Yellow

$clientProc = Find-RunningProcess $ClientPattern
$clientExe = $null; $clientInstallDir = $null; $clientVersion = ""; $clientAppx = $null
if ($clientProc -and $clientProc.ExecutablePath) { $clientExe = $clientProc.ExecutablePath }
if ($clientExe) { $clientInstallDir = Split-Path -Parent $clientExe }
try {
    $clientAppx = Get-AppxPackage -Name "*$ClientPattern*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($clientAppx -and -not $clientExe) { $clientExe = Join-Path $clientAppx.InstallLocation "App.exe"; $clientInstallDir = $clientAppx.InstallLocation }
} catch {}
$matchedApp = $Applications | Where-Object { $_.DisplayName -match [regex]::Escape($ClientPattern) } | Select-Object -First 1
if ($matchedApp -and -not $clientExe -and $matchedApp.UninstallString) {
    $u = Get-UninstallExePath $matchedApp.UninstallString
    if ($u -and (Test-Path -LiteralPath $u)) { $clientExe = $u; $clientInstallDir = Split-Path -Parent $u }
}
if ($clientExe -and (Test-Path -LiteralPath $clientExe)) {
    try { $vi = (Get-Item -LiteralPath $clientExe).VersionInfo; if ($vi.FileVersion) { $clientVersion = $vi.FileVersion } elseif ($vi.ProductVersion) { $clientVersion = $vi.ProductVersion } } catch {}
}
if (-not $clientExe) {
    foreach ($cand in @("$env:LOCALAPPDATA\Programs\$ClientPattern", "$env:LOCALAPPDATA\$ClientPattern", "$env:APPDATA\$ClientPattern")) {
        if (Test-Path -LiteralPath $cand) {
            $exe = Get-ChildItem -LiteralPath $cand -Filter *.exe -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exe) { $clientExe = $exe.FullName; $clientInstallDir = $cand; break }
        }
    }
}
$clientFound = [bool]($clientExe -or $clientProc -or $clientAppx -or $matchedApp)
$defaultDataDir = Join-Path $env:APPDATA $ClientPattern
$clientDataDir = $null
if ($clientProc -and $clientProc.CommandLine -match '--user-data-dir=([^\s]+)') { $clientDataDir = $Matches[1] }
if (-not $clientDataDir -and (Test-Path -LiteralPath $defaultDataDir)) { $clientDataDir = $defaultDataDir }
if (-not $clientDataDir -and $clientInstallDir) {
    $alt = Join-Path $env:LOCALAPPDATA $ClientPattern
    if (Test-Path -LiteralPath $alt) { $clientDataDir = $alt }
}

$ClientRows += [PSCustomObject]@{ Item="89_ClientVersion"; Value=$(if ($clientVersion) { $clientVersion } elseif ($clientAppx) { "$($clientAppx.Version)" } else { "Not found" }); Detail=$(if ($clientExe) { "exe=$clientExe" } else { "no running process / install detected for '$ClientPattern'" }); Source="VersionInfo / AppxPackage"; Confidence=$(if ($clientVersion -or $clientAppx) { "High" } else { "Unknown" }) }

$channel = "Unknown"
if ($clientAppx) { $channel = "MSIX" }
elseif ($clientExe -match '(?i)\\(beta|dev|nightly)\\') { $channel = "Beta/Dev (path heuristic)" }
elseif ($matchedApp) { $channel = "Installer (Uninstall registry)" }
$ClientRows += [PSCustomObject]@{ Item="90_ClientChannel"; Value=$(if ($clientFound) { $channel } else { "Not found" }); Detail=""; Source="Appx/Path/Uninstall registry"; Confidence="Low" }

if ($clientExe -and (Test-Path -LiteralPath $clientExe)) {
    try {
        $ageDays = [math]::Round(((Get-Date) - (Get-Item -LiteralPath $clientExe).LastWriteTime).TotalDays, 1)
        $ClientRows += [PSCustomObject]@{ Item="91_ClientBuildAge"; Value="$ageDays days since exe modified"; Detail=$(if ($matchedApp -and $matchedApp.InstallDate) { "InstallDate=$($matchedApp.InstallDate)" } else { "" }); Source="File LastWriteTime"; Confidence="Medium" }
    } catch { $ClientRows += [PSCustomObject]@{ Item="91_ClientBuildAge"; Value="Unknown"; Detail=$_.Exception.Message; Source="File LastWriteTime"; Confidence="Unknown" } }
} else {
    $ClientRows += [PSCustomObject]@{ Item="91_ClientBuildAge"; Value="Not found"; Detail=""; Source="Client exe"; Confidence="Unknown" }
}

if ($clientProc -and $clientProc.CreationDate) {
    try {
        $ageSec = [math]::Round(((Get-Date) - $clientProc.CreationDate).TotalSeconds, 1)
        $ClientRows += [PSCustomObject]@{ Item="92_ClientStartupDuration"; Value="process age $ageSec s (PROXY, not measured startup time)"; Detail="pid=$($clientProc.ProcessId) parentPid=$($clientProc.ParentProcessId) created=$($clientProc.CreationDate.ToString('s'))"; Source="Win32_Process.CreationDate"; Confidence="Low" }
    } catch { $ClientRows += [PSCustomObject]@{ Item="92_ClientStartupDuration"; Value="Unknown"; Detail=""; Source="Win32_Process"; Confidence="Unknown" } }
} else {
    $ClientRows += [PSCustomObject]@{ Item="92_ClientStartupDuration"; Value="Not running"; Detail="startup duration is only observable while the client runs"; Source="Win32_Process"; Confidence="Unknown" }
}

$autoStartEvidence = @()
try {
    foreach ($runPath in @("HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")) {
        if (Test-Path -LiteralPath $runPath) {
            (Get-Item -LiteralPath $runPath).GetValueNames() | ForEach-Object {
                if ((Get-Item -LiteralPath $runPath).GetValue($_) -match [regex]::Escape($ClientPattern)) { $autoStartEvidence += "$runPath $_" }
            }
        }
    }
    foreach ($startupDir in @((Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"), "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
        Get-ChildItem -LiteralPath $startupDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match [regex]::Escape($ClientPattern) } | ForEach-Object { $autoStartEvidence += "Startup folder $($_.FullName)" }
    }
    $ScheduledTasks | Where-Object { "$($_.TaskName) $($_.Actions)" -match [regex]::Escape($ClientPattern) } | ForEach-Object { $autoStartEvidence += "ScheduledTask $($_.TaskFullName)" }
} catch {}
$ClientRows += [PSCustomObject]@{ Item="93_ClientAutoStart"; Value=$(if ($clientFound) { [string]($autoStartEvidence.Count -gt 0) } else { "Not found" }); Detail=$(if ($autoStartEvidence.Count) { $autoStartEvidence -join "; " } else { "checked Run keys, Startup folders, scheduled tasks" }); Source="Run/Startup/ScheduledTasks"; Confidence="Medium" }

if ($clientProc) {
    $elev = Test-ProcessElevated $clientProc.ProcessId
    $ClientRows += [PSCustomObject]@{ Item="94_ClientRunsAsAdmin"; Value=$(if ($null -ne $elev) { [string]$elev } else { "Unknown" }); Detail="pid=$($clientProc.ProcessId) token elevation query (not the inventory process privilege)"; Source="GetTokenInformation(TokenElevation)"; Confidence=$(if ($null -ne $elev) { "High" } else { "Unknown" }) }
} else {
    $ClientRows += [PSCustomObject]@{ Item="94_ClientRunsAsAdmin"; Value="Not running"; Detail=""; Source="Win32_Process"; Confidence="Unknown" }
}

$cmdLine = if ($clientProc) { "$($clientProc.CommandLine)" } else { "" }
if ($cmdLine -match '--disable-gpu') {
    $ClientRows += [PSCustomObject]@{ Item="95_GPUHardwareAcceleration"; Value="Disabled (--disable-gpu in command line)"; Detail=""; Source="Process command line"; Confidence="Medium" }
} elseif ($clientProc) {
    $ClientRows += [PSCustomObject]@{ Item="95_GPUHardwareAcceleration"; Value="Enabled (no --disable-gpu flag)"; Detail="absence of a flag is not proof; GPU use depends on the app runtime"; Source="Process command line"; Confidence="Low" }
} else {
    $ClientRows += [PSCustomObject]@{ Item="95_GPUHardwareAcceleration"; Value="Not running"; Detail=""; Source="Win32_Process"; Confidence="Unknown" }
}

if ($cmdLine -match '--remote-debugging|--inspect|devtools') {
    $ClientRows += [PSCustomObject]@{ Item="96_DeveloperTools"; Value="Flags present"; Detail="matched flags in command line"; Source="Process command line"; Confidence="Medium" }
} elseif ($clientProc) {
    $ClientRows += [PSCustomObject]@{ Item="96_DeveloperTools"; Value="No devtools flags in command line"; Detail=""; Source="Process command line"; Confidence="Low" }
} else {
    $ClientRows += [PSCustomObject]@{ Item="96_DeveloperTools"; Value="Not running"; Detail=""; Source="Win32_Process"; Confidence="Unknown" }
}

$debugEvidence = @()
if ($cmdLine -match '--remote-debugging-port=(\d+)') { $debugEvidence += "remote-debugging-port=$($Matches[1])" }
foreach ($dp in @(9222, 9229, 9333)) {
    $info = Get-ListeningPortInfo $dp
    if ($info -ne "not listening") { $debugEvidence += "port $dp $info" }
}
$ClientRows += [PSCustomObject]@{ Item="97_DebugTools"; Value=$(if ($debugEvidence.Count) { "Detected" } else { "Not detected" }); Detail=$(if ($debugEvidence.Count) { $debugEvidence -join "; " } else { "no debugging port / flag found" }); Source="Command line + listeners"; Confidence="Medium" }

if ($cmdLine) {
    $cl = $cmdLine; if ($cl.Length -gt 500) { $cl = $cl.Substring(0, 500) + " (truncated)" }
    $ClientRows += [PSCustomObject]@{ Item="98_ClientCommandLine"; Value=$cl; Detail="as observed at collection time"; Source="Win32_Process.CommandLine (also in 03)"; Confidence="High" }
} else {
    $ClientRows += [PSCustomObject]@{ Item="98_ClientCommandLine"; Value="Not running"; Detail=""; Source="Win32_Process"; Confidence="Unknown" }
}

if ($clientProc) {
    $mods = Get-ProcessModulePaths $clientProc.ProcessId
    if ($null -ne $mods) {
        $ClientRows += [PSCustomObject]@{ Item="99_ClientModules_Summary"; Value="$($mods.Count) module(s) (first 200)"; Detail="pid=$($clientProc.ProcessId); see 99_ClientModule rows"; Source="EnumProcessModulesEx"; Confidence="Medium" }
        foreach ($m in ($mods | Select-Object -First 50)) {
            $ClientRows += [PSCustomObject]@{ Item="99_ClientModule"; Value=$m; Detail="pid=$($clientProc.ProcessId)"; Source="EnumProcessModulesEx"; Confidence="Medium" }
        }
    } else {
        $ClientRows += [PSCustomObject]@{ Item="99_ClientModules_Summary"; Value="Unknown (module enumeration failed / access denied)"; Detail="pid=$($clientProc.ProcessId)"; Source="EnumProcessModulesEx"; Confidence="Unknown" }
    }
} else {
    $ClientRows += [PSCustomObject]@{ Item="99_ClientModules_Summary"; Value="Not running"; Detail=""; Source="Win32_Process"; Confidence="Unknown" }
}
try {
    $invMods = Get-ProcessModulePaths $PID
    if ($null -ne $invMods) {
        $ClientRows += [PSCustomObject]@{ Item="99_InventoryProcessModules_Summary"; Value="$($invMods.Count) module(s) loaded by this PowerShell inventory process"; Detail="pid=$($PID) (the inventory itself, not the client)"; Source="EnumProcessModulesEx"; Confidence="Medium" }
    }
} catch {}

$ClientRows += [PSCustomObject]@{ Item="100_ClientDataDir"; Value=$(if ($clientDataDir) { $clientDataDir } else { "Unknown" }); Detail=$(if ($cmdLine -match '--user-data-dir=') { "from --user-data-dir flag" } else { "default location (existence-checked)" }); Source="--user-data-dir / default %APPDATA%\$ClientPattern"; Confidence="Medium" }
$ClientRows += [PSCustomObject]@{ Item="101_NonDefaultDataDir"; Value=$(if ($clientDataDir) { [string]($clientDataDir.TrimEnd('\') -ne $defaultDataDir.TrimEnd('\')) } else { "Unknown" }); Detail="default=$defaultDataDir"; Source="#100 vs default"; Confidence="Medium" }

if ($clientDataDir) {
    $localState = Join-Path $clientDataDir "Local State"
    $ClientRows += [PSCustomObject]@{ Item="102_SecureStorage"; Value=$(if (Test-Path -LiteralPath $localState) { "Local State present" } else { "Not found in data dir" }); Detail="Local State $(Get-FileMetaString $localState) - metadata only, contents/keys never read or decrypted"; Source="Data directory file metadata"; Confidence="Low" }
} else {
    $ClientRows += [PSCustomObject]@{ Item="102_SecureStorage"; Value="Unknown"; Detail="data directory unknown"; Source="Data directory"; Confidence="Unknown" }
}

try {
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if ($nodeCmd) {
        $nodeVer = (node -v 2>$null)
        $ClientRows += [PSCustomObject]@{ Item="103_NodeVersion"; Value=$nodeVer; Detail="path=$($nodeCmd.Source)"; Source="node -v"; Confidence="High" }
    } else {
        $ClientRows += [PSCustomObject]@{ Item="103_NodeVersion"; Value="Not installed (not on PATH)"; Detail=""; Source="Get-Command node"; Confidence="High" }
    }
} catch { $ClientRows += [PSCustomObject]@{ Item="103_NodeVersion"; Value="Unknown"; Detail=$_.Exception.Message; Source="node -v"; Confidence="Unknown" } }

$electronVer = ""
if ($clientInstallDir) {
    foreach ($pkgPath in @((Join-Path $clientInstallDir "resources\app\package.json"), (Join-Path $clientInstallDir "package.json"))) {
        if (Test-Path -LiteralPath $pkgPath) {
            try {
                $pkg = Get-Content -Raw -LiteralPath $pkgPath -ErrorAction Stop | ConvertFrom-Json
                $electronVer = $pkg.dependencies.electron
                if (-not $electronVer) { $electronVer = $pkg.devDependencies.electron }
                if ($electronVer) { break }
            } catch {}
        }
    }
}
$ClientRows += [PSCustomObject]@{ Item="104_ElectronVersion"; Value=$(if ($electronVer) { $electronVer } else { "Unknown" }); Detail=$(if ($electronVer) { "from package.json" } else { "package.json not readable; Electron version is not exposed by the OS" }); Source="package.json"; Confidence=$(if ($electronVer) { "Medium" } else { "Unknown" }) }

$injectEvidence = @()
if ($clientProc) {
    $mods = Get-ProcessModulePaths $clientProc.ProcessId
    if ($null -ne $mods) {
        $mods | Where-Object { $_ -match '(?i)\\(Users\\[^\\]+\\AppData|Temp|Users\\Public|ProgramData)\\' -and $_ -notmatch '(?i)System32|Program Files' } | ForEach-Object { $injectEvidence += "user-writable module $_" }
        if ($mods.Count -eq 0) { $injectEvidence += "(module list empty)" }
    }
}
if ($PersistRows -and $PersistRows.Count) {
    $PersistRows | Where-Object { $_.Kind -eq "IFEO" -or $_.Where -eq "AppInit" } | ForEach-Object { $injectEvidence += "persistence: $($_.Kind) $($_.Name)" }
}
$ClientRows += [PSCustomObject]@{ Item="105_CodeInjectionFeatures"; Value=$(if ($injectEvidence.Count -and $injectEvidence[0] -ne "(module list empty)") { "Heuristic flags present" } else { "Not detected" }); Detail=$(if ($injectEvidence.Count) { $injectEvidence -join "; " } else { "no user-writable loaded modules / IFEO / AppInit evidence" }); Source="Loaded modules + 15_Persistence_Full"; Confidence="Low" }

$hookProcs = @($Processes | Where-Object { $_.ProcessName -match '(?i)^frida|^cheatengine|^x64dbg|^x32dbg|^ollydbg|^hook|^dllinject|^inject|^wpepro' })
$ClientRows += [PSCustomObject]@{ Item="106_HookTools"; Value=$(if ($hookProcs.Count) { "Detected" } else { "Not detected" }); Detail=$(if ($hookProcs.Count) { ($hookProcs | ForEach-Object { "$($_.ProcessName) pid=$($_.ProcessId)" }) -join "; " } else { "checked process names only (heuristic)" }); Source="Running processes"; Confidence="Low" }

if ($clientProc) {
    $headless = ($cmdLine -match '--headless|--no-sandbox')
    $noWindow = $false
    try { $noWindow = ((Get-Process -Id $clientProc.ProcessId -ErrorAction Stop).MainWindowHandle -eq 0) } catch {}
    $ClientRows += [PSCustomObject]@{ Item="107_Headless"; Value=$(if ($headless -or $noWindow) { "Possible headless" } else { "Not headless (heuristic)" }); Detail="headlessFlags=$headless noMainWindow=$noWindow"; Source="Command line + MainWindowHandle"; Confidence="Low" }
} else {
    $ClientRows += [PSCustomObject]@{ Item="107_Headless"; Value="Not running"; Detail=""; Source="Win32_Process"; Confidence="Unknown" }
}

$redirectEvidence = @()
$Processes | Where-Object { $_.ProcessName -match '(?i)^fiddler|^charles|^mitmproxy|^proxifier|^wireshark|^burp|^clash|^mihomo|^sing-box' } | ForEach-Object { $redirectEvidence += "process $($_.ProcessName)" }
$ieProxy = Get-RegValueSafe "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyEnable"
if ($ieProxy -eq 1) { $redirectEvidence += "system proxy enabled" }
if ($clashDetected) { $redirectEvidence += "clash/mihomo detected (#39)" }
if ($singboxDetected) { $redirectEvidence += "sing-box detected (#40)" }
$ClientRows += [PSCustomObject]@{ Item="108_NetworkRedirectTools"; Value=$(if ($redirectEvidence.Count) { "Detected" } else { "Not detected" }); Detail=$(if ($redirectEvidence.Count) { $redirectEvidence -join "; " } else { "no interception/proxy tool process found" }); Source="Processes + proxy settings + #39/#40"; Confidence="Low" }

$timeEvidence = @()
$Processes | Where-Object { $_.ProcessName -match '(?i)^faketime|^setdate|^timeforge|^ntp.*fake' } | ForEach-Object { $timeEvidence += "process $($_.ProcessName)" }
try { $w32 = Get-Service w32time -ErrorAction Stop; if ($w32.Status -ne 'Running') { $timeEvidence += "w32time service $($w32.Status) (time sync off is not proof of forgery)" } } catch {}
$ClientRows += [PSCustomObject]@{ Item="109_TimeForgeryTools"; Value=$(if ($timeEvidence.Count) { "Flag for review" } else { "Not detected" }); Detail=$(if ($timeEvidence.Count) { $timeEvidence -join "; " } else { "no faketime-like process; w32time running; external time not queried (no outbound network)" }); Source="Processes + w32time service"; Confidence="Low" }

Export-Inventory "29_Client_Runtime" $ClientRows

}

# ==================================================
# 30. Summary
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
    [PSCustomObject]@{ Category = "Localization/Identity"; Count = $LocRows.Count }
    [PSCustomObject]@{ Category = "Hardware (v3)";         Count = $HwRows.Count }
    [PSCustomObject]@{ Category = "Network/Proxy (v3)";    Count = $NetProxyRows.Count }
    [PSCustomObject]@{ Category = "User Behaviour (v3)";   Count = $UserRows.Count }
    [PSCustomObject]@{ Category = "System/Security (v3)";  Count = $SecRows.Count }
    [PSCustomObject]@{ Category = "Virtualization/Cloud";  Count = $VirtRows.Count }
    [PSCustomObject]@{ Category = "Client Runtime (v3)";   Count = $ClientRows.Count }
)

Export-Inventory "00_Inventory_Summary" $Summary

# ==================================================
# 31. Execution Report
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
Write-Host "Admin      : $IsAdmin  |  Forensics: $(!$SkipForensics)  |  Hash: $(!$NoHash)  |  Fingerprint: $(!$SkipFingerprint)  |  SampleInput: $SampleInput"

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

