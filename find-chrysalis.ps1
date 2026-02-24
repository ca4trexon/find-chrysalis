<#
.SYNOPSIS
  Hunt for IoCs described by Rapid7 for Chrysalis (Lotus Blossom) delivered via abused Notepad++ update infrastructure.

.DESCRIPTION
  Checks for:
    - %AppData%\Bluetooth folder and dropped files (BluetoothService.exe, BluetoothService, log.dll, [NSIS].nsi)
    - SHA256 matches for the Rapid7-published hashes
    - Optional config extraction/decryption from BluetoothService (offset 0x30808, size 0x980, RC4 key qwhvb^435h&*7)
    - Additional artifacts in C:\ProgramData\USOShared\ (conf.c, libtcc.dll, svchost.exe)
    - Persistence hints: services and Run keys referencing the above paths or -i/-k flags
    - Quick process command-line scan for suspicious references

.PARAMETER DeepScan
  If set, recursively searches common locations for the IoC filenames (can be slow).

.PARAMETER OutputPath
  If set, writes JSON results to this path.

.PARAMETER IncludeConfigDecrypt
  If set, attempts RC4-decrypt of the Rapid7-documented config blob from BluetoothService.

.EXAMPLE
  .\Find-ChrysalisNotepadPlusPlusIoC.ps1 -IncludeConfigDecrypt

.EXAMPLE
  .\Find-ChrysalisNotepadPlusPlusIoC.ps1 -DeepScan -IncludeConfigDecrypt -OutputPath C:\Temp\Chrysalis_Hunt.json
#>

[CmdletBinding()]
param(
  [switch]$DeepScan,
  [switch]$IncludeConfigDecrypt,
  [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# Capture start time
$startTime = Get-Date

# Get current user (works correctly even with UAC elevation)
$currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$currentUser = if ($currentIdentity -match '\\') {
  $currentIdentity.Split('\')[-1]  # Remove domain prefix
} else {
  $currentIdentity
}

# ----------------------------
# Check for Administrator privileges
# ----------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
  Write-Host ""
  Write-Host "WARNING: Not running as Administrator!" -ForegroundColor Yellow
  Write-Host "Results may be incomplete. The script may miss:" -ForegroundColor Yellow
  Write-Host "  - Service information" -ForegroundColor Yellow
  Write-Host "  - System-level registry keys (HKLM)" -ForegroundColor Yellow
  Write-Host "  - Process command-lines from other users/SYSTEM" -ForegroundColor Yellow
  Write-Host "  - Files in protected system directories" -ForegroundColor Yellow
  Write-Host ""
  Write-Host "Recommendation: Run PowerShell as Administrator for comprehensive detection." -ForegroundColor Yellow
  Write-Host ""
  Start-Sleep -Seconds 3
}

# ----------------------------
# IoC definitions (Rapid7)
# ----------------------------
$IoC = [ordered]@{
  BluetoothDir = Join-Path $env:APPDATA "Bluetooth"
  BluetoothFiles = @("BluetoothService.exe", "BluetoothService", "log.dll", "[NSIS].nsi", "u.bat")
  USOSharedDir = Join-Path $env:ProgramData "USOShared"
  USOSharedFiles = @("conf.c", "libtcc.dll", "svchost.exe")
  Domains = @("api.skycloudcenter.com", "api.wiresguard.com")
  C2PathHint = "/a/chat/s/"
  MutexName = "Global\Jdhfv_1.0.1"
  Config = @{
    Offset = 0x30808
    Size   = 0x980
    RC4Key = "qwhvb^435h&*7"  # Configuration blob decryption key
    MainModuleKey = "gQ2JR&9;"  # Main module decryption key
    InfoGatherKey = "vAuig34%^325hGV"  # Information gathering module RC4 key
    XORKey = "CRAZY"  # Shellcode layer XOR marker
  }
  Hashes = @{
    "[NSIS].nsi"               = "8ea8b83645fba6e23d48075a0d3fc73ad2ba515b4536710cda4f1f232718f53e"
    "3yzr31vk"                 = "078a9e5c6c787e5532a7e728720cbafee9021bfec4a30e3c2be110748d7c43c5"
    "admin"                    = "831e1ea13a1bd405f5bda2b9d8f2265f7b1db6c668dd2165ccc8a9c4c15ea7dd"
    "BluetoothService"         = "77bfea78def679aa1117f569a35e8fd1542df21f7e00e27f192c907e61d63a2e"
    "BluetoothService.exe"     = "2da00de67720f5f13b17e9d985fe70f10f153da60c9ab1086fe58f069a156924"
    "conf.c"                   = "f4d829739f2d6ba7e3ede83dad428a0ced1a703ec582fc73a4eee3df3704629a"
    "ConsoleApplication2.exe"  = "b4169a831292e245ebdffedd5820584d73b129411546e7d3eccf4663d5fc5be3"
    "libtcc.dll"               = "4a52570eeaf9d27722377865df312e295a7a23c3b6eb991944c2ecd707cc9906"
    "loader1"                  = "0a9b8df968df41920b6ff07785cbfebe8bda29e6b512c94a3b2a83d10014d2fd"
    "loader2"                  = "e7cd605568c38bd6e0aba31045e1633205d0598c607a855e2e1bca4cca1c6eda"
    "log.dll"                  = "3bdc4c0637591533f1d4198a72a33426c01f69bd2e15ceee547866f65e26b7ad"
    "s047t5g.exe"              = "fcc2765305bcd213b7558025b2039df2265c3e0b6401e4833123c461df2de51a"
    "system"                   = "7add554a98d3a99b319f2127688356c1283ed073a084805f14e33b4f6a6126fd"
    "u.bat"                    = "9276594e73cda1c69b7d265b3f08dc8fa84bf2d6599086b9acc0bb3745146600"
    "uffhxpSy"                 = "4c2ea8193f4a5db63b897a2d3ce127cc5d89687f380b97a1d91e0c8db542e4f8"
    "update.exe"               = "a511be5164dc1122fb5a7daa3eef9467e43d8458425b15a640235796006590c9"
  }

 
  Network = @{
    SuspectDownloadIP = "95.179.213.0"
    ResolvedC2IP      = "61.4.102.97"
    AdditionalC2IPs   = @("59.110.7.32", "124.222.137.114")
  }
}

# ----------------------------
# Helpers
# ----------------------------
function Get-FileHashSafe {
  param(
    [Parameter(Mandatory)] [string]$Path,
    [ref]$ErrorLog
  )
  try {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
      $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash.ToLowerInvariant()
      return $hash
    }
  } catch {
    if ($ErrorLog) {
      $ErrorLog.Value += [ordered]@{
        Operation = "Get-FileHash"
        Path      = $Path
        Error     = $_.Exception.Message
        Category  = $_.CategoryInfo.Category.ToString()
      }
    }
  }
  return $null
}

function Get-FileMeta {
  param([Parameter(Mandatory)] [string]$Path)
  try {
    $item = Get-Item -LiteralPath $Path -Force
    return [ordered]@{
      Path        = $item.FullName
      Exists      = $true
      Length      = if ($item.PSIsContainer) { $null } else { $item.Length }
      Attributes  = $item.Attributes.ToString()
      CreatedUtc  = $item.CreationTimeUtc.ToString("o")
      ModifiedUtc = $item.LastWriteTimeUtc.ToString("o")
    }
  } catch {
    return [ordered]@{ Path=$Path; Exists=$false }
  }
}

function Read-BytesAtOffset {
  param(
    [Parameter(Mandatory)] [string]$Path,
    [Parameter(Mandatory)] [int]$Offset,
    [Parameter(Mandatory)] [int]$Count
  )
  try {
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
      [void]$fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
      $buf = New-Object byte[] $Count
      $read = $fs.Read($buf, 0, $Count)
      if ($read -lt $Count) { $buf = $buf[0..($read-1)] }
      return $buf
    } finally {
      $fs.Dispose()
    }
  } catch {
    return $null
  }
}

function Invoke-RC4 {
  param(
    [Parameter(Mandatory)] [byte[]]$Data,
    [Parameter(Mandatory)] [byte[]]$Key
  )
  # KSA
  $S = 0..255
  $j = 0
  for ($i=0; $i -lt 256; $i++) {
    $j = ($j + $S[$i] + $Key[$i % $Key.Length]) % 256
    $tmp = $S[$i]; $S[$i] = $S[$j]; $S[$j] = $tmp
  }

  # PRGA
  $i = 0; $j = 0
  $out = New-Object byte[] $Data.Length
  for ($k=0; $k -lt $Data.Length; $k++) {
    $i = ($i + 1) % 256
    $j = ($j + $S[$i]) % 256
    $tmp = $S[$i]; $S[$i] = $S[$j]; $S[$j] = $tmp
    $t = ($S[$i] + $S[$j]) % 256
    $Kbyte = $S[$t]
    $out[$k] = $Data[$k] -bxor $Kbyte
  }
  return $out
}

function Find-RegistryRunIoC {
  param(
    [string[]]$Needles,
    [switch]$ScanAllUserHives
  )

  # System-wide keys (HKLM)
  $runPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
  )

  # Add current user keys (HKCU)
  $runPaths += @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
  )

  # If scanning all user hives, enumerate loaded hives in HKU:
  if ($ScanAllUserHives) {
    try {
      # Get all loaded user hives from HKEY_USERS (HKU:\)
      $loadedHives = Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^S-1-5-21-[\d\-]+$' }  # Match user SIDs only

      foreach ($hive in $loadedHives) {
        $sid = $hive.PSChildName
        $runPaths += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
        $runPaths += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
      }
    } catch {}
  }

  $hits = @()
  foreach ($rp in $runPaths) {
    $results.Findings.Notes += "Registry Key Included in Scan: $rp"
    try {
      if (Test-Path $rp) {
        $props = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
        if (-not $props) { continue }

        # Extract user/hive info from path
        $hiveInfo = if ($rp -match 'HKEY_USERS\\(S-1-5-21-[\d\-]+)') {
          "HKU:\$($matches[1])"
        } elseif ($rp -match 'HKCU') {
          "HKCU (Current User)"
        } else {
          "HKLM (System-wide)"
        }

        foreach ($p in $props.PSObject.Properties) {
          if ($p.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }
          $val = [string]$p.Value
          foreach ($n in $Needles) {
            if ($val -and $val.ToLower().Contains($n.ToLower())) {
              $hits += [ordered]@{
                HivePath = $rp
                HiveInfo = $hiveInfo
                Name     = $p.Name
                Value    = $val
                Match    = $n
              }
              break
            }
          }
        }
      }
    } catch {}
  }
  return $hits
}

function Find-ServiceIoC {
  param([string[]]$Needles)

  $hits = @()
  try {
    $svcs = Get-CimInstance Win32_Service
    foreach ($s in $svcs) {
      $path = [string]$s.PathName
      if (-not $path) { continue }
      foreach ($n in $Needles) {
        if ($path.ToLower().Contains($n.ToLower())) {
          $hits += [ordered]@{
            Name       = $s.Name
            DisplayName= $s.DisplayName
            State      = $s.State
            StartMode  = $s.StartMode
            PathName   = $s.PathName
            Match      = $n
          }
          break
        }
      }
    }
  } catch {}
  return $hits
}

function Find-ProcessCmdlineIoC {
  param([string[]]$Needles)

  $hits = @()
  try {
    $procs = Get-CimInstance Win32_Process
    foreach ($p in $procs) {
      $cl = [string]$p.CommandLine
      if (-not $cl) { continue }
      foreach ($n in $Needles) {
        if ($cl.ToLower().Contains($n.ToLower())) {
          $hits += [ordered]@{
            Name        = $p.Name
            ProcessId   = $p.ProcessId
            CommandLine = $cl
            Match       = $n
          }
          break
        }
      }
    }
  } catch {}
  return $hits
}

function Search-FileByName {
  param(
    [Parameter(Mandatory)] [string[]]$FileNames,
    [Parameter(Mandatory)] [string[]]$Roots
  )

  $scanIndex = 0
  $scanProgress = 0
  $indIndex = 0
  $indProgress = 0

  $found = @()
  foreach ($root in $Roots) {
    Write-Progress -Id 0 -Activity "Searching for files" -Status "Progress:" -PercentComplete $scanProgress
    if (-not (Test-Path -LiteralPath $root)) { continue }
    foreach ($fn in $FileNames) {
      Write-Progress -Id 1 -Activity "Searching in Directory $root" -Status "Progress:" -PercentComplete $indProgress
      try {
        $fileMatches = Get-ChildItem -LiteralPath $root -Recurse -Force -File -Filter $fn -ErrorAction SilentlyContinue
        foreach ($m in $fileMatches) { $found += $m.FullName }
      } catch {}
      $indProgress = ($indIndex / $FileNames.Count) * 100
      $indIndex = $indIndex + 1
    }  
    $indIndex = 0
    $scanProgress = ($scanIndex / $Roots.Count) * 100
    $scanIndex = $scanIndex + 1
  }  
  return ($found | Sort-Object -Unique)
}

function Test-ContainsAnyString {
  param(
    [Parameter(Mandatory)] [string]$Path,
    [Parameter(Mandatory)] [string[]]$Needles
  )
  try {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $text  = [System.Text.Encoding]::ASCII.GetString($bytes)
    foreach ($n in $Needles) {
      if ($text -match [regex]::Escape($n)) { return $true }
    }
  } catch {}
  return $false
}

function Test-MutexExists {
  param([Parameter(Mandatory)] [string]$MutexName)
  try {
    # Try to open existing mutex without creating it
    $mutex = [System.Threading.Mutex]::OpenExisting($MutexName)
    if ($mutex) {
      $mutex.Dispose()
      return $true
    }
  } catch [System.Threading.WaitHandleCannotBeOpenedException] {
    # Mutex doesn't exist
    return $false
  } catch {
    # Other errors (access denied, etc.) - assume it might exist
    return $null
  }
  return $false
}

# ----------------------------
# Collection
# ----------------------------
$results = [ordered]@{
  ComputerName  = $env:COMPUTERNAME
  UserName      = $currentUser
  StartTimeUtc  = $startTime.ToUniversalTime().ToString("o")
  FinishTimeUtc = $null  # Will be set at end
  Duration      = $null  # Will be set at end
  RunAsAdmin    = $isAdmin
  IoCContext    = $IoC
  Findings     = [ordered]@{
    FileSystem  = @()
    HashMatches = @()
    ConfigHints = @()
    Persistence = [ordered]@{
      Services = @()
      RunKeys  = @()
    }
    Processes   = @()
    Mutex       = @()
    Notes       = @()
  }
  ScanErrors   = @()
}

# ----------------------------
# 1) Targeted directory checks
# ----------------------------
if (-not $isAdmin) {
  $results.Findings.Notes += "Script was NOT run with Administrator privileges - results may be incomplete (missing service info, HKLM registry, system processes, protected files)."
}

# Detect if running as system/service account
$isSystemAccount = $currentUser -in @('SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE')

# Check current user's Bluetooth folder (skip if running as system account)
if (-not $isSystemAccount) {
  $bluDirMeta = Get-FileMeta -Path $IoC.BluetoothDir
  $results.Findings.FileSystem += [ordered]@{ Type="Directory"; Name="$currentUser\AppData\Bluetooth"; Meta=$bluDirMeta }

  if ($bluDirMeta.Exists) {
    foreach ($f in $IoC.BluetoothFiles) {
      $p = Join-Path $IoC.BluetoothDir $f
      $meta = Get-FileMeta -Path $p
      $hash = if ($meta.Exists -and -not (Get-Item $p).PSIsContainer) { Get-FileHashSafe -Path $p -ErrorLog ([ref]$results.ScanErrors) } else { $null }
      $results.Findings.FileSystem += [ordered]@{ Type="File"; Name=$f; Meta=$meta; Sha256=$hash; Profile=$currentUser }

      if ($hash -and $IoC.Hashes.ContainsKey($f) -and ($hash -eq $IoC.Hashes[$f])) {
        $results.Findings.HashMatches += [ordered]@{ Path=$p; FileName=$f; Sha256=$hash; Match="Rapid7-published hash"; Profile=$currentUser }
      }
    }
  }
} else {
  $results.Findings.Notes += "Running as system account ($currentUser) - skipping current user profile, will scan all user profiles instead."
}

# If running as admin, check all user profiles for Bluetooth IOCs
if ($isAdmin) {
  $results.Findings.Notes += "Running as Administrator - scanning all user profiles and registry hives for IOCs."

  try {
    # Get all non-special user profiles from WMI
    $userProfiles = Get-CimInstance -ClassName Win32_UserProfile -Filter "Special=False" -ErrorAction SilentlyContinue |
      Select-Object LocalPath, @{Name='UserName';Expression={Split-Path $_.LocalPath -Leaf}}

    # Filter out current user if not running as system account
    if (-not $isSystemAccount) {
      $userProfiles = $userProfiles | Where-Object { $_.UserName -ne $currentUser }
    }

    foreach ($userProf in $userProfiles) {
      if (-not $userProf.LocalPath) { continue }

      $userBluetoothDir = Join-Path $userProf.LocalPath "AppData\Roaming\Bluetooth"
      $userBluDirMeta = Get-FileMeta -Path $userBluetoothDir
      $results.Findings.FileSystem += [ordered]@{ Type="Directory"; Name="$($userProf.UserName)\AppData\Bluetooth"; Meta=$userBluDirMeta }

      if ($userBluDirMeta.Exists) {
        foreach ($f in $IoC.BluetoothFiles) {
          $p = Join-Path $userBluetoothDir $f
          $meta = Get-FileMeta -Path $p
          $hash = if ($meta.Exists -and -not (Get-Item $p).PSIsContainer) { Get-FileHashSafe -Path $p -ErrorLog ([ref]$results.ScanErrors) } else { $null }
          $results.Findings.FileSystem += [ordered]@{ Type="File"; Name=$f; Meta=$meta; Sha256=$hash; Profile=$userProf.UserName }

          if ($hash -and $IoC.Hashes.ContainsKey($f) -and ($hash -eq $IoC.Hashes[$f])) {
            $results.Findings.HashMatches += [ordered]@{ Path=$p; FileName=$f; Sha256=$hash; Match="Rapid7-published hash"; Profile=$userProf.UserName }
          }
        }
      }
    }
  } catch {
    $results.Findings.Notes += "Error enumerating user profiles: $($_.Exception.Message)"
  }
}

$usoMeta = Get-FileMeta -Path $IoC.USOSharedDir
$results.Findings.FileSystem += [ordered]@{ Type="Directory"; Name="C:\ProgramData\USOShared"; Meta=$usoMeta }

if ($usoMeta.Exists) {
  foreach ($f in $IoC.USOSharedFiles) {
    $p = Join-Path $IoC.USOSharedDir $f
    $meta = Get-FileMeta -Path $p
    $hash = if ($meta.Exists -and -not (Get-Item $p).PSIsContainer) { Get-FileHashSafe -Path $p -ErrorLog ([ref]$results.ScanErrors) } else { $null }
    $results.Findings.FileSystem += [ordered]@{ Type="File"; Name=$f; Meta=$meta; Sha256=$hash }

    # Check hash against IOC list
    if ($hash -and $IoC.Hashes.ContainsKey($f) -and ($hash -eq $IoC.Hashes[$f])) {
      $results.Findings.HashMatches += [ordered]@{ Path=$p; FileName=$f; Sha256=$hash; Match="Rapid7-published hash" }
    }
  }

  # conf.c string hints
  $confPath = Join-Path $IoC.USOSharedDir "conf.c"
  if (Test-Path -LiteralPath $confPath -PathType Leaf) {
    $hasWiresguard = Test-ContainsAnyString -Path $confPath -Needles @("api.wiresguard.com","update/v1","api/FileUpload/submit","CRAZY")
    if ($hasWiresguard) {
      $results.Findings.ConfigHints += [ordered]@{
        Artifact = $confPath
        Hint     = "conf.c contains strings consistent with Rapid7-described stage (wiresguard/Cobalt Strike config markers)"
      }
    }
  }
}

# ----------------------------
# 2) Optional: decrypt BluetoothService config blob per Rapid7 offsets/key
# ----------------------------
if ($IncludeConfigDecrypt) {
  $bsPath = Join-Path $IoC.BluetoothDir "BluetoothService"
  if (Test-Path -LiteralPath $bsPath -PathType Leaf) {
    $blob = Read-BytesAtOffset -Path $bsPath -Offset $IoC.Config.Offset -Count $IoC.Config.Size
    if ($blob -and $blob.Length -gt 0) {
      $keyBytes = [System.Text.Encoding]::ASCII.GetBytes($IoC.Config.RC4Key)
      $dec = Invoke-RC4 -Data $blob -Key $keyBytes
      $decAscii = [System.Text.Encoding]::ASCII.GetString($dec)

      $hasC2 = ($decAscii -match "api\.skycloudcenter\.com") -or ($decAscii -match [regex]::Escape($IoC.C2PathHint))
      if ($hasC2) {
        $results.Findings.ConfigHints += [ordered]@{
          Artifact   = $bsPath
          Hint       = "Decrypted config blob contains Rapid7-described C2 host/path pattern"
          Preview    = ($decAscii.Substring(0, [Math]::Min(300, $decAscii.Length)) -replace "`0","")
          OffsetHex  = ("0x{0:X}" -f $IoC.Config.Offset)
          SizeHex    = ("0x{0:X}" -f $IoC.Config.Size)
        }
      } else {
        $results.Findings.Notes += "BluetoothService config blob decrypted but did not match expected C2 strings (could be variant, corrupted read, or different layout)."
      }
    } else {
      $results.Findings.Notes += "Unable to read config blob from BluetoothService at the documented offset/size."
    }
  }
}

# ----------------------------
# 3) Persistence checks (services + Run keys)
# ----------------------------
$needles = @(
  "\Bluetooth\BluetoothService",
  "\Bluetooth\BluetoothService.exe",
  "BluetoothService.exe -i",
  "BluetoothService.exe -k",
  "BluetoothService -i",
  "BluetoothService -k"
)

$results.Findings.Persistence.Services = Find-ServiceIoC -Needles $needles
# Scan all user hives if running as admin
$results.Findings.Persistence.RunKeys  = Find-RegistryRunIoC -Needles $needles -ScanAllUserHives:$isAdmin

# ----------------------------
# 4) Process command-line checks
# ----------------------------
$procNeedles = $needles + @(
  "\USOShared\conf.c",
  "\USOShared\libtcc.dll",
  "\USOShared\svchost.exe",
  "svchost.exe -nostdlib -run",
  "api.skycloudcenter.com",
  "api.wiresguard.com",
  "59.110.7.32",
  "124.222.137.114",
  "95.179.213.0",
  "61.4.102.97"
)
$results.Findings.Processes = Find-ProcessCmdlineIoC -Needles $procNeedles

# ----------------------------
# 5) Mutex detection
# ----------------------------
$mutexExists = Test-MutexExists -MutexName $IoC.MutexName
if ($mutexExists -eq $true) {
  $results.Findings.Mutex += [ordered]@{
    Name   = $IoC.MutexName
    Status = "EXISTS"
    Note   = "Mutex is currently held by a running process (strong IOC indicator)"
  }
} elseif ($null -eq $mutexExists) {
  $results.Findings.Mutex += [ordered]@{
    Name   = $IoC.MutexName
    Status = "UNKNOWN"
    Note   = "Unable to check mutex (access denied or other error)"
  }
}

# ----------------------------
# 6) DeepScan (optional): search common roots for the IoC filenames
# ----------------------------
if ($DeepScan) {
  $roots = @(
    $env:APPDATA,
    $env:LOCALAPPDATA,
    $env:TEMP,
    (Join-Path $env:USERPROFILE "Downloads"),
    $env:ProgramData,
    "C:\Users"
  ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

  # Generate file list dynamically from hash table keys (all known IOC filenames)
  Write-Host "Scanning for files that match IoC filenames" -ForegroundColor Green
  $deepNames = $IoC.Hashes.Keys | Sort-Object
  $paths = Search-FileByName -FileNames $deepNames -Roots $roots
  Write-Host "Found $paths.Count files to scan" -ForegroundColor White

  $scanIndex = 0
  $scanProgress = 0
  
  foreach ($p in $paths) {
    Write-Progress -Activity "Scanning Files" -Status "Progress:" -PercentComplete $scanProgress
    $meta = Get-FileMeta -Path $p
    $hash = if ($meta.Exists) { Get-FileHashSafe -Path $p -ErrorLog ([ref]$results.ScanErrors) } else { $null }

    $matchLabel = $null
    $leaf = Split-Path $p -Leaf
    if ($leaf -and $IoC.Hashes.ContainsKey($leaf) -and $hash -eq $IoC.Hashes[$leaf]) {
      $matchLabel = "Rapid7-published hash"
      $results.Findings.HashMatches += [ordered]@{ Path=$p; FileName=$leaf; Sha256=$hash; Match=$matchLabel }
    }

    $results.Findings.FileSystem += [ordered]@{ Type="DeepScanHit"; Name=$leaf; Meta=$meta; Sha256=$hash; Match=$matchLabel }

    #progress bar increment
    $scanIndex = $scanIndex+1
    $scanProgress = ($scanIndex / $paths.Count) * 100
  }
}

# ----------------------------
# Output
# ----------------------------
# Capture finish time and calculate duration
$finishTime = Get-Date
$results.FinishTimeUtc = $finishTime.ToUniversalTime().ToString("o")
$duration = $finishTime - $startTime
$results.Duration = "{0:hh\:mm\:ss\.fff}" -f $duration

# Provide a simple "signal" summary
$signals = 0
if (($results.Findings.HashMatches | Measure-Object).Count -gt 0) { $signals++ }
if (($results.Findings.ConfigHints  | Measure-Object).Count -gt 0) { $signals++ }
if (($results.Findings.Persistence.Services | Measure-Object).Count -gt 0) { $signals++ }
if (($results.Findings.Persistence.RunKeys  | Measure-Object).Count -gt 0) { $signals++ }
if (($results.Findings.Processes | Measure-Object).Count -gt 0) { $signals++ }
if (($results.Findings.Mutex | Measure-Object).Count -gt 0) { $signals++ }

Write-Host "=== Chrysalis / Notepad++ Update IoC Hunt (Rapid7-based) ==="
Write-Host ("Start Time  : {0}" -f $startTime.ToString("yyyy-MM-dd HH:mm:ss"))
Write-Host ("Finish Time : {0}" -f $finishTime.ToString("yyyy-MM-dd HH:mm:ss"))
Write-Host ("Duration    : {0}" -f $results.Duration)
Write-Host ("Run as Admin: {0}" -f $(if ($isAdmin) { "YES" } else { "NO (results may be incomplete)" }))
Write-Host ("Signals: {0} (hash/config/persistence/process/mutex hits)" -f $signals)
Write-Host ("HashMatches : {0}" -f (($results.Findings.HashMatches | Measure-Object).Count))
Write-Host ("ConfigHints : {0}" -f (($results.Findings.ConfigHints  | Measure-Object).Count))
Write-Host ("SvcHits     : {0}" -f (($results.Findings.Persistence.Services | Measure-Object).Count))
Write-Host ("RunKeyHits  : {0}" -f (($results.Findings.Persistence.RunKeys  | Measure-Object).Count))
Write-Host ("ProcHits    : {0}" -f (($results.Findings.Processes | Measure-Object).Count))
Write-Host ("MutexHits   : {0}" -f (($results.Findings.Mutex | Measure-Object).Count))
Write-Host ("ScanErrors  : {0}" -f (($results.ScanErrors | Measure-Object).Count))
Write-Host ""

if ($OutputPath) {
  try {
    $json = $results | ConvertTo-Json -Depth 8
    $dir = Split-Path $OutputPath -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json | Out-File -FilePath $OutputPath -Encoding UTF8
    Write-Host "Wrote results to: $OutputPath"

    # Write errors to separate file if any occurred
    if (($results.ScanErrors | Measure-Object).Count -gt 0) {
      $errorPath = $OutputPath -replace '\.(json|txt)$', '_errors.json'
      $errorJson = $results.ScanErrors | ConvertTo-Json -Depth 4
      $errorJson | Out-File -FilePath $errorPath -Encoding UTF8
      Write-Host "Wrote scan errors to: $errorPath"
    }
  } catch {
    Write-Warning "Failed to write output to $OutputPath"
  }
}

if ($signals -gt 0) {
    Write-Host "Indicator of Compromise Found!!" -BackgroundColor Red -ForegroundColor Black
}

# Always emit objects for pipeline use
[pscustomobject]$results