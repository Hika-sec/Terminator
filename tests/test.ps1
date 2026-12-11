# Terminator test harness
# Usage (admin):
#   .\tests\test.ps1                          # all variants
#   .\tests\test.ps1 -Variant CcProtect,ardrv # specific variants
#   .\tests\test.ps1 -Ppl                     # PPL mode (victim: msmpeng.exe if available)
# Victim: tests\victim.exe (PPL mode: msmpeng.exe). Snapshot your VM first!
param(
    [string[]]$Variant,
    [switch]$Ppl,
    [switch]$Danger   # include BSOD-risk variants (default run excludes them)
)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$driverDir = "$root\driver"
$distDir = "$root\dist"
$sc = "sc.exe"

# DOS device each variant's driver is expected to create (used to wait for it
# before launching the killer; drivers often create the device lazily).
$devices = @{
    "CcProtect"            = "CcProtect"
    "EnPortv"              = "EnPortv"
    "GGProtect64"          = "GGProtect64"
    "GameDriverX64"        = "HtAntiCheatDriver"
    "NSecKrnl"             = "NSecKrnl"
    "PCTcore64"            = "PCTCoreDriver"
    "ProcessCtr"           = "ProcessCtr"
    "ZYArKit"              = "ZyArk"
    "BootRepair"           = "BootRepair"
    "ardrv"                = "ardrv"
    "Truesight"            = "TrueSight"
    "Ollama"               = "Ollama"
    "BurntCigar"           = "KApcHelperLink1"
    "abyssworker"          = "fqg0Et4KlNt4t4s1JT"
    "dkrtk"                = "keHeperDriverLink"
    "pxscan"               = "pxscan"
    "BdApiUtil"            = "BdApiUtil"
    "HwOs2Ec"              = "HwOs2EcX64"
    "xkpsm"                = "xkpsm"
    "kgameprotect"         = "kgameprotect"
    "ccekrnl"              = "CCEKrnl"
    "DsArk64"              = "DsArk"
    "SysDiag"              = "SysDiag::IOKit"
    "AToolsKrnl64"         = "Global\AToolsKrnl"
    "RCFlCtrl"             = "RCFlCtrl"
    "ADRMDRVSYS"           = "ADRMDRVSYS"
    "wsftprm"              = "Warsaw_PM"
    "ktapi"                = "ktapi"
    "poortry"              = "KApcHelper1"
    "rspot"                = "rs_rspot"
    "Alinubx"              = "Alinubx"
    "DCRCVDrv"             = "DCRCVDRV_U"
    "eb"                   = "eb"
    "GoFly64"              = "GoFly"
    "MonProcessControl"    = "MonProcessControl"
    "PoisonX"              = "{F8284233-48F4-4680-ADDD-F8284233}"
    "STProcessMonitorDriver" = "STProcessMonitorDriver"
    "viragt64"             = "viragtlt"
    "mbamchameleon"        = "mbamchameleon"
}

# name, driver file, service name, victim filter is always the victim exe name.
# byotc: needs genuine-image caller (manual test), marked.
$variants = [ordered]@{
    "CcProtect"     = @{ drv = "CcProtect.sys";      svc = "CcProtect";      byotc = $false }
    "EnPortv"       = @{ drv = "EnPortv.sys";        svc = "EnPortv";        byotc = $false }
    "GGProtect64"   = @{ drv = "GGProtect64.sys";    svc = "GGProtect64";    byotc = $false }
    "GameDriverX64" = @{ drv = "GameDriverX64.sys";  svc = "HtAntiCheatDriver"; byotc = $false }
    "NSecKrnl"      = @{ drv = "NSecKrnl.sys";       svc = "NSecKrnl";       byotc = $false }
    "PCTcore64"     = @{ drv = "PCTcore64.sys";      svc = "PCTcore64";      byotc = $false }
    "ProcessCtr"    = @{ drv = "ProcessCtr.sys";     svc = "ProcessCtr";     byotc = $false }
    "ZYArKit"       = @{ drv = "ZYArKit.sys";        svc = "ZYArKit";        byotc = $false }
    "BootRepair"    = @{ drv = "bootrepair.sys";     svc = "BootRepair";     byotc = $false }
    "ardrv"         = @{ drv = "ardrv.sys";          svc = "ardrv";          byotc = $false }
    "Truesight"     = @{ drv = "truesight.sys";      svc = "TrueSight";      byotc = $false }
    "Ollama"        = @{ drv = "ollama.sys";         svc = "Ollama";         byotc = $false }
    "BurntCigar"    = @{ drv = "mJj0ge.sys";         svc = "BurntCigar";     byotc = $false }
    "abyssworker"   = @{ drv = "isodrivep64.sys";    svc = "abyssworker";    byotc = $false }
    "dkrtk"         = @{ drv = "dkrTK.sys";          svc = "dkrtk";          byotc = $false }
    "pxscan"        = @{ drv = "pxscan.sys";         svc = "pxscan";         byotc = $false; waitsec = 15 }
    "BdApiUtil"     = @{ drv = "BdApiUtil.sys";      svc = "BdApiUtil";      byotc = $false }
    "HwOs2Ec"       = @{ drv = "HwOs2Ec10x64.sys";   svc = "HwOs2Ec";        byotc = $false }
    "xkpsm"         = @{ drv = "xkpsm.sys";          svc = "xkpsm";          byotc = $false }
    "kgameprotect"  = @{ drv = "kgameprotect.sys";   svc = "kgameprotect";   byotc = $false }
    "ccekrnl"       = @{ drv = "CCEKrnl.sys";        svc = "CCEKrnl";        byotc = $false }
    "DsArk64"       = @{ drv = "DsArk64.sys";        svc = "DsArk64";        byotc = $true }
    "SysDiag"       = @{ drv = "sysdiag.sys";        svc = "SysDiag";        byotc = $true }
    "AToolsKrnl64"  = @{ drv = "AToolsKrnl64.sys";   svc = "AToolsKrnl64";   byotc = $true }
    "RCFlCtrl"      = @{ drv = "RCFlCtrl.sys";       svc = "RCFlCtrl";       byotc = $false }
    "ADRMDRVSYS"    = @{ drv = "ADRMDRVSYS.sys";     svc = "Warsaw_PM";      byotc = $false }
    "fortimon3"     = @{ drv = "fortimon3.sys";      svc = "fortimon3";      byotc = $false }
    "probmon"       = @{ drv = "probmon.sys";        svc = "probmon";        byotc = $false; minifilter = "probmon"; altitude = "145610" }
    "kvcore"        = @{ drv = "kvcore.sys";         svc = "kvcore";         byotc = $false }
    "usafe"         = @{ drv = "usafe.sys";          svc = "usafe";          byotc = $false }
    "NeacSafe64"    = @{ drv = "NeacSafe64.sys";     svc = "NeacSafe64";     byotc = $false }
    "360Box64"      = @{ drv = "360FsFlt_win10.sys"; svc = "360FsFlt";       byotc = $true }
    "mbamchameleon" = @{ drv = "mbamchameleon.sys";  svc = "mbamchameleon";  byotc = $true }
    "xhunter1"      = @{ drv = "xhunter1.sys";       svc = "xhunter";        byotc = $false }
    "xhunter2"      = @{ drv = "xhunter2.sys";       svc = "xhunter2";       byotc = $false }
    "KfeCo10X64"    = @{ drv = "KfeCo10X64.sys";     svc = "KfeCo10X64";     byotc = $false; comservice = $true }
    "KfeCo11X64"    = @{ drv = "KfeCo11X64.sys";     svc = "KfeCo11X64";     byotc = $false; comservice = $true }
    "ktapi"         = @{ drv = "ktapi.sys";          svc = "ktapi";          byotc = $false }
    "throttlestop"  = @{ drv = "throttlestop.sys";   svc = "TRIXX";          byotc = $false; svcasarg = $true }
    "poortry"       = @{ drv = "4.sys";              svc = "poortry";        byotc = $false }
    "rspot"         = @{ drv = "rspot.sys";          svc = "rspot";          byotc = $false }
    # pre-existing project variants
    "Alinubx"       = @{ drv = "Alinubx.sys";        svc = "Alinubx";        byotc = $false }
    "DCRCVDrv"      = @{ drv = "DCRCVDrv.sys";       svc = "DCRCVDrv";       byotc = $false }
    "eb"            = @{ drv = "eb.sys";             svc = "eb";             byotc = $false }
    "GoFly64"       = @{ drv = "GoFly64.sys";        svc = "GoFly64";        byotc = $false }
    "ilbwasys"      = @{ drv = "ilbwasys.sys";       svc = "ilbwasys";       byotc = $false; exeName = "terminator_libwasys.exe" }
    "MonProcessControl" = @{ drv = "MonProcessControl.sys"; svc = "MonProcessControl"; byotc = $false }
    "PoisonX"       = @{ drv = "PoisonX.sys";        svc = "PoisonX";        byotc = $false }
    "STProcessMonitorDriver" = @{ drv = "ProcessMonitorDriver.sys"; svc = "STProcessMonitorDriver"; byotc = $false }
    "viragt64"      = @{ drv = "viragt64.sys";       svc = "viragt64";       byotc = $false }
    "wsftprm"       = @{ drv = "wsftprm.sys";        svc = "wsftprm";        byotc = $false }
}

function Get-VictimName {
    if ($Ppl) {
        $mp = Get-Process msmpeng -ErrorAction SilentlyContinue
        if ($mp) { return "msmpeng.exe" }
        Write-Host "  [!] msmpeng.exe not running - PPL mode falls back to victim.exe"
    }
    return "victim.exe"
}

$results = @()
# Dangerous variants (BSOD risk): excluded from default run, test with -Variant or -Danger
$bsodRisk = @('abyssworker', 'BurntCigar', 'dkrtk', 'ktapi', 'throttlestop', 'GGProtect64', 'viragt64')
if ($Variant) { $names = $Variant }
elseif ($Danger) { $names = @($variants.Keys | Where-Object { $_ -notin $bsodRisk }) + $bsodRisk }
else { $names = @($variants.Keys | Where-Object { $_ -notin $bsodRisk }) }

foreach ($name in $names) {
    if ($name -notin $variants.Keys) { Write-Host "[-] unknown variant: $name"; continue }
    $v = $variants[$name]
    $drvPath = Join-Path $driverDir $v.drv
    $exeName = if ($v.exeName) { $v.exeName } else { "terminator_" + $name + ".exe" }
    $exe = Join-Path $distDir $exeName
    $victim = Get-VictimName

    Write-Host ""
    Write-Host "=== $name ===" -ForegroundColor Cyan

    if (-not (Test-Path $drvPath)) { Write-Host "  [-] driver missing: $drvPath"; $results += [pscustomobject]@{ Variant=$name; Result="NO-DRIVER" }; continue }
    if (-not (Test-Path $exe))    { Write-Host "  [-] exe missing: $exe (build first)"; $results += [pscustomobject]@{ Variant=$name; Result="NO-EXE" }; continue }

    if ($v.comservice) {
        # KfeCo: argument is a SERVICE name, not a process name.
        $testSvc = "TestSvc_$name"
        & $sc create $testSvc binPath= "C:\Windows\System32\svchost.exe -k netsvcs" start= demand 2>$null | Out-Null
        & $sc start $testSvc 2>$null | Out-Null
        Start-Process -FilePath $exe -ArgumentList "-proc $testSvc" -PassThru | Out-Null
        Start-Sleep -Seconds 8
        $st = (& $sc query $testSvc | Select-String "STATE").ToString()
        $dead = $st -match "STOPPED"
        & $sc stop $testSvc 2>$null | Out-Null
        & $sc delete $testSvc 2>$null | Out-Null
        $res = if ($dead) { "PASS" } else { "FAIL" }
        Write-Host "  [$res] service $testSvc $st"
        $results += [pscustomobject]@{ Variant=$name; Result=$res }
        continue
    }

    # minifilter registry (probmon)
    if ($v.minifilter) {
        $ik = "HKLM:\SYSTEM\CurrentControlSet\Services\$($v.minifilter)\Instances"
        New-Item -Path $ik -Force | Out-Null
        New-Item -Path "$ik\$($v.minifilter) Instance" -Force | Out-Null
        Set-ItemProperty -Path "$ik\$($v.minifilter) Instance" -Name Altitude -Value $v.altitude -Type String
        Set-ItemProperty -Path $ik -Name DefaultInstance -Value "$($v.minifilter) Instance" -Type String
    }

    & $sc delete $v.svc 2>$null | Out-Null
    $crErr = (& $sc create $v.svc type= kernel start= demand binPath= "`"$drvPath`"" 2>&1 | Out-String)
    $stErr = (& $sc start $v.svc 2>&1 | Out-String)
    Start-Sleep -Seconds 1
    $q = & $sc query $v.svc 2>$null | Select-String "STATE"
    if ($q -notmatch "RUNNING") {
        Write-Host "  [-] driver service not RUNNING: $q"
        if ($stErr) { ($stErr -split "`n" | Where-Object { $_ }) | ForEach-Object { Write-Host "  | sc: $_" } }
        & $sc delete $v.svc 2>$null | Out-Null
        $results += [pscustomobject]@{ Variant=$name; Result="DRV-FAIL" }
        continue
    }
    Write-Host "  [+] driver service RUNNING"

    # wait for the DOS device to appear (up to 12s): drivers create it lazily,
    # killer used to start before the device existed -> "Error: 2"
    $devName = $devices[$name]
    if ($devName -and (Test-Path "$root\tests\devprobe.exe")) {
        $devOk = $false
        for ($i = 0; $i -lt 24; $i++) {
            $ck = (& "$root\tests\devprobe.exe" -check $devName 2>&1 | Out-String)
            if ($ck -notmatch "err 2") { $devOk = $true; break }
            Start-Sleep -Milliseconds 500
        }
        if ($devOk) { Write-Host "  [+] device \\.\$devName is openable" }
        else        { Write-Host "  [-] device \\.\$devName not openable after 12s" }
    }

    # xhunter2 needs wbmf_module.dll next to exe
    if ($name -eq "xhunter2" -and (Test-Path "$driverDir\wbmf_module.dll")) {
        Copy-Item "$driverDir\wbmf_module.dll" "$distDir\wbmf_module.dll" -Force
    }

    if ($victim -eq "msmpeng.exe") {
        $victimProc = Get-Process msmpeng -ErrorAction SilentlyContinue | Select-Object -First 1
    } else {
        $victimProc = Start-Process -FilePath "$root\tests\victim.exe" -PassThru
        Start-Sleep -Milliseconds 500
    }

    $arg = if ($v.svcasarg) { $v.svc } else { $victim }
    $logsDir = "$root\tests\logs"
    if (-not (Test-Path $logsDir)) { New-Item -Path $logsDir -ItemType Directory | Out-Null }
    $killer = Start-Process -FilePath $exe -ArgumentList "-proc $arg" -NoNewWindow `
        -RedirectStandardOutput "$logsDir\$name.out" -RedirectStandardError "$logsDir\$name.err" -PassThru

    $wait = if ($v.waitsec) { $v.waitsec } else { 6 }
    Start-Sleep -Seconds $wait

    $victimAlive = -not $victimProc.HasExited
    if (-not $killer.HasExited) { $killer.Kill(); $killer.WaitForExit(3000) | Out-Null }
    # let the killer's device handles be released before the driver stops
    Start-Sleep -Milliseconds 800

    $res = if ($victimAlive) { "FAIL" } else { "PASS" }
    if ($v.byotc -and $victimAlive) { $res = "BYOTC?" }
    Write-Host "  [$res] victim $victim $($victimProc.Id) alive=$victimAlive"
    $killerOut = (Get-Content "$logsDir\$name.out" -ErrorAction SilentlyContinue | Where-Object { $_ } | Select-Object -First 6)
    $killerOut | ForEach-Object { Write-Host "  | $_" }

    & $sc stop $v.svc 2>$null | Out-Null
    & $sc delete $v.svc 2>$null | Out-Null
    $results += [pscustomobject]@{ Variant=$name; Result=$res }
}

Write-Host ""
Write-Host "================ SUMMARY ================" -ForegroundColor Cyan
$results | Format-Table -AutoSize
$results | Export-Csv "$root\tests\results.csv" -NoTypeInformation
Write-Host "CSV: $root\tests\results.csv"
