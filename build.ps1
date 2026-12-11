# Terminator - build script for all variants
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1 [-Variant <name>]
#
# 51 variants (see README.md). One cpp per driver: src/terminator_<Variant>.cpp

param(
    [string]$Variant = ""
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$variants = @{
    "STProcessMonitorDriver" = "src\terminator_STProcessMonitorDriver.cpp"
    "libwasys"               = "src\Terminator_libwasys.cpp"
    "MonProcessControl"      = "src\terminator_MonProcessControl.cpp"
    "DCRCVDrv"               = "src\terminator_DCRCVDrv.cpp"
    "Alinubx"                = "src\terminator_Alinubx.cpp"
    "wsftprm"                = "src\terminator_wsftprm.cpp"
    "viragt64"               = "src\terminator_viragt64.cpp"
    "GoFly64"                = "src\terminator_GoFly64.cpp"
    "eb"                     = "src\terminator_eb.cpp"
    "PoisonX"                = "src\terminator_PoisonX.cpp"
    # --- LOLDrivers kill-PoC batch ---
    "CcProtect"              = "src\terminator_CcProtect.cpp"
    "EnPortv"                = "src\terminator_EnPortv.cpp"
    "GGProtect64"            = "src\terminator_GGProtect64.cpp"
    "GameDriverX64"          = "src\terminator_GameDriverX64.cpp"
    "NSecKrnl"               = "src\terminator_NSecKrnl.cpp"
    "PCTcore64"              = "src\terminator_PCTcore64.cpp"
    "ProcessCtr"             = "src\terminator_ProcessCtr.cpp"
    "ZYArKit"                = "src\terminator_ZYArKit.cpp"
    "BootRepair"             = "src\terminator_BootRepair.cpp"
    "ardrv"                  = "src\terminator_ardrv.cpp"
    "Truesight"              = "src\terminator_Truesight.cpp"
    "Ollama"                 = "src\terminator_Ollama.cpp"
    "BurntCigar"             = "src\terminator_BurntCigar.cpp"
    "abyssworker"            = "src\terminator_abyssworker.cpp"
    "dkrtk"                  = "src\terminator_dkrtk.cpp"
    "pxscan"                 = "src\terminator_pxscan.cpp"
    "SysDiag"                = "src\terminator_SysDiag.cpp"
    "AToolsKrnl64"           = "src\terminator_AToolsKrnl64.cpp"
    "RCFlCtrl"               = "src\terminator_RCFlCtrl.cpp"
    "ADRMDRVSYS"             = "src\terminator_ADRMDRVSYS.cpp"
    "BdApiUtil"              = "src\terminator_BdApiUtil.cpp"
    "HwOs2Ec"                = "src\terminator_HwOs2Ec.cpp"
    "xkpsm"                  = "src\terminator_xkpsm.cpp"
    "kgameprotect"           = "src\terminator_kgameprotect.cpp"
    "ccekrnl"                = "src\terminator_ccekrnl.cpp"
    "DsArk64"                = "src\terminator_DsArk64.cpp"
    "fortimon3"              = "src\terminator_fortimon3.cpp"
    "probmon"                = "src\terminator_probmon.cpp"
    "kvcore"                 = "src\terminator_kvcore.cpp"
    "usafe"                  = "src\terminator_usafe.cpp"
    "NeacSafe64"             = "src\terminator_NeacSafe64.cpp"
    "360Box64"               = "src\terminator_360Box64.cpp"
    "mbamchameleon"          = "src\terminator_mbamchameleon.cpp"
    "xhunter1"               = "src\terminator_xhunter1.cpp"
    "xhunter2"               = "src\terminator_xhunter2.cpp"
    "KfeCo10X64"             = "src\terminator_KfeCo10X64.cpp"
    "KfeCo11X64"             = "src\terminator_KfeCo11X64.cpp"
    "ktapi"                  = "src\terminator_ktapi.cpp"
    "throttlestop"           = "src\terminator_throttlestop.cpp"
    "poortry"                = "src\terminator_poortry.cpp"
    "rspot"                  = "src\terminator_rspot.cpp"
}

if ($Variant -and -not $variants.ContainsKey($Variant)) {
    Write-Host "[-] Unknown variant '$Variant'. Available: $($variants.Keys -join ', ')" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path "dist")) {
    New-Item -ItemType Directory -Force -Path "dist" | Out-Null
}

$gpp = Get-Command g++ -ErrorAction SilentlyContinue
if (-not $gpp) {
    Write-Host "[-] g++ not found. Install MinGW-w64 (GCC) and add it to PATH." -ForegroundColor Red
    exit 1
}
Write-Host "[*] Using $($gpp.Source)"

$flags = @(
    "-Oz", "-ffunction-sections", "-fdata-sections",
    "-static", "-static-libgcc", "-static-libstdc++",
    "-Wl,--gc-sections", "-W"
)

foreach ($name in $variants.Keys) {
    if ($Variant -and $name -ne $Variant) { continue }

    $target = "dist\terminator_$name.exe"
    Write-Host "[*] Building $name ..." -ForegroundColor Cyan
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & g++ $variants[$name] "-o" $target @flags 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($code -ne 0) {
        $out | ForEach-Object { Write-Host "    $_" }
        Write-Host "[-] Build failed for $name" -ForegroundColor Red
        exit $code
    }
    $out | Where-Object { "$_" -match "warning|error" } | ForEach-Object { Write-Host "    [!] $_" -ForegroundColor Yellow }

    $size = (Get-Item $target).Length
    Write-Host "[+] $target ($([math]::Round($size / 1KB, 1)) KB)" -ForegroundColor Green
}

Write-Host "[*] Done." -ForegroundColor Cyan
