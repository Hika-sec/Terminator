# Terminator - build script for all variants
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1 [-Variant <name>]
#
# Variants: STProcessMonitorDriver | libwasys | MonProcessControl | DCRCVDrv | Alinubx | wsftprm | viragt64 | GoFly64 | eb | PoisonX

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
    & g++ $variants[$name] "-o" $target @flags
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[-] Build failed for $name" -ForegroundColor Red
        exit $LASTEXITCODE
    }

    $size = (Get-Item $target).Length
    Write-Host "[+] $target ($([math]::Round($size / 1KB, 1)) KB)" -ForegroundColor Green
}

Write-Host "[*] Done." -ForegroundColor Cyan
