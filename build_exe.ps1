# Build CYBERNEX standalone folder + optional installer
# Run from project root:  .\build_exe.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$py = "$root\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "Run SETUP_CYBERNEX.ps1 first (no .venv found)." }

Write-Host "Installing PyInstaller..." -ForegroundColor Cyan
& $py -m pip install --quiet --upgrade pyinstaller

Write-Host "Building app folder (dist\CYBERNEX)..." -ForegroundColor Cyan
& $py -m PyInstaller --noconfirm --clean --windowed --name CYBERNEX --icon "assets\logo.ico" --add-data "assets;assets" main.py

# Compile installer if Inno Setup is available
$iscc = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($iscc) {
    Write-Host "Compiling installer..." -ForegroundColor Cyan
    & $iscc "$root\installer\CYBERNEX.iss"
    Write-Host "Installer: $root\installer_output\CYBERNEX_Setup_1.0.0.exe" -ForegroundColor Green
} else {
    Write-Host "Inno Setup not found. Install it (winget install JRSoftware.InnoSetup) then rerun." -ForegroundColor Yellow
    Write-Host "App folder ready: $root\dist\CYBERNEX\CYBERNEX.exe" -ForegroundColor Green
}
