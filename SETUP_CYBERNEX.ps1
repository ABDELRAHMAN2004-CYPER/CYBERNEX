# CYBERNEX Setup (Windows PowerShell)
# Recommended: Run PowerShell as Administrator (needed for Nmap/Npcap install).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Test-Nmap {
    if (Get-Command nmap -ErrorAction SilentlyContinue) { return $true }
    if (Test-Path "C:\Program Files (x86)\Nmap\nmap.exe") { return $true }
    return $false
}

Write-Host "=== CYBERNEX Setup ===" -ForegroundColor Cyan

# 1) Python
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    Write-Host "Python not found." -ForegroundColor Yellow
    Write-Host "Install Python 3.13+ from https://www.python.org/downloads/windows/ (check 'Add Python to PATH')." -ForegroundColor Yellow
    $ans = Read-Host "Open Python download page now? (Y/N)"
    if ($ans -match '^(y|Y)') { Start-Process "https://www.python.org/downloads/windows/" }
    exit 1
}
Write-Host "Python: $(& python --version)"

# 2) Nmap / Npcap
if (-not (Test-Nmap)) {
    $nmapInstaller = Get-ChildItem "$root\installers" -Filter "nmap*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($nmapInstaller) {
        Write-Host "Installing Nmap from $($nmapInstaller.Name) ..." -ForegroundColor Yellow
        Start-Process -FilePath $nmapInstaller.FullName -Wait
    } elseif ($winget) {
        Write-Host "Installing Nmap via winget (official package)..." -ForegroundColor Yellow
        try {
            winget install -e --id Insecure.Nmap --accept-source-agreements --accept-package-agreements
        } catch {
            Write-Host "winget install failed: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        # Download official Nmap installer (versioned URL). Update version if needed.
        $url = "https://nmap.org/dist/nmap-7.95-setup.exe"
        $dest = Join-Path $root "installers\nmap-7.95-setup.exe"
        Write-Host "Downloading Nmap installer from official nmap.org..." -ForegroundColor Yellow
        try {
            New-Item -ItemType Directory -Force -Path (Join-Path $root "installers") | Out-Null
            Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
            Write-Host "Running Nmap installer (choose Npcap when prompted)..." -ForegroundColor Yellow
            Start-Process -FilePath $dest -Wait
        } catch {
            Write-Host "Auto-download failed: $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Host "Download Nmap manually: https://nmap.org/download.html" -ForegroundColor Yellow
            Start-Process "https://nmap.org/download.html"
        }
    }
} else {
    Write-Host "Nmap: found"
}

# Refresh PATH for current session
$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

# 3) Npcap check (Nmap installer normally installs it)
$npcap = Get-Service npcap -ErrorAction SilentlyContinue
if (-not $npcap) {
    $npcapInstaller = Get-ChildItem "$root\installers" -Filter "npcap*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($npcapInstaller) {
        Write-Host "Installing Npcap from $($npcapInstaller.Name) ..." -ForegroundColor Yellow
        Start-Process -FilePath $npcapInstaller.FullName -Wait
    } else {
        Write-Host "Npcap not detected. Nmap installer can install it; or download from https://npcap.com/" -ForegroundColor Yellow
        $ans = Read-Host "Open Npcap download page now? (Y/N)"
        if ($ans -match '^(y|Y)') { Start-Process "https://npcap.com/" }
    }
} else {
    Write-Host "Npcap: $($npcap.Status)"
}

# 4) venv + deps
if (-not (Test-Path "$root\.venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment..." -ForegroundColor Cyan
    python -m venv .venv
}
Write-Host "Installing Python dependencies..." -ForegroundColor Cyan
& "$root\.venv\Scripts\python.exe" -m pip install --upgrade pip
& "$root\.venv\Scripts\python.exe" -m pip install -r requirements.txt

Write-Host ""
if (Test-Nmap) { Write-Host "Nmap check: OK" -ForegroundColor Green } else { Write-Host "Nmap check: NOT FOUND (install Nmap, then rerun)." -ForegroundColor Yellow }
Write-Host "Setup complete." -ForegroundColor Green
Write-Host "Run CYBERNEX with: .\RUN_CYBERNEX.bat" -ForegroundColor Green
