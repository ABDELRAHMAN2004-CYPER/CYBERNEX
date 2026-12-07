# Ensures Nmap (+ Npcap, which the Nmap installer bundles) is installed.
# Called by the CYBERNEX installer. Requires admin + internet for first install.
$ErrorActionPreference = "Continue"

function Test-Nmap {
    if (Get-Command nmap -ErrorAction SilentlyContinue) { return $true }
    if (Test-Path "C:\Program Files (x86)\Nmap\nmap.exe") { return $true }
    if (Test-Path "C:\Program Files\Nmap\nmap.exe") { return $true }
    return $false
}

if (Test-Nmap) {
    Write-Host "Nmap already installed."
    exit 0
}

# 1) Prefer winget (official package, handles Npcap dependency)
$winget = Get-Command winget -ErrorAction SilentlyContinue
if ($winget) {
    Write-Host "Installing Nmap via winget..."
    winget install -e --id Insecure.Nmap --accept-source-agreements --accept-package-agreements --silent
    if (Test-Nmap) { Write-Host "Nmap installed."; exit 0 }
}

# 2) Fallback: official Nmap installer (includes Npcap option, silent)
$url = "https://nmap.org/dist/nmap-7.95-setup.exe"
$dest = Join-Path $env:TEMP "nmap-setup.exe"
Write-Host "Downloading Nmap from $url ..."
try {
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
} catch {
    Write-Host "Download failed: $($_.Exception.Message)"
    Start-Process "https://nmap.org/download.html"
    exit 1
}
Write-Host "Running Nmap installer (silent). Npcap is installed by it."
$p = Start-Process -FilePath $dest -ArgumentList "/S" -Wait -PassThru
Write-Host "Nmap installer exit code: $($p.ExitCode)"

# Refresh PATH so the new nmap is visible
$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

if (Test-Nmap) { Write-Host "Nmap installed."; exit 0 }
Write-Host "Nmap still not found. Open the app's Settings page for details."
exit 1
