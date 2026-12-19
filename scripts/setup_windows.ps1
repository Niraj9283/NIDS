# SentinelX Windows Setup Script
# Run from repository root: powershell -ExecutionPolicy Bypass -File .\scripts\setup_windows.ps1
$ErrorActionPreference = "Stop"

Write-Host "=== SentinelX Windows Environment Setup ===" -ForegroundColor Cyan

# 1. Python check
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    Write-Error "Python 3.11+ is not installed or not on PATH. Install Python from https://www.python.org/downloads/."
}
Write-Host "[OK] Python found: $($py.Source)" -ForegroundColor Green

# 2. Virtual environment
if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment in .\.venv..." -ForegroundColor Yellow
    python -m venv .venv
}
$venvPy = ".\.venv\Scripts\python.exe"

# 3. Backend dependencies
Write-Host "Installing/verifying Python dependencies..." -ForegroundColor Yellow
& $venvPy -m pip install --upgrade pip
& $venvPy -m pip install -r requirements.txt

# 4. Npcap check (optional for live NIC capture; PCAP replay works without Npcap)
$npcapSvc = Get-Service -Name npcap -ErrorAction SilentlyContinue
if ($npcapSvc) {
    Write-Host "[OK] Npcap service detected ($($npcapSvc.Status))." -ForegroundColor Green
} else {
    Write-Warning "Npcap is not installed. Live NIC packet capture on Windows requires Npcap (https://npcap.com/). PCAP Replay mode works without Npcap."
}

# 5. .env file
if (-not (Test-Path ".\.env")) {
    Copy-Item ".\.env.example" ".\.env"
    Write-Warning "Created .env from .env.example. Update SECRET_KEY and credentials before production use."
}

# 6. Database migrations
Write-Host "Running Alembic database migrations..." -ForegroundColor Yellow
& .\.venv\Scripts\alembic.exe upgrade head

# 7. Frontend dependencies
if (Test-Path ".\frontend\package.json") {
    Write-Host "Installing frontend npm dependencies..." -ForegroundColor Yellow
    Push-Location .\frontend
    npm.cmd install
    Pop-Location
}

Write-Host "`nSetup complete! Next step: provision an initial SUPER_ADMIN:" -ForegroundColor Cyan
Write-Host "  .\.venv\Scripts\python.exe -m backend.app.cli create-super-admin --username admin --email admin@example.com" -ForegroundColor White
