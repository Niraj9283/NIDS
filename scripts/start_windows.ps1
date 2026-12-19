# SentinelX Windows Startup Script
# Run from repository root: powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1
$ErrorActionPreference = "Stop"

if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    Write-Error "Virtual environment .\.venv not found. Run .\scripts\setup_windows.ps1 first."
}
if (-not (Test-Path ".\.env")) {
    Write-Warning ".env not found; copying from .env.example..."
    Copy-Item ".\.env.example" ".\.env"
}

$npcapSvc = Get-Service -Name npcap -ErrorAction SilentlyContinue
if (-not $npcapSvc) {
    Write-Warning "Npcap not detected: Live NIC capture will report unavailable; PCAP Replay mode remains available."
}

Write-Host "Applying pending database migrations..." -ForegroundColor Yellow
& .\.venv\Scripts\alembic.exe upgrade head

Write-Host "Starting SentinelX Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$backend = Start-Process -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "-m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000" -PassThru

Write-Host "Starting SentinelX Frontend on http://127.0.0.1:5173 ..." -ForegroundColor Cyan
$frontend = Start-Process -FilePath "npm.cmd" -ArgumentList "run dev" -WorkingDirectory ".\frontend" -PassThru

Write-Host "`nSentinelX is running!" -ForegroundColor Green
Write-Host "  SOC Dashboard : http://localhost:5173" -ForegroundColor White
Write-Host "  Backend API   : http://127.0.0.1:8000/docs" -ForegroundColor White
Write-Host "Press Ctrl+C or close the spawned windows to stop." -ForegroundColor Gray
Wait-Process -Id $backend.Id, $frontend.Id
