# Starts the backend (FastAPI on :8000) and the frontend (Vite on :5173) in the background.
# Output goes to logs/*.log (gitignored). Process IDs go to logs/pids.txt.
# Stop both with:  Stop-Process -Id (Get-Content logs\pids.txt)
# Usage (from the repo root):  powershell -ExecutionPolicy Bypass -File scripts/start_dev.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
$logDir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

$backend = Start-Process -FilePath $python -ArgumentList '-m', 'backend.main' `
    -WorkingDirectory $root -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $logDir 'backend.log') `
    -RedirectStandardError (Join-Path $logDir 'backend.err.log')

$frontend = Start-Process -FilePath 'npm.cmd' -ArgumentList 'run', 'dev' `
    -WorkingDirectory (Join-Path $root 'frontend') -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $logDir 'frontend.log') `
    -RedirectStandardError (Join-Path $logDir 'frontend.err.log')

Set-Content -Path (Join-Path $logDir 'pids.txt') -Value @($backend.Id, $frontend.Id)
Write-Host "Backend PID $($backend.Id) -> http://127.0.0.1:8000 (logs\backend.log)"
Write-Host "Frontend PID $($frontend.Id) -> http://localhost:5173 (logs\frontend.log)"
