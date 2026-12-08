# Stops what scripts/start_dev.ps1 started, including child processes (Vite's node, the backend's workers).
# Usage (from the repo root):  powershell -ExecutionPolicy Bypass -File scripts/stop_dev.ps1

$root = Split-Path -Parent $PSScriptRoot
$pidFile = Join-Path $root 'logs\pids.txt'

if (-not (Test-Path $pidFile)) {
    Write-Host "No logs\pids.txt, so nothing recorded to stop."
} else {
    foreach ($id in Get-Content $pidFile) {
        # /T kills the whole tree, so children are not orphaned holding the listening socket.
        taskkill /PID $id /T /F 2>&1 | Out-Null
        Write-Host "Stopped process tree $id"
    }
    Remove-Item $pidFile
}

Start-Sleep -Seconds 2
$left = Get-NetTCPConnection -LocalPort 8000, 5173 -State Listen -ErrorAction SilentlyContinue
if ($left) {
    Write-Host "Still listening (not started by start_dev.ps1, or already orphaned):"
    $left | Select-Object LocalPort, OwningProcess | Format-Table -AutoSize | Out-String | Write-Host
    exit 1
}
Write-Host "Ports 8000 and 5173 are free."
