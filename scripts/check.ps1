# Runs the same checks as .github/workflows/test.yml, locally, before you push.
# Usage (from the repo root):  powershell -ExecutionPolicy Bypass -File scripts/check.ps1
# Stops at the first failing step.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\python.exe'

function Invoke-Step {
    param([string]$Name, [scriptblock]$Command)
    Write-Host "==> $Name" -ForegroundColor Cyan
    & $Command
    # Native commands do not throw on failure, so check the exit code ourselves.
    if ($LASTEXITCODE -ne 0) {
        throw "Step failed: $Name (exit code $LASTEXITCODE)"
    }
}

Push-Location $root
try {
    Invoke-Step 'ruff (CI paths)' { & $python -m ruff check analysis backend droidforensix tests }
    Invoke-Step 'pytest (not slow)' { & $python -m pytest tests/ -q -m 'not slow' }

    Push-Location (Join-Path $root 'frontend')
    try {
        Invoke-Step 'frontend tests' { npm test }
        Invoke-Step 'frontend build' { npm run build }
    }
    finally {
        Pop-Location
    }
    Write-Host 'All checks passed.' -ForegroundColor Green
}
finally {
    Pop-Location
}
