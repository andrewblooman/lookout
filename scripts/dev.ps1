# Run Lookout without Docker or WSL (Windows PowerShell 5.1 or PowerShell 7).
#
#   scripts\dev.ps1 setup      create backend\.venv and install backend and frontend dependencies
#   scripts\dev.ps1 backend    API on http://127.0.0.1:8000 (migrates the database on start)
#   scripts\dev.ps1 frontend   UI on http://127.0.0.1:3000
#   scripts\dev.ps1 ingest     run due feeds once (pass --force, --feed NAME, --list)
#   scripts\dev.ps1 key NAME   issue an admin API key
#   scripts\dev.ps1 test       backend tests (set $env:LOOKOUT_DB_TESTS=1 to include database tests)
#
# Settings come from backend\.env (see .env.example). Package mirrors are honoured through
# PIP_INDEX_URL and NPM_CONFIG_REGISTRY in your environment, as pip and npm read them.
param([Parameter(Position = 0)][string]$Command, [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"
$Venv = Join-Path $Backend ".venv"
$VenvPy = Join-Path $Venv "Scripts\python.exe"
$Py = if ($env:PYTHON) { $env:PYTHON } else { "py" }

function Invoke-Checked([scriptblock]$Block) {
    & $Block
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Invoke-Backend([string[]]$Arguments) {
    Push-Location $Backend
    try { Invoke-Checked { & $VenvPy @Arguments } } finally { Pop-Location }
}

switch ($Command) {
    "setup" {
        if (-not (Test-Path $Venv)) { Invoke-Checked { & $Py -m venv $Venv } }
        Invoke-Checked { & $VenvPy -m pip install --upgrade pip }
        Invoke-Checked { & $VenvPy -m pip install -r (Join-Path $Backend "requirements.txt") }
        Push-Location $Frontend
        try { Invoke-Checked { npm ci --legacy-peer-deps } } finally { Pop-Location }
        if (-not (Test-Path (Join-Path $Backend ".env"))) {
            Write-Host "Next: create backend\.env with DATABASE_URL (see .env.example)."
        }
    }
    "backend"  { Invoke-Backend @("-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--reload", "--no-proxy-headers") }
    "frontend" {
        if (-not $env:NEXT_PUBLIC_API_URL) { $env:NEXT_PUBLIC_API_URL = "http://127.0.0.1:8000" }
        Push-Location $Frontend
        try { Invoke-Checked { npm run dev } } finally { Pop-Location }
    }
    "ingest"   { Invoke-Backend (@("-m", "app.ingest") + $Rest) }
    "key"      { Invoke-Backend @("-m", "app.keys", "create", $Rest[0], "--role", "admin") }
    "test"     { Invoke-Backend @("tests\run.py") }
    default    { Get-Content $PSCommandPath -TotalCount 11 | Select-Object -Skip 1; exit 1 }
}
