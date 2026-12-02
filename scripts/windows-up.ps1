# AdminTwin: local dev stack on Windows (Docker Desktop).
#
#   irm https://raw.githubusercontent.com/aitmaganbetov/AdminTwin/main/scripts/windows-up.ps1 | iex
#
# or from a clone:  powershell -ExecutionPolicy Bypass -File scripts\windows-up.ps1
#
# Clones (or updates) the repo into $env:ADMINTWIN_DIR (default C:\Project\AdminTwin), creates
# infra\docker\.env from .env.example with fresh random secrets (an existing .env is kept),
# builds and starts the compose stack and waits for /api/v1/health/platform.
#
# DEV MODE ONLY: infrastructure simulator, header-based dev auth, offline AI model.
# Requirements: Git for Windows, Docker Desktop (WSL 2) running.
# Messages are ASCII on purpose: Windows PowerShell 5.1 reads BOM-less files as ANSI.

$ErrorActionPreference = 'Continue'

$Repo = 'https://github.com/aitmaganbetov/AdminTwin.git'
$Dir = if ($env:ADMINTWIN_DIR) { $env:ADMINTWIN_DIR } else { 'C:\Project\AdminTwin' }

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Fail($msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; throw $msg }

function New-Secret([int]$n, [switch]$Hex) {
    $b = New-Object byte[] $n
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b)
    $rng.Dispose()
    if ($Hex) { -join ($b | ForEach-Object { $_.ToString('x2') }) } else { [Convert]::ToBase64String($b) }
}

& {
    Step 'Checking prerequisites'
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail 'git not found. Install Git for Windows: https://git-scm.com/download/win' }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'docker not found. Install Docker Desktop: https://www.docker.com/products/docker-desktop/' }
    docker info --format '{{.ServerVersion}}' | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'Docker engine is not running. Start Docker Desktop and wait for "Engine running".' }
    docker compose version | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'docker compose v2 is not available. Update Docker Desktop.' }

    if (Test-Path (Join-Path $Dir '.git')) {
        Step "Updating existing clone in $Dir"
        git -C $Dir pull --ff-only
        if ($LASTEXITCODE -ne 0) { Write-Host 'WARNING: git pull failed (local changes?); continuing with the current checkout.' -ForegroundColor Yellow }
    } elseif ((Test-Path $Dir) -and (Get-ChildItem -Force $Dir | Select-Object -First 1)) {
        Fail "$Dir exists, is not empty and is not a git clone. Remove it or set `$env:ADMINTWIN_DIR to another folder."
    } else {
        Step "Cloning into $Dir"
        New-Item -ItemType Directory -Force (Split-Path $Dir -Parent) | Out-Null
        git clone $Repo $Dir
        if ($LASTEXITCODE -ne 0) { Fail 'git clone failed.' }
    }

    $compose = Join-Path $Dir 'infra\docker\docker-compose.yml'
    $envFile = Join-Path $Dir 'infra\docker\.env'
    if (Test-Path $envFile) {
        Step 'Keeping existing infra\docker\.env (its PG password matches the existing database volume)'
    } else {
        Step 'Creating infra\docker\.env with random secrets'
        $text = Get-Content (Join-Path $Dir 'infra\docker\.env.example') -Raw
        $text = $text -replace '(?m)^ADMINTWIN_PG_PASSWORD=[ \t]*\r?$', "ADMINTWIN_PG_PASSWORD=$(New-Secret 24 -Hex)"
        $text = $text -replace '(?m)^ADMINTWIN_SERVICE_TOKEN=[ \t]*\r?$', "ADMINTWIN_SERVICE_TOKEN=$(New-Secret 48)"
        $text = $text -replace '(?m)^ADMINTWIN_AUDIT_SIGNING_KEY=[ \t]*\r?$', "ADMINTWIN_AUDIT_SIGNING_KEY=$(New-Secret 32)"
        $text = $text -replace '(?m)^ADMINTWIN_PII_MASTER_KEY=[ \t]*\r?$', "ADMINTWIN_PII_MASTER_KEY=$(New-Secret 32)"
        foreach ($k in 'ADMINTWIN_PG_PASSWORD', 'ADMINTWIN_SERVICE_TOKEN', 'ADMINTWIN_AUDIT_SIGNING_KEY', 'ADMINTWIN_PII_MASTER_KEY') {
            if ($text -notmatch "(?m)^$k=\S+") { Fail "could not fill $k in .env (unexpected .env.example format)." }
        }
        [IO.File]::WriteAllText($envFile, $text, (New-Object Text.UTF8Encoding $false))
    }

    Step 'Building and starting containers (first build takes several minutes)'
    docker compose -f $compose --env-file $envFile up --build -d
    if ($LASTEXITCODE -ne 0) { Fail "docker compose up failed. Logs: docker compose -f `"$compose`" logs" }

    Step 'Waiting for http://localhost:8080/api/v1/health/platform'
    $health = $null
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt $deadline) {
        try {
            $health = Invoke-RestMethod -TimeoutSec 5 http://localhost:8080/api/v1/health/platform
            if ($health.status -eq 'ok' -and $health.components.ai_orchestrator -eq 'ok') { break }
        } catch { }
        Start-Sleep -Seconds 3
    }
    if (-not $health -or $health.status -ne 'ok') {
        docker compose -f $compose ps
        Fail "core did not become healthy in 5 minutes. Logs: docker compose -f `"$compose`" logs core"
    }
    if ($health.components.ai_orchestrator -ne 'ok') {
        Write-Host "WARNING: core is up but ai_orchestrator is '$($health.components.ai_orchestrator)'. Logs: docker compose -f `"$compose`" logs orchestrator" -ForegroundColor Yellow
    }

    docker compose -f $compose ps
    Write-Host ''
    Write-Host 'AdminTwin is running (DEV mode):' -ForegroundColor Green
    Write-Host '  UI   http://localhost:3000   (use the DEV login)'
    Write-Host '  API  http://localhost:8080   (dev headers: X-AdminTwin-Tenant=11111111-1111-4111-8111-111111111111, X-AdminTwin-Actor=dev-admin, X-AdminTwin-Roles=tenant_admin)'
    Write-Host "  Stop:  docker compose -f `"$compose`" down"
    Start-Process 'http://localhost:3000'
}
