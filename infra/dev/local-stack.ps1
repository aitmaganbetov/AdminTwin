# AdminTwin — локальный стек разработки без Docker (Windows): PostgreSQL + OpenBao, данные переживают перезапуски.
#
#   powershell -ExecutionPolicy Bypass -File infra/dev/local-stack.ps1 start   # запустить (первый раз — инициализация)
#   powershell -ExecutionPolicy Bypass -File infra/dev/local-stack.ps1 stop
#   powershell -ExecutionPolicy Bypass -File infra/dev/local-stack.ps1 status
#
# Бинарники: %LOCALAPPDATA%\AdminTwin\tools\pgsql (EDB binaries zip) и tools\openbao\bao.exe.
# Данные:    %LOCALAPPDATA%\AdminTwin\data\{pg,openbao}.
# Секреты:   %LOCALAPPDATA%\AdminTwin\secrets — только для текущего пользователя (ACL), в репозиторий не попадают:
#   core.env            — переменные ядра (URL БД, ключи аудита/ПДн, адрес и токен OpenBao);
#   openbao-init.json   — ключ распечатывания и root-токен OpenBao (root-токен используется только при настройке).
#
# ТОЛЬКО для локальной разработки: OpenBao без TLS на 127.0.0.1, один ключ распечатывания на диске,
# ядро с dev-аутентификацией (ADMINTWIN_ALLOW_DEV_WITH_VAULT). Для production — infra/docker и ТЗ §12.
param([ValidateSet("start", "stop", "status")][string]$Command = "start")

$ErrorActionPreference = "Stop"
$Root = Join-Path $env:LOCALAPPDATA "AdminTwin"
$Tools = Join-Path $Root "tools"
$Data = Join-Path $Root "data"
$Logs = Join-Path $Root "logs"
$Secrets = Join-Path $Root "secrets"
$PgBin = Join-Path $Tools "pgsql\bin"
$Bao = Join-Path $Tools "openbao\bao.exe"
$PgData = Join-Path $Data "pg"
$BaoData = Join-Path $Data "openbao"
$BaoConfig = Join-Path $Data "openbao.hcl"
$CoreEnv = Join-Path $Secrets "core.env"
$BaoInit = Join-Path $Secrets "openbao-init.json"
$PgPort = 5432
$BaoAddr = "https://127.0.0.1:8200"
# TLS OpenBao: самоподписанный сертификат на 127.0.0.1 (ядро требует https с проверкой сертификата).
$BaoCert = Join-Path $Data "openbao-tls.crt"
$BaoKey = Join-Path $Secrets "openbao-tls.key"
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $Utf8) }

function New-Key([int]$Bytes) {
  $b = New-Object byte[] $Bytes
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return [Convert]::ToBase64String($b)
}

function New-Password { return ((New-Key 24) -replace '[+/=]', 'x') }

function Read-Env {
  $m = @{}
  if (Test-Path $CoreEnv) {
    foreach ($ln in [IO.File]::ReadAllLines($CoreEnv)) {
      if ($ln -match '^([A-Z0-9_]+)=(.*)$') { $m[$Matches[1]] = $Matches[2] }
    }
  }
  return $m
}

function Save-Env($m) {
  $lines = $m.Keys | Sort-Object | ForEach-Object { "$_=$($m[$_])" }
  Write-Text $CoreEnv (($lines -join "`n") + "`n")
}

function Protect-Secrets {
  foreach ($d in @($Root, $Data, $Logs, $Secrets)) { New-Item -ItemType Directory -Force $d | Out-Null }
  # Наследование отключено: доступ только у текущего пользователя.
  & icacls $Secrets /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
}

function Test-Port([int]$Port) {
  $c = New-Object Net.Sockets.TcpClient
  try { $c.Connect("127.0.0.1", $Port); return $true } catch { return $false } finally { $c.Close() }
}

function Start-Postgres($envm) {
  if (-not (Test-Path (Join-Path $PgBin "pg_ctl.exe"))) { throw "PostgreSQL binaries not found in $PgBin" }
  if (-not (Test-Path (Join-Path $PgData "PG_VERSION"))) {
    Write-Host "postgres: initdb"
    $pw = New-Password
    $pwFile = Join-Path $Secrets "pg-init.tmp"
    Write-Text $pwFile $pw
    try {
      & (Join-Path $PgBin "initdb.exe") -D $PgData -U admintwin_owner --auth=scram-sha-256 "--pwfile=$pwFile" -E UTF8 --locale=C | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "initdb failed" }
    } finally { Remove-Item $pwFile -Force -ErrorAction SilentlyContinue }
    $envm["ADMINTWIN_PG_PASSWORD"] = $pw
    Save-Env $envm
  }
  if (-not (Test-Port $PgPort)) {
    Write-Host "postgres: start on 127.0.0.1:$PgPort"
    # Через Start-Process с выводом в файлы: сервер наследует дескрипторы, и конвейер PowerShell не закрылся бы.
    # Start-Process -Wait ждал бы и дочерний postgres, поэтому ждём только сам pg_ctl.
    $p = Start-Process -FilePath (Join-Path $PgBin "pg_ctl.exe") -PassThru -WindowStyle Hidden `
      -ArgumentList @("start", "-D", "`"$PgData`"", "-l", "`"$(Join-Path $Logs 'postgres.log')`"", "-o", "`"-h 127.0.0.1 -p $PgPort`"", "-w") `
      -RedirectStandardOutput (Join-Path $Logs "pg_ctl.out.log") -RedirectStandardError (Join-Path $Logs "pg_ctl.err.log")
    $p.WaitForExit()
    if (-not (Test-Port $PgPort)) { throw "pg_ctl start failed, see $Logs\postgres.log" }
  }
  $env:PGPASSWORD = $envm["ADMINTWIN_PG_PASSWORD"]
  $exists = & (Join-Path $PgBin "psql.exe") -h 127.0.0.1 -p $PgPort -U admintwin_owner -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='admintwin'"
  if ("$exists".Trim() -ne "1") {
    & (Join-Path $PgBin "createdb.exe") -h 127.0.0.1 -p $PgPort -U admintwin_owner admintwin
    if ($LASTEXITCODE -ne 0) { throw "createdb failed" }
  }
  Remove-Item Env:PGPASSWORD
  $envm["ADMINTWIN_DATABASE_URL"] = "postgres://admintwin_owner:$($envm['ADMINTWIN_PG_PASSWORD'])@127.0.0.1:$PgPort/admintwin?sslmode=disable"
}

function New-BaoCert {
  if ((Test-Path $BaoCert) -and (Test-Path $BaoKey)) { return }
  $openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
  if (-not $openssl) { $openssl = Join-Path $env:ProgramFiles "Git\usr\bin\openssl.exe" }
  if (-not (Test-Path $openssl)) { throw "openssl not found (install Git for Windows)" }
  Write-Host "openbao: self-signed TLS certificate for 127.0.0.1"
  $p = Start-Process -FilePath $openssl -PassThru -WindowStyle Hidden -ArgumentList @(
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650",
    "-subj", "/CN=admintwin-local-openbao", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
    "-keyout", "`"$BaoKey`"", "-out", "`"$BaoCert`"") -RedirectStandardError (Join-Path $Logs "openssl.err.log")
  $p.WaitForExit()
  if (-not (Test-Path $BaoCert)) { throw "certificate generation failed, see $Logs\openssl.err.log" }
}

function Invoke-Bao([string[]]$BaoArgs, [string]$Token) {
  $env:BAO_ADDR = $BaoAddr
  $env:BAO_CACERT = $BaoCert
  if ($Token) { $env:BAO_TOKEN = $Token } else { Remove-Item Env:BAO_TOKEN -ErrorAction SilentlyContinue }
  $out = & $Bao @BaoArgs
  $code = $LASTEXITCODE
  Remove-Item Env:BAO_TOKEN -ErrorAction SilentlyContinue
  if ($code -ne 0) { throw "bao $($BaoArgs[0]) $($BaoArgs[1]) failed ($code)" }
  return $out
}

function Get-BaoHealth {
  if (-not (Test-Path $BaoCert)) { return $null }
  $out = & "$env:SystemRoot\System32\curl.exe" -s --max-time 3 --cacert $BaoCert "$BaoAddr/v1/sys/health?sealedcode=200&uninitcode=200&standbycode=200"
  if ($LASTEXITCODE -ne 0 -or -not $out) { return $null }
  try { return ($out | Out-String | ConvertFrom-Json) } catch { return $null }
}

function Start-OpenBao($envm) {
  if (-not (Test-Path $Bao)) { throw "OpenBao not found: $Bao" }
  New-Item -ItemType Directory -Force $BaoData | Out-Null
  New-BaoCert
  $storage = $BaoData -replace '\\', '/'
  $certPath = $BaoCert -replace '\\', '/'
  $keyPath = $BaoKey -replace '\\', '/'
  Write-Text $BaoConfig @"
storage "raft" {
  path    = "$storage"
  node_id = "admintwin-local"
}
listener "tcp" {
  address         = "127.0.0.1:8200"
  cluster_address = "127.0.0.1:8201"
  tls_cert_file   = "$certPath"
  tls_key_file    = "$keyPath"
}
api_addr          = "$BaoAddr"
cluster_addr      = "https://127.0.0.1:8201"
ui                = false
default_lease_ttl = "768h"
max_lease_ttl     = "87600h"
"@
  if (-not (Get-BaoHealth)) {
    Write-Host "openbao: start on $BaoAddr"
    Start-Process -FilePath $Bao -ArgumentList @("server", "-config=$BaoConfig") -WindowStyle Hidden `
      -RedirectStandardOutput (Join-Path $Logs "openbao.log") -RedirectStandardError (Join-Path $Logs "openbao.err.log") | Out-Null
    for ($i = 0; $i -lt 30 -and -not (Get-BaoHealth); $i++) { Start-Sleep -Milliseconds 500 }
    if (-not (Get-BaoHealth)) { throw "openbao did not start, see $Logs\openbao.err.log" }
  }
  $h = Get-BaoHealth
  if (-not $h.initialized) {
    Write-Host "openbao: init (1 key share — local development only)"
    $init = Invoke-Bao @("operator", "init", "-key-shares=1", "-key-threshold=1", "-format=json")
    Write-Text $BaoInit ($init -join "`n")
  }
  $keys = Get-Content $BaoInit -Raw | ConvertFrom-Json
  if ((Get-BaoHealth).sealed) {
    Write-Host "openbao: unseal"
    Invoke-Bao @("operator", "unseal", $keys.unseal_keys_b64[0]) | Out-Null
  }
  if (-not $envm["VAULT_TOKEN"]) {
    Write-Host "openbao: configure kv-v2 at kv/, policy admintwin-core, core token"
    $root = $keys.root_token
    $mounts = Invoke-Bao @("secrets", "list", "-format=json") $root | Out-String | ConvertFrom-Json
    if (-not $mounts.'kv/') { Invoke-Bao @("secrets", "enable", "-path=kv", "kv-v2") $root | Out-Null }
    $policy = Join-Path $Secrets "admintwin-core.hcl"
    Write-Text $policy @"
# Ядро AdminTwin: секреты профилей доступа tenant (KV v2) и отзыв своих lease.
path "kv/data/tenants/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "sys/leases/revoke" {
  capabilities = ["update"]
}
"@
    Invoke-Bao @("policy", "write", "admintwin-core", $policy) $root | Out-Null
    $tok = Invoke-Bao @("token", "create", "-policy=admintwin-core", "-orphan", "-ttl=87600h", "-display-name=admintwin-core", "-format=json") $root | Out-String | ConvertFrom-Json
    $envm["VAULT_TOKEN"] = $tok.auth.client_token
  }
  $envm["VAULT_ADDR"] = $BaoAddr
  # прямые слэши: файл читают и PowerShell, и sh (`. core.env`), где «\» — экранирование
  $envm["VAULT_CACERT"] = $BaoCert -replace '\\', '/'
}

function Show-Status {
  Write-Host ("postgres 127.0.0.1:{0}: {1}" -f $PgPort, $(if (Test-Port $PgPort) { "up" } else { "down" }))
  $h = Get-BaoHealth
  if ($h) { Write-Host ("openbao {0}: initialized={1} sealed={2}" -f $BaoAddr, $h.initialized, $h.sealed) } else { Write-Host "openbao ${BaoAddr}: down" }
  Write-Host "core env: $CoreEnv (exists: $(Test-Path $CoreEnv))"
}

switch ($Command) {
  "start" {
    Protect-Secrets
    $envm = Read-Env
    if (-not $envm["ADMINTWIN_AUDIT_SIGNING_KEY"]) { $envm["ADMINTWIN_AUDIT_SIGNING_KEY"] = New-Key 32 }
    if (-not $envm["ADMINTWIN_PII_MASTER_KEY"]) { $envm["ADMINTWIN_PII_MASTER_KEY"] = New-Key 32 }
    Start-Postgres $envm
    Start-OpenBao $envm
    $envm["ADMINTWIN_ALLOW_DEV_WITH_DB"] = "true"
    $envm["ADMINTWIN_ALLOW_DEV_WITH_VAULT"] = "true"
    Save-Env $envm
    Show-Status
  }
  "stop" {
    if (Test-Port $PgPort) { & (Join-Path $PgBin "pg_ctl.exe") stop -D $PgData -m fast | Out-Null }
    Get-Process bao -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Bao } | Stop-Process -Force
    Show-Status
  }
  "status" { Show-Status }
}
