<#
.SYNOPSIS
    Start OGK-Server (HTTPS) and expose it publicly via Cloudflare Tunnel in one command.

.DESCRIPTION
    Automatically:
      1. Creates server\.venv and installs requirements.txt (if missing).
      2. Creates server\.env with 3 real random secrets (if missing or still using sample values).
      3. Generates lab TLS certs at agent\certs\server.crt (if missing).
      4. Initializes/seeds SQLite WAL database (if missing or -ResetDb is passed).
      5. Starts OGK-Server at https://127.0.0.1:<Port> and opens Cloudflare Tunnel.
      6. Extracts the public https://xxxx.trycloudflare.com URL and prints the ready-to-copy --enroll command.
      7. Cleanly stops both cloudflared and OGK-Server on Ctrl+C.

.EXAMPLE
    .\server\scripts\deploy_cloudflare.ps1
.EXAMPLE
    .\server\scripts\deploy_cloudflare.ps1 -ResetDb -Port 8443
.EXAMPLE
    .\server\scripts\deploy_cloudflare.ps1 -TunnelToken "<CLOUDFLARE_ZERO_TRUST_TOKEN>"
#>

[CmdletBinding()]
param(
    [int]$Port = 8443,
    [switch]$ResetDb,
    [string]$TunnelToken = ""
)

$ErrorActionPreference = "Stop"

if ($Port -le 0 -or $Port -gt 65535) {
    Write-Host "[!] Invalid Port ($Port) - falling back to default port 8443." -ForegroundColor Yellow
    $Port = 8443
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServerDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$RepoDir   = (Resolve-Path (Join-Path $ServerDir "..")).Path
$VenvDir   = Join-Path $ServerDir ".venv"
$VenvPy    = Join-Path $VenvDir "Scripts\python.exe"
$EnvFile   = Join-Path $ServerDir ".env"
$EnvSample = Join-Path $ServerDir ".env.example"
$CertFile  = Join-Path $RepoDir "agent\certs\server.crt"
$DbFile    = Join-Path $ServerDir "data\ogk.db"

function Find-PythonExe {
    $candidates = @(
        "C:\Users\PC\AppData\Local\Programs\Python\Python314\python.exe",
        (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
        (Get-Command py -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    throw "Python 3.11+ not found. Please install Python first."
}

function Find-CloudflaredExe {
    $cmd = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $paths = @(
        "C:\Program Files (x86)\cloudflared\cloudflared.exe",
        "C:\Program Files\cloudflared\cloudflared.exe"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) { return $p }
    }
    Write-Host "[*] cloudflared not found - installing via winget..." -ForegroundColor Yellow
    winget install --id Cloudflare.cloudflared --accept-package-agreements --accept-source-agreements
    foreach ($p in $paths) {
        if (Test-Path $p) { return $p }
    }
    $cmd2 = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmd2) { return $cmd2.Source }
    throw "cloudflared.exe not found after install. Reopen PowerShell and try again."
}

Write-Host "=== OGK-Server Cloudflare Tunnel Deploy ===" -ForegroundColor Cyan

# 1. Python virtual environment
if (-not (Test-Path $VenvPy)) {
    $sysPy = Find-PythonExe
    Write-Host "[1/5] Creating server\.venv and installing dependencies..." -ForegroundColor Yellow
    & $sysPy -m venv $VenvDir
    & $VenvPy -m pip install -r (Join-Path $ServerDir "requirements.txt")
} else {
    Write-Host "[1/5] Found server\.venv" -ForegroundColor Green
}

# 2. Check & generate secrets in server\.env
if (-not (Test-Path $EnvFile)) {
    Copy-Item $EnvSample $EnvFile
}
$envText = Get-Content $EnvFile -Raw -Encoding UTF8
if ($envText -match "thay-bang-") {
    Write-Host "[2/5] Sample secrets detected in server\.env - generating real secrets..." -ForegroundColor Yellow
    & $VenvPy -c "import secrets, base64, pathlib; p = pathlib.Path(r'$EnvFile'); txt = p.read_text(encoding='utf-8'); h = secrets.token_hex(32); a = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(); pep = secrets.token_hex(32); txt = txt.replace('thay-bang-chuoi-hex-64-ky-tu', h).replace('thay-bang-base64-32-byte', a).replace('thay-bang-chuoi-ngau-nhien', pep); p.write_text(txt, encoding='utf-8')"
}
$hmacLine = (Get-Content $EnvFile -Encoding UTF8 | Where-Object { $_ -match "^OGK_HMAC_SECRET=" } | Select-Object -First 1)
$hmacSecret = if ($hmacLine) { ($hmacLine -split "=", 2)[1].Trim() } else { "" }
Write-Host "[2/5] Ready: server\.env" -ForegroundColor Green

# 3. Generate lab TLS cert if missing
if (-not (Test-Path $CertFile)) {
    Write-Host "[3/5] Generating lab TLS certificates..." -ForegroundColor Yellow
    & $VenvPy (Join-Path $RepoDir "agent\scripts\gen_lab_certs.py")
} else {
    Write-Host "[3/5] Found TLS cert at agent\certs\server.crt" -ForegroundColor Green
}

# 4. Seed SQLite WAL database
if ($ResetDb -or -not (Test-Path $DbFile)) {
    Write-Host "[4/5] Initializing and seeding SQLite WAL database..." -ForegroundColor Yellow
    Push-Location $ServerDir
    try {
        if ($ResetDb) {
            & $VenvPy -m seed.seed_data --reset
        } else {
            & $VenvPy -m seed.seed_data
        }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "[4/5] Found database at server\data\ogk.db (pass -ResetDb to recreate)" -ForegroundColor Green
}

# 5. Locate cloudflared
$Cloudflared = Find-CloudflaredExe
Write-Host "[5/5] Found cloudflared: $Cloudflared" -ForegroundColor Green

$serverProc = $null
$cfProc = $null
$serverLogOut = Join-Path $ServerDir "data\server_stdout.log"
$serverLogErr = Join-Path $ServerDir "data\server_stderr.log"
$cfLogErr     = Join-Path $ServerDir "data\cloudflared_$PID.log"

try {
    Write-Host ""
    Write-Host "[*] Starting OGK-Server at https://127.0.0.1:$Port ..." -ForegroundColor Cyan
    $serverProc = Start-Process -FilePath $VenvPy `
        -ArgumentList "run_server.py", "--host", "0.0.0.0", "--port", "$Port" `
        -WorkingDirectory $ServerDir `
        -RedirectStandardOutput $serverLogOut `
        -RedirectStandardError $serverLogErr `
        -PassThru -NoNewWindow

    # Wait for port (up to 15s)
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        if ($serverProc.HasExited) {
            Write-Host (Get-Content $serverLogErr -Raw -ErrorAction SilentlyContinue) -ForegroundColor Red
            throw "OGK-Server exited early with code $($serverProc.ExitCode)."
        }
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.Connect("127.0.0.1", $Port)
            $tcp.Close()
            $ready = $true
            break
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $ready) {
        throw "OGK-Server did not listen on port $Port after 15 seconds."
    }
    Write-Host "[OK] OGK-Server is running (PID $($serverProc.Id))." -ForegroundColor Green

    # Start Cloudflare Tunnel
    if ($TunnelToken) {
        Write-Host "[*] Starting Named Cloudflare Tunnel with TunnelToken..." -ForegroundColor Cyan
        & $Cloudflared tunnel run --token $TunnelToken
    } else {
        if (Test-Path $cfLogErr) { Remove-Item $cfLogErr -Force }
        Write-Host "[*] Opening Quick Cloudflare Tunnel to https://localhost:$Port ..." -ForegroundColor Cyan
        $cfProc = Start-Process -FilePath $Cloudflared `
            -ArgumentList "tunnel", "--url", "https://localhost:$Port", "--no-tls-verify" `
            -RedirectStandardError $cfLogErr `
            -PassThru -NoNewWindow

        # Extract https://xxxx.trycloudflare.com from log
        $publicUrl = $null
        for ($i = 0; $i -lt 40; $i++) {
            if ($cfProc.HasExited) {
                Write-Host (Get-Content $cfLogErr -Raw -ErrorAction SilentlyContinue) -ForegroundColor Red
                throw "cloudflared exited early with code $($cfProc.ExitCode)."
            }
            if (Test-Path $cfLogErr) {
                $txt = Get-Content $cfLogErr -Raw -ErrorAction SilentlyContinue
                if ($txt -match "(https://[a-z0-9-]+\.trycloudflare\.com)") {
                    $publicUrl = $Matches[1]
                    break
                }
            }
            Start-Sleep -Milliseconds 500
        }

        if ($publicUrl) {
            Write-Host ""
            Write-Host "================================================================" -ForegroundColor Green
            Write-Host "  OGK-SERVER IS LIVE ON CLOUDFLARE (HTTPS + WebSocket)" -ForegroundColor Green
            Write-Host "================================================================" -ForegroundColor Green
            Write-Host "  Web Login / Register : $publicUrl/login" -ForegroundColor White
            Write-Host "  Parent Demo Account  : parent_demo / OgkParent@2026" -ForegroundColor Gray
            Write-Host "  Child Demo Account   : child_demo  / OgkChild@2026!" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Enroll command on Child PC / Windows VPS (Admin PowerShell):" -ForegroundColor Yellow
            Write-Host "    python src\service.py --enroll <8_CHAR_CODE> --server $publicUrl --hmac-secret `"$hmacSecret`"" -ForegroundColor Cyan
            Write-Host "    python src\service.py --console" -ForegroundColor Cyan
            Write-Host "================================================================" -ForegroundColor Green
            Write-Host "Press Ctrl+C to stop both Cloudflare Tunnel and OGK-Server..." -ForegroundColor DarkGray
        } else {
            Write-Host "[!] Could not auto-detect public URL; check log at: $cfLogErr" -ForegroundColor Yellow
        }

        while (-not $cfProc.HasExited -and -not $serverProc.HasExited) {
            Start-Sleep -Seconds 1
        }
    }
} finally {
    Write-Host ""
    Write-Host "[*] Stopping Cloudflare Tunnel and OGK-Server..." -ForegroundColor Yellow
    if ($cfProc -and -not $cfProc.HasExited) {
        Stop-Process -Id $cfProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] All processes stopped cleanly." -ForegroundColor Green
}
