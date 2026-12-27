<#
.SYNOPSIS
    Khởi chạy OGK-Server (HTTPS) và mở công khai qua Cloudflare Tunnel trong 1 lệnh duy nhất.

.DESCRIPTION
    Tự động:
      1. Chuẩn bị server\.venv & cài dependencies (nếu chưa có).
      2. Tạo server\.env với 3 khóa bí mật ngẫu nhiên thật (nếu chưa có hoặc còn giá trị mẫu).
      3. Sinh chứng chỉ TLS lab (nếu chưa có).
      4. Khởi tạo/seed CSDL SQLite WAL (nếu chưa có hoặc truyền -ResetDb).
      5. Khởi chạy OGK-Server tại https://localhost:<Port> và mở Cloudflare Tunnel.
      6. Tự trích xuất link https://xxxx.trycloudflare.com và in sẵn lệnh --enroll cho máy trẻ/VM.
      7. Khi nhấn Ctrl+C sẽ dừng gọn cả Cloudflare Tunnel lẫn OGK-Server.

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
    throw "Không tìm thấy Python 3.11+. Vui lòng cài Python trước."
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
    Write-Host "[*] Chưa tìm thấy cloudflared — đang cài bằng winget..." -ForegroundColor Yellow
    winget install --id Cloudflare.cloudflared --accept-package-agreements --accept-source-agreements
    foreach ($p in $paths) {
        if (Test-Path $p) { return $p }
    }
    $cmd2 = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmd2) { return $cmd2.Source }
    throw "Không thể tìm thấy cloudflared.exe sau khi cài đặt. Hãy mở lại PowerShell và chạy lại."
}

Write-Host "=== OGK-Server Cloudflare Tunnel Deploy ===" -ForegroundColor Cyan

# 1. Môi trường Python & venv
if (-not (Test-Path $VenvPy)) {
    $sysPy = Find-PythonExe
    Write-Host "[1/5] Tạo môi trường ảo server\.venv..." -ForegroundColor Yellow
    & $sysPy -m venv $VenvDir
    & $VenvPy -m pip install -r (Join-Path $ServerDir "requirements.txt")
} else {
    Write-Host "[1/5] Đã có server\.venv" -ForegroundColor Green
}

# 2. Kiểm tra & sinh khóa bí mật trong server\.env
if (-not (Test-Path $EnvFile)) {
    Copy-Item $EnvSample $EnvFile
}
$envText = Get-Content $EnvFile -Raw -Encoding UTF8
if ($envText -match "thay-bang-") {
    Write-Host "[2/5] Phát hiện khóa mẫu trong server\.env — tự sinh 3 khóa thật..." -ForegroundColor Yellow
    & $VenvPy -c "import secrets, base64, pathlib; p = pathlib.Path(r'$EnvFile'); txt = p.read_text(encoding='utf-8'); h = secrets.token_hex(32); a = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(); pep = secrets.token_hex(32); txt = txt.replace('thay-bang-chuoi-hex-64-ky-tu', h).replace('thay-bang-base64-32-byte', a).replace('thay-bang-chuoi-ngau-nhien', pep); p.write_text(txt, encoding='utf-8')"
}
$hmacLine = (Get-Content $EnvFile -Encoding UTF8 | Where-Object { $_ -match "^OGK_HMAC_SECRET=" } | Select-Object -First 1)
$hmacSecret = if ($hmacLine) { ($hmacLine -split "=", 2)[1].Trim() } else { "" }
Write-Host "[2/5] Đã sẵn sàng server\.env" -ForegroundColor Green

# 3. Sinh chứng chỉ TLS lab (nếu chưa có)
if (-not (Test-Path $CertFile)) {
    Write-Host "[3/5] Đang sinh chứng chỉ TLS lab..." -ForegroundColor Yellow
    & $VenvPy (Join-Path $RepoDir "agent\scripts\gen_lab_certs.py")
} else {
    Write-Host "[3/5] Đã có chứng chỉ TLS tại agent\certs\server.crt" -ForegroundColor Green
}

# 4. Seed CSDL SQLite WAL
if ($ResetDb -or -not (Test-Path $DbFile)) {
    Write-Host "[4/5] Đang khởi tạo & nạp dữ liệu mẫu SQLite WAL..." -ForegroundColor Yellow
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
    Write-Host "[4/5] Đã có CSDL tại server\data\ogk.db (truyền -ResetDb nếu muốn tạo lại)" -ForegroundColor Green
}

# 5. Tìm cloudflared
$Cloudflared = Find-CloudflaredExe
Write-Host "[5/5] Tìm thấy cloudflared: $Cloudflared" -ForegroundColor Green

# Khởi chạy OGK-Server nền
$serverProc = $null
$cfProc = $null
$serverLogOut = Join-Path $ServerDir "data\server_stdout.log"
$serverLogErr = Join-Path $ServerDir "data\server_stderr.log"
$cfLogErr     = Join-Path $ServerDir "data\cloudflared.log"

try {
    Write-Host "`n[*] Khởi chạy OGK-Server tại https://127.0.0.1:$Port ..." -ForegroundColor Cyan
    $serverProc = Start-Process -FilePath $VenvPy `
        -ArgumentList "run_server.py", "--host", "0.0.0.0", "--port", "$Port" `
        -WorkingDirectory $ServerDir `
        -RedirectStandardOutput $serverLogOut `
        -RedirectStandardError $serverLogErr `
        -PassThru -NoNewWindow

    # Đợi cổng mở (tối đa 15 giây)
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        if ($serverProc.HasExited) {
            Write-Host (Get-Content $serverLogErr -Raw -ErrorAction SilentlyContinue) -ForegroundColor Red
            throw "OGK-Server thoát sớm với mã $($serverProc.ExitCode)."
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
        throw "OGK-Server không lắng nghe cổng $Port sau 15 giây."
    }
    Write-Host "[OK] OGK-Server đang chạy (PID $($serverProc.Id))." -ForegroundColor Green

    # Khởi chạy Cloudflare Tunnel
    if ($TunnelToken) {
        Write-Host "[*] Khởi chạy Named Cloudflare Tunnel bằng TunnelToken..." -ForegroundColor Cyan
        & $Cloudflared tunnel run --token $TunnelToken
    } else {
        if (Test-Path $cfLogErr) { Remove-Item $cfLogErr -Force }
        Write-Host "[*] Đang mở Quick Cloudflare Tunnel tới https://localhost:$Port ..." -ForegroundColor Cyan
        $cfProc = Start-Process -FilePath $Cloudflared `
            -ArgumentList "tunnel", "--url", "https://localhost:$Port", "--no-tls-verify" `
            -RedirectStandardError $cfLogErr `
            -PassThru -NoNewWindow

        # Đọc URL https://xxxx.trycloudflare.com từ log
        $publicUrl = $null
        for ($i = 0; $i -lt 40; $i++) {
            if ($cfProc.HasExited) {
                Write-Host (Get-Content $cfLogErr -Raw -ErrorAction SilentlyContinue) -ForegroundColor Red
                throw "cloudflared thoát sớm với mã $($cfProc.ExitCode)."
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
            Write-Host "`n================================================================" -ForegroundColor Green
            Write-Host "  OGK-SERVER ĐÃ CÔNG KHAI TRÊN CLOUDFLARE (HTTPS + WebSocket)" -ForegroundColor Green
            Write-Host "================================================================" -ForegroundColor Green
            Write-Host "  Web Phụ huynh / Trẻ : $publicUrl/login" -ForegroundColor White
            Write-Host "  Tài khoản Phụ huynh : parent_demo / OgkParent@2026" -ForegroundColor Gray
            Write-Host "  Tài khoản Trẻ em    : child_demo  / OgkChild@2026!" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Lệnh ghép đôi trên Máy Trẻ / Windows VPS (PowerShell Admin):" -ForegroundColor Yellow
            Write-Host "    python src\service.py --enroll <MA_8_KY_TU> --server $publicUrl --hmac-secret `"$hmacSecret`"" -ForegroundColor Cyan
            Write-Host "    python src\service.py --console" -ForegroundColor Cyan
            Write-Host "================================================================" -ForegroundColor Green
            Write-Host "Nhấn Ctrl+C để dừng cả Cloudflare Tunnel và OGK-Server..." -ForegroundColor DarkGray
        } else {
            Write-Host "[!] Không đọc được URL tự động, kiểm tra log tại: $cfLogErr" -ForegroundColor Yellow
        }

        # Giữ script chạy tới khi người dùng nhấn Ctrl+C
        while (-not $cfProc.HasExited -and -not $serverProc.HasExited) {
            Start-Sleep -Seconds 1
        }
    }
} finally {
    Write-Host "`n[*] Đang dừng Cloudflare Tunnel và OGK-Server..." -ForegroundColor Yellow
    if ($cfProc -and -not $cfProc.HasExited) {
        Stop-Process -Id $cfProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] Đã dừng gọn toàn bộ tiến trình." -ForegroundColor Green
}
