#Requires -RunAsAdministrator
# Thiết lập thư mục dữ liệu cục bộ cho OGK-Agent và phân quyền ACL (độc lập ngôn ngữ Windows nhờ SID)
# Yêu cầu: Chạy với quyền Administrator

$ErrorActionPreference = "Stop"

function Invoke-Icacls {
    param([Parameter(Mandatory)][string[]]$Arguments)
    & icacls @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "icacls thất bại (exit=$LASTEXITCODE): icacls $($Arguments -join ' ')"
    }
}

$DataDir = "C:\ProgramData\OGK-Agent"
if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir | Out-Null
    Write-Host "Đã tạo thư mục: $DataDir"
} else {
    Write-Host "Thư mục đã tồn tại: $DataDir"
}

# Tắt kế thừa quyền (/inheritance:r) và chỉ cấp Full Control (F) cho SYSTEM (*S-1-5-18) và Administrators (*S-1-5-32-544)
Invoke-Icacls @($DataDir, "/inheritance:r")
Invoke-Icacls @($DataDir, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/t", "/c")

# Thư mục chỉ-đọc cho Users (*S-1-5-32-545) để Tray UI (User Session) đọc ipc_token.txt kết nối Service
$IpcDir = "C:\ProgramData\OGK-Agent-IPC"
if (-not (Test-Path $IpcDir)) {
    New-Item -ItemType Directory -Path $IpcDir | Out-Null
}
Invoke-Icacls @($IpcDir, "/inheritance:r")
Invoke-Icacls @($IpcDir, "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)R", "/t", "/c")

Write-Host "`n--- Quyền ACL hiện tại của $DataDir ---"
icacls $DataDir
Write-Host "`n--- Quyền ACL hiện tại của $IpcDir ---"
icacls $IpcDir
