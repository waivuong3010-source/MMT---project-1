# Thiết lập thư mục dữ liệu cục bộ cho OGK-Agent và phân quyền ACL
# Yêu cầu: Chạy với quyền Administrator

$DataDir = "C:\ProgramData\OGK-Agent"

if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir | Out-Null
    Write-Host "Đã tạo thư mục: $DataDir"
} else {
    Write-Host "Thư mục đã tồn tại: $DataDir"
}

# Tắt kế thừa quyền từ C:\ProgramData (/inheritance:r)
# và chỉ cấp Full Control (F) cho SYSTEM và Administrators
# (OI)(CI) = áp dụng cho các file và thư mục con sau này
icacls $DataDir /inheritance:r
icacls $DataDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

# Thư mục chỉ-đọc cho Users để Tray UI (User Session) đọc ipc_token.txt kết nối Service
$IpcDir = "C:\ProgramData\OGK-Agent-IPC"
if (-not (Test-Path $IpcDir)) {
    New-Item -ItemType Directory -Path $IpcDir | Out-Null
}
icacls $IpcDir /inheritance:r
icacls $IpcDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)R"

Write-Host "`n--- Quyền ACL hiện tại của $DataDir ---"
icacls $DataDir
