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

Write-Host "`n--- Quyền ACL hiện tại của $DataDir ---"
icacls $DataDir
