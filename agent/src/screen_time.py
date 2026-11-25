"""Đếm thời gian sử dụng thực tế và chống chỉnh đồng hồ.

TODO:
- Chỉ tính thời gian khi máy không khóa và thao tác gần nhất <= 5 phút.
- Sử dụng monotonic clock và đối chiếu thời gian server mỗi heartbeat 60s (M6).
- Cảnh báo trước 10, 5, 1 phút + khoảng ân hạn 60 giây trước khi khóa.
- Hỗ trợ lịch tuần 7x48 (độ phân giải 30 phút).
"""
