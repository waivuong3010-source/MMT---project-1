"""DNS Proxy cục bộ tại 127.0.0.1:53.

TODO:
- Lọc tên miền và toàn bộ tên miền con theo policy 6 nhóm.
- Miễn chặn vĩnh viễn danh sách NT6 (cổng trường học, Tổng đài 111, dịch vụ khẩn cấp).
- Cưỡng chế SafeSearch qua bản ghi DNS.
- Đối phó DoH (chặn endpoint phổ biến, trả NXDOMAIN cho canary domain).
"""
