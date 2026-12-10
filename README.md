# Smart Stateful Firewall & Real-Time Network IDS/IPS Gateway

Hệ thống **Security Gateway** giả lập thuần Python (L2/L3/L4) đứng giữa mạng nội bộ (**Virtual LAN `192.168.10.0/24`**) và **Internet giả lập (WAN)**.

## Tính năng chính
1. **Stateful Firewall & Conntrack (`gateway/conntrack.py`, `gateway/firewall.py`)**:
   - Theo dõi trạng thái phiên TCP (`SYN_SENT` → `SYN_RECEIVED` → `ESTABLISHED` → `FIN_WAIT` → `CLOSED`) và UDP (`UDP_UNREPLIED` → `UDP_ASSURED`), kèm ánh xạ SNAT/PAT.
   - Mặc định chặn kết nối mới từ WAN vào LAN, nhưng tự động cho phép gói tin phản hồi của phiên `ESTABLISHED`.
   - Hỗ trợ thêm/xóa/bật/tắt quy tắc tường lửa trực tiếp theo thời gian thực.
2. **Real-Time IDS/IPS (`gateway/ids_ips.py`)**:
   - **SYN Flood**: Phát hiện qua cửa sổ trượt (sliding window) dựa trên số lượng `SYN` nửa mở.
   - **Port Scan**: Phát hiện khi một IP nguồn quét nhiều cổng đích phân biệt trong thời gian ngắn.
   - **ARP Spoofing (L2)**: Đối chiếu bảng ánh xạ `IP ↔ MAC` tin cậy, chặn giả mạo Gateway (`192.168.10.1`) và cô lập MAC tấn công.
   - **Malware C2**: Phát hiện kết nối từ máy LAN ra IP/Port C2 trong danh sách đen.
3. **Auto-Quarantine (`gateway/quarantine.py`)**:
   - Tự động cô lập máy LAN nhiễm mã độc hoặc phát động tấn công theo **cả IP và MAC** (chặn mọi lưu lượng LAN↔WAN và LAN↔LAN).
   - Hỗ trợ quản trị viên cô lập thủ công hoặc gỡ cô lập (Release).
4. **Real-Time Web Dashboard & CLI (`server/app.py`, `web/`, `cli.py`)**:
   - Giao diện SOC cập nhật tức thời qua WebSocket, có sơ đồ mạng trực quan, nút kích hoạt kịch bản tấn công, chỉnh sửa rule và xuất báo cáo JSON/CSV.

## Cách chạy

### 1. Chạy Web Dashboard thời gian thực
```powershell
python -m server.app
```
Mở trình duyệt tại: `http://127.0.0.1:8080`

### 2. Chạy kịch bản demo qua Terminal (CLI)
```powershell
python cli.py --demo-all
```
Xuất kèm báo cáo JSON hoặc CSV:
```powershell
python cli.py --demo-all --export report.json
```

### 3. Chạy bộ kiểm thử tự động (`pytest`)
```powershell
python -m pytest -v
```
