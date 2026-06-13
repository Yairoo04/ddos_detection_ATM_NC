# BÁO CÁO PHÂN TÍCH HỆ THỐNG PHÁT HIỆN DDoS (PHÂN HỆ ANALYZER & MACHINE LEARNING)

Tài liệu này giải thích chi tiết cấu trúc, nguyên lý hoạt động của mã nguồn trong file [analyzer.py](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py), cơ chế hoạt động của mô hình Học sâu **1D-CNN (Convolutional Neural Network)**, quy trình tiền xử lý dữ liệu và bộ câu hỏi ôn tập (Q&A) có tham chiếu code thực tế phục vụ cho buổi bảo vệ đồ án trước Hội đồng.

---

## MỤC I: LUỒNG HOẠT ĐỘNG TỔNG QUAN (DATA PIPELINE)

Hệ thống hoạt động theo mô hình thời gian thực (Real-time Pipeline) với các bước tuần tự như sau:

```mermaid
graph TD
    A[Bắt gói tin - Scapy Sniffer] -->|Lọc UDP Port 5000| B(Phân loại & Cập nhật Luồng - packet_callback)
    B -->|Lưu thông số tạm thời| C{Đạt ngưỡng?}
    C -->|Hết 5s hoặc >100 Pkts| D[Trích xuất 24 Đặc trưng Luồng - _calculate_features]
    D --> E[Lọc heuristic & Kiểm tra Skip ML - process_and_predict]
    E -->|Thỏa mãn điều kiện lọc| F[Ánh xạ lên 82 Đặc trưng - map_features]
    E -->|Lưu lượng quá thấp| G[Bỏ qua ML - Gán nhãn Benign/Tính xác suất cơ bản]
    F --> H[Chuẩn hóa dữ liệu - Scaler hoặc Log-scale]
    H --> I[Reshape sang Tensor 3D - 1, 82, 1]
    I --> J[Mô hình CNN-1D Dự đoán - model.predict]
    J --> K{Xác suất > Ngưỡng?}
    K -->|Có| L[Đẩy vào Queue với nhãn DDoS]
    K -->|Không| M[Đẩy vào Queue với nhãn BENIGN]
    L --> N[Detector Updater Thread]
    N --> O[Chặn IP nguồn tự động trên pfSense qua SSH]
```

1. **Sniffing (Bắt gói tin):** Sử dụng thư viện `scapy` để nghe trên card mạng chỉ định, lọc các gói tin đi vào cổng UDP 5000 (hoặc toàn bộ lưu lượng tùy cấu hình).
2. **Flow Aggregation (Gom luồng):** Các gói tin được gộp thành các luồng (Flow) dựa trên **5-tuple**: `(IP nguồn, IP đích, Port nguồn, Port đích, Giao thức)`.
3. **Feature Extraction (Trích xuất đặc trưng):** Cứ mỗi cửa sổ thời gian (`window_size` = 5 giây) hoặc khi luồng đạt 100 gói tin, luồng được đóng và tính toán ra **24 đặc trưng cơ bản** (tương tự công cụ CICFlowMeter).
4. **Heuristic Rule & ML Bypass (Bộ luật & Tối ưu hóa):**
   - Kiểm tra xem lưu lượng từ IP đó có đủ lớn để nghi ngờ (PPS > 10) hay không. Nếu cực kỳ thấp, hệ thống bỏ qua việc chạy Deep Learning (Skip ML) để tiết kiệm CPU.
   - Nếu lưu lượng cao đột biến và khớp một số luật Heuristic (ví dụ: UDP flood dung lượng gói nhỏ, Port scan), cờ `rule_passed` sẽ được kích hoạt nhằm hạ ngưỡng cảnh báo của mô hình.
5. **Feature Mapping (Ánh xạ đặc trưng):** Chuyển đổi từ 24 đặc trưng trích xuất được sang vector **82 đặc trưng** đúng định dạng của tập dữ liệu huấn luyện (CICDDoS2019). Các đặc trưng thiếu sẽ được điền giá trị `0`.
6. **Scaling & Reshaping (Chuẩn hóa & Định hình lại):** Dữ liệu được đưa qua bộ chuẩn hóa `scaler.pkl` (hoặc tính theo công thức Fallback log-scale) và biến đổi hình dạng (reshape) thành Tensor 3D `(1, 82, 1)` để phù hợp đầu vào của mạng CNN-1D.
7. **CNN-1D Inference (Mô hình dự đoán):** Mô hình phân loại nhị phân đưa ra xác suất tấn công. Nếu vượt quá ngưỡng (0.70 thông thường hoặc 0.50 nếu vi phạm luật Heuristic), IP đó sẽ bị dán nhãn DDoS.
8. **Mitigation (Giảm thiểu tấn công):** Đẩy thông tin vào `detector_queue`. Thread xử lý chính sẽ gọi pfSense API/SSH thực hiện thêm IP đó vào bảng chặn (`pfctl`) và ngắt toàn bộ kết nối hiện tại (`pfctl -k`).

---

## MỤC II: GIẢI THÍCH CHI TIẾT TỪNG HÀM TRONG ANALYZER.PY

### 1. Các hàm phụ trợ ngoài Class

*   **`_proto_name(proto)`**
    *   *Mục đích:* Chuyển đổi mã số giao thức tầng Transport (chỉ số nguyên) sang chuỗi tên chuẩn để hiển thị trên giao diện và log.
    *   *Logic:* Trả về `"TCP"` cho protocol số 6, `"UDP"` cho số 17, `"ICMP"` cho số 1, ngược lại trả về chuỗi của số hiệu đó.
*   **`get_local_ip(interface)`**
    *   *Mục đích:* Tự động xác định địa chỉ IP nội bộ của card mạng đang thực hiện giám sát. Điều này giúp hệ thống phân biệt gói tin gửi đi (Outgoing) và gói tin đi vào (Incoming).
    *   *Logic:*
        1. Thử dùng `scapy.all.get_if_addr(interface)`.
        2. Nếu lỗi, thử tạo một socket UDP kết nối giả lập đến địa chỉ `10.255.255.255` và đọc IP cục bộ từ socket đó.
        3. Nếu vẫn lỗi, thử phân giải tên máy (`socket.gethostname()`).
        4. Fallback cuối cùng là `127.0.0.1`.

### 2. Các phương thức trong Class `TrafficAnalyzer`

*   **`__init__(self, interface, window_size=5, detector=None)`**
    *   *Mục đích:* Khởi tạo đối tượng phân tích traffic, nạp cấu hình và thiết lập các biến trạng thái.
    *   *Logic:*
        *   Lưu thông tin card mạng (`interface`), kích thước cửa sổ thời gian (`window_size`), và liên kết với đối tượng điều phối chặn (`detector`).
        *   Gọi `load_model()` để tải mô hình mạng CNN-1D vào bộ nhớ.
        *   Tạo dictionary `active_flows` lưu giữ các kết nối đang hoạt động và `flow_stats` lưu trữ lịch sử 10 gói tin gần nhất của mỗi IP nguồn (dùng cho Heuristic).
        *   Khởi tạo đường dẫn file CSV đầu ra (`cic_output.csv`) và ghi dòng tiêu đề (Header) bằng hàm `write_header()`.
*   **`write_header(self)`**
    *   *Mục đích:* Khởi tạo file CSV chứa các dòng đặc trưng mạng dạng CICFlowMeter nhằm phục vụ lưu trữ log hoặc tái huấn luyện mô hình.
    *   *Logic:* Mở file `cic_output.csv` ở chế độ ghi mới (`w`) và viết dòng chứa 27 trường dữ liệu chuẩn (như `src_ip`, `dst_ip`, `flow_duration`, ..., `probability`).
*   **`load_model(self)`**
    *   *Mục đích:* Tải mô hình 1D-CNN (định dạng Keras `.h5`) và bộ scaler tiền xử lý (`scaler.pkl`).
    *   *Logic:*
        *   Sử dụng thư viện `tensorflow.keras.models.load_model` để nạp file mô hình.
        *   Tải bộ chuẩn hóa dữ liệu `scaler.pkl` thông qua `joblib`. Bộ scaler này đảm bảo dữ liệu chạy thực tế có cùng phân phối (mean, std) như dữ liệu khi huấn luyện. Nếu không có file này, hệ thống tự động kích hoạt chế độ tính heuristics dự phòng (`np.log1p(X) / 15.0`).
*   **`packet_callback(self, pkt)`**
    *   *Mục đích:* Hàm phản hồi được gọi mỗi khi Scapy bắt được 1 gói tin trên card mạng. Đây là trái tim của việc thu thập dữ liệu thô.
    *   *Logic:*
        1. Kiểm tra gói tin có chứa tầng IP (`IP in pkt`) hay không. Nếu không, bỏ qua.
        2. Lọc bỏ các gói tin xuất phát từ IP cục bộ (`src_ip == self.local_ip`) và chỉ giữ các gói tin hướng đến IP cục bộ (`dst_ip == self.local_ip`) hoặc dải mạng chỉ định (`192.168.91.`).
        3. Kiểm tra danh sách đen của `detector`. Nếu IP nguồn đã bị chặn, dừng xử lý để tránh tốn tài nguyên.
        4. Bỏ qua các địa chỉ multicast, loopback hoặc IP dịch vụ phổ biến (Google DNS, v.v.).
        5. Xác định Port nguồn/đích dựa trên giao thức tầng Transport (TCP, UDP, ICMP).
        6. Cập nhật thống kê tạm thời cho IP nguồn vào `self.flow_stats` (lưu trữ thời gian bắt, kích thước gói tin, giao thức và port đích của 10 gói tin gần nhất).
        7. Ánh xạ gói tin vào luồng trong `self.active_flows` thông qua khóa 5-tuple. Nếu là gói tin đầu tiên, gọi `_create_flow()`. Nếu luồng đã tồn tại, cập nhật lượng gói tin và kích thước.
        8. **Cơ chế tối ưu hóa (Trick flush sớm):** Nếu số lượng gói tin từ IP nguồn vượt quá 100 gói trong vòng chưa đầy 0.5 giây, hệ thống sẽ tự động cộng dồn ảo số gói forward (`tot_fwd_pkts += 100`). Điều này buộc luồng phải kết thúc sớm và đẩy đi dự đoán ngay lập tức, giúp phản ứng nhanh với các đợt flood băng thông lớn.
*   **`_create_flow(self, key, src_ip, dst_ip, src_port, dst_port, proto, pkt_len, ts)`**
    *   *Mục đích:* Tạo một bản ghi luồng mới trong `self.active_flows`.
    *   *Logic:* Khởi tạo dictionary chứa các trường mặc định: thời gian bắt đầu, số lượng gói tiến/lùi (Fwd/Bwd packets = 1/0), độ dài gói tin, và danh sách thời gian giãn cách gói (IAT - Inter-Arrival Time).
*   **`_update_flow(self, key, pkt_len, ts, is_forward)`**
    *   *Mục đích:* Cập nhật số liệu thống kê cho một luồng hiện có (hướng tiến hoặc hướng lùi).
    *   *Logic:* Tính toán thời gian giãn cách (`iat = ts - last_ts`), cập nhật tổng số gói tin, tổng kích thước gói, và thêm độ dài/IAT vào danh sách tương ứng.
*   **`flush_flows(self)`**
    *   *Mục đích:* Một tiểu trình chạy nền (Background Thread) thực hiện quét định kỳ các luồng hoạt động để đóng gói và đưa đi dự đoán.
    *   *Logic:*
        *   Chạy vòng lặp vô hạn (chừng nào `self.running` còn True) và ngủ (`time.sleep`) theo khoảng thời gian bằng `window_size` (5 giây).
        *   Khi thức dậy, nó khóa luồng (`self.lock`), tìm các kết nối đã ngừng hoạt động lâu hơn 5 giây hoặc tổng số gói tin (Fwd + Bwd) vượt quá 100.
        *   Các luồng này sẽ được chuyển thành các đặc trưng mạng qua hàm `_calculate_features()` rồi xóa khỏi `active_flows`.
        *   Tạo dataframe chứa các luồng cần xử lý, gọi `process_and_predict(df)` để chạy mô hình AI và lưu vết thông tin xuống file CSV.
*   **`_calculate_features(self, flow)`**
    *   *Mục đích:* Tính toán toán học 24 đặc trưng mạng cốt lõi từ dữ liệu thô của luồng.
    *   *Logic:*
        *   Đo khoảng thời gian luồng (`flow_duration` đổi ra micro-giây).
        *   Tính toán kích thước gói tin lớn nhất (max), nhỏ nhất (min), trung bình (mean), độ lệch chuẩn (std) cho cả hai chiều Forward và Backward nhờ thư viện `numpy`.
        *   Tính tốc độ truyền tải byte trên giây (`flow_byt_s`), số gói tin trên giây (`flow_pkts_s`).
        *   Tính thống kê thời gian giãn cách giữa các gói tin (`flow_iat_mean`, `flow_iat_std`, `flow_iat_max`, `flow_iat_min`).
*   **`process_and_predict(self, df)`**
    *   *Mục đích:* Thực hiện đánh giá lưỡng tính (Hybrid): Áp dụng luật Heuristic kết hợp với dự đoán từ mô hình CNN-1D, đồng thời tích hợp chỉ số tài nguyên hệ thống (CPU Usage & Trend) để đưa ra nhãn cuối cùng và đưa vào hàng đợi xử lý.
    *   *Logic:*
        1. **Giám sát tải hệ thống (CPU Monitor):** Gọi `psutil.cpu_percent` để đo lượng tải CPU hiện tại và so sánh với lịch sử 5 lần gần nhất (`cpu_history`) để phát hiện xu hướng tăng nhanh (`cpu_change`). Nếu CPU vượt quá 70% hoặc tăng nhanh đột ngột, cờ `cpu_high = True` được bật.
        2. **Trích xuất thông số mạng:** Tính toán các giá trị từ IP nguồn dựa trên cửa sổ 10 gói tin gần nhất: Tốc độ gói tin thực tế (`packets_per_second`), kích thước gói tin trung bình (`avg_packet_size`), tỷ lệ gói UDP (`mostly_udp`), mức độ lặp lại cổng đích (`repeated_dst_port`).
        3. **Đánh giá Heuristic Rule:** 
           * Nếu PPS > 100 và kích thước gói nhỏ (< 800 bytes) đi kèm tỷ lệ UDP cao hoặc nhắm tới một port liên tục -> Gắn cờ `rule_passed = True` (Nghi ngờ UDP Flood / Port Scan).
           * Nếu gói tin rất lớn (>= 800 bytes) nhưng PPS vẫn cao (> 50) -> Gắn cờ `rule_passed = True` (Nghi ngờ ICMP/TCP Flood dung lượng lớn).
        4. **Quyết định chạy ML (Skip ML):** Nếu PPS cực thấp (< 10) và không vi phạm luật Heuristic và CPU không quá tải (`cpu_high` là False), hệ thống đặt cờ `skip_ml = True` để tối ưu tài nguyên. Ngược lại, nếu CPU tăng cao đột biến kèm theo một lượng packet gửi đến nhất định, hệ thống vẫn kích hoạt ML dự đoán để tránh bỏ sót các đợt DDoS tinh vi.
        5. **ML Inference:** Gọi `map_features()` để sinh vector 82 chiều, chạy qua Scaler, reshape về dạng 3D Tensor và gọi `self.model.predict()`.
        6. **Ngưỡng động (Dynamic Thresholding) & CPU Adjustment:**
           * Ngưỡng quyết định mặc định là `0.70`. Nếu vi phạm Heuristic (`rule_passed = True`), ngưỡng giảm xuống `0.50`.
           * Nếu hệ thống đang quá tải CPU do xử lý luồng gói tin (`cpu_high = True`), ngưỡng quyết định tiếp tục giảm xuống tiếp 0.15 (tức là ngưỡng thường hạ xuống 0.55, ngưỡng có Heuristic hạ xuống 0.35).
           * Đồng thời, cộng thêm một hệ số đóng góp tỷ lệ thuận với mức độ tải và tốc độ tăng CPU (`cpu_factor`) vào xác suất dự đoán của mô hình để tăng độ ưu tiên cảnh báo.
        7. **Bộ lọc Whitelist:** Nếu IP nguồn nằm trong danh sách an toàn, nhãn sẽ bị ghi đè thành `BENIGN (Filtered)`.
        8. Đẩy kết quả bao gồm: thông tin chi tiết luồng, trạng thái tấn công (`is_attack`), độ ưu tiên (`priority`), thông số CPU (`cpu_usage`, `cpu_change`, `cpu_high`) vào `detector_queue`.
*   **`map_features(self, df)`**
    *   *Mục đích:* Ánh xạ dữ liệu đặc trưng thực tế (24 chiều) thành cấu trúc dữ liệu mô hình CNN-1D yêu cầu (82 chiều).
    *   *Logic:*
        *   Đoạn code đổi tên 24 trường đặc trưng ban đầu sang đúng tên cột của tập dữ liệu CICDDoS2019 (có khoảng trắng ở đầu tên cột như `' Source Port'`).
        *   Tạo danh sách 82 cột theo đúng thứ tự huấn luyện (`full_features_order`).
        *   Nếu cột nào không có trong 24 đặc trưng trích xuất, gán mặc định bằng `0` (ví dụ: các cờ TCP ít dùng như CWE, ECE, URG).
        *   Loại bỏ các cột không mang tính chất đặc trưng vật lý cho mô hình như: IP nguồn, IP đích, nhãn thời gian.
        *   Reshape dữ liệu từ vector 2D sang Tensor 3D: `(số_lượng_dòng, 82, 1)`.
*   **`start_capture(self)`**
    *   *Mục đích:* Bắt đầu tiểu trình quét và lắng nghe luồng traffic.
    *   *Logic:*
        *   Khởi chạy thread nền `flush_flows` để quản lý và giải phóng luồng định kỳ.
        *   Gọi hàm `sniff()` của thư viện Scapy. Chế độ `promisc=True` (Promiscuous mode) giúp card mạng bắt toàn bộ gói tin đi qua phân đoạn mạng chứ không riêng gói tin gửi riêng cho nó. Thiết lập bộ lọc tĩnh `"udp port 5000"`.
        *   Nếu card mạng lỗi, hệ thống tự động fallback lắng nghe trên card `"any"`.
*   **`shutdown(self)`**
    *   *Mục đích:* Dừng an toàn hoạt động của Analyzer bằng cách chuyển trạng thái cờ `self.running` về `False`.
*   **`run_traffic_analyzer(analyzer)`**
    *   *Mục đích:* Hàm bọc ngoài class để chạy an toàn phương thức `start_capture()` trong một luồng riêng biệt từ file chạy chính `app.py`.

---

## MỤC III: MÔ HÌNH CNN-1D & PIPELINE XỬ LÝ DỮ LIỆU HỌC MÁY

### 1. Kiến trúc mạng CNN-1D (`model_cnn.h5`)

Thông số kiến trúc mạng được trích xuất trực tiếp từ file mô hình thực tế:

| Tên Lớp (Layer Type) | Kích thước đầu ra (Output Shape) | Số lượng tham số (Param #) | Ghi chú cấu trúc |
| :--- | :--- | :--- | :--- |
| **Input Layer** | `(None, 82, 1)` | 0 | Nhận vector 82 đặc trưng mạng |
| **conv1d (Conv1D)** | `(None, 75, 64)` | 576 | 64 bộ lọc, Kernel size = 8, Activation: ReLU |
| **max_pooling1d** | `(None, 37, 64)` | 0 | Pool size = 2 |
| **conv1d_1 (Conv1D)** | `(None, 22, 32)` | 32,800 | 32 bộ lọc, Kernel size = 16, Activation: ReLU |
| **max_pooling1d_1** | `(None, 11, 32)` | 0 | Pool size = 2 |
| **conv1d_2 (Conv1D)** | `(None, 9, 16)` | 1,552 | 16 bộ lọc, Kernel size = 3, Activation: ReLU |
| **max_pooling1d_2** | `(None, 4, 16)` | 0 | Pool size = 2 |
| **dropout_1 (Dropout)**| `(None, 4, 16)` | 0 | Tránh hiện tượng Overfitting (quá khớp) |
| **flatten (Flatten)** | `(None, 64)` | 0 | Phẳng hóa dữ liệu từ `4 * 16 = 64` |
| **dense_2 (Dense)** | `(None, 10)` | 650 | Lớp ẩn kết nối đầy đủ (Fully Connected) |
| **dense_3 (Dense)** | `(None, 1)` | 11 | Lớp đầu ra, Activation: Sigmoid (phân loại nhị phân) |

*   **Tổng số tham số (Total params):** 35,591 (Kích thước mô hình siêu nhẹ: ~139 KB), rất phù hợp để triển khai thực tế trên các thiết bị gateway/SOC thời gian thực vì tốc độ tính toán cực nhanh.

### 2. Quy trình xử lý dữ liệu trước khi nạp vào mô hình (Feature Pipeline)

```
[24 Đặc trưng gốc]
       │
       ▼ (Hàm map_features)
[82 Đặc trưng chuẩn CICDDoS2019] (Thiếu điền 0, bỏ cột phi vật lý)
       │
       ▼ (Scaler)
[Chuẩn hóa phân phối qua scaler.pkl] (Hoặc công thức Fallback log-scale)
       │
       ▼ (Reshape)
[Tensor 3D: (1, 82, 1)] ──> Nạp vào mô hình CNN-1D dự đoán
```

*   **Ánh xạ đặc trưng:** Mẫu dữ liệu mạng thời gian thực chỉ tính được 24 đặc trưng cơ bản. Để mô hình CNN-1D (vốn được huấn luyện trên tập CICDDoS2019 với đầy đủ 82 cột đặc trưng) hiểu được, hàm `map_features` sẽ chèn thêm các cột thiếu (như số lượng cờ TCP đặc biệt, các thuộc tính subflow bytes, kích thước cửa sổ nhận dữ liệu ban đầu...) và gán giá trị bằng `0`.
*   **Chuẩn hóa dữ liệu (Feature Scaling):**
    *   *Trường hợp tiêu chuẩn:* Sử dụng `scaler.pkl` (thường là StandardScaler hoặc MinMaxScaler) được lưu từ quá trình huấn luyện mô hình. Phương pháp này biến đổi các đặc trưng về cùng một phân phối (ví dụ: trung bình = 0, phương sai = 1), giúp mô hình hội tụ tốt hơn và dự đoán chính xác.
    *   *Trường hợp dự phòng (Fallback):* Nếu không tìm thấy file scaler, hệ thống áp dụng công thức toán học:
        $$X_{scaled} = \frac{\ln(1 + X)}{15.0}$$
        Phép biến đổi Logarit này giúp kéo các giá trị đặc trưng mạng có biên độ dao động cực lớn (ví dụ: Flow Duration có thể từ vài micro-giây đến hàng triệu micro-giây) về một khoảng nhỏ hơn, tránh hiện tượng các giá trị lớn lấn át các giá trị nhỏ.

---

## MỤC IV: BỘ CÂU HỎI THƯỜNG GẶP CỦA GIẢI VIÊN (Q&A CHI TIẾT KÈM CODE THAM CHIẾU)

Dưới đây là tập hợp các câu hỏi trọng tâm mà Hội đồng thường chất vấn, đi kèm câu trả lời chi tiết và **đoạn mã nguồn tương ứng trong dự án** để bạn dễ dàng tra cứu, đối chiếu và giải thích trực tiếp trên màn hình code.

---

### Câu 1: Tại sao em lại chọn mô hình mạng CNN-1D cho bài toán phân loại DDoS thay vì Random Forest, SVM hay CNN-2D?
*   **Trả lời:** 
    *   **So với Random Forest/SVM:** Các mô hình học máy truyền thống cần con người can thiệp sâu vào kỹ nghệ đặc trưng và khó phát hiện ra các mối liên kết phụ thuộc có tính chuỗi hoặc mối tương quan phi tuyến phức tạp giữa các đặc trưng dòng chảy mạng. CNN-1D tự động trích xuất các đặc trưng cấp cao thông qua bộ lọc tích chập trượt trên vector dữ liệu.
    *   **So với CNN-2D:** CNN-2D trượt theo 2 hướng (ngang/dọc), chỉ phù hợp cho cấu trúc không gian của ảnh. Đặc trưng mạng của chúng ta là vector bảng 1 chiều. CNN-1D trượt bộ lọc dọc theo vector đặc trưng, giúp phát hiện mối tương quan cục bộ giữa các đặc trưng mạng kế cận một cách tự nhiên và tính toán siêu nhẹ (~35K tham số).
*   **Tham chiếu file nạp mô hình:** [backend/analyzer.py (Dòng 84-114)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L84-L114)
    ```python
    def load_model(self):
        # Tải mô hình 1D-CNN và bộ scaler
        model_path = config.model_path
        model = tf.keras.models.load_model(model_path)
        self.scaler = joblib.load(scaler_path)
        return model
    ```

---

### Câu 2: Từ gói tin thô bắt được ở card mạng, làm cách nào hệ thống biến đổi thành dữ liệu luồng đưa vào mô hình?
*   **Trả lời:** Quy trình gồm 3 bước:
    1.  **Gom luồng (Flow Aggregation):** Sử dụng `scapy` bắt các gói tin. Dùng khóa **5-tuple** `(IP nguồn, IP đích, Port nguồn, Port đích, Giao thức)` để lưu thông số các gói tin thuộc cùng một luồng vào dictionary `active_flows`.
    2.  **Trích xuất đặc trưng:** Định kỳ 5 giây, các luồng được tổng hợp để tính toán 24 đặc trưng thống kê (IAT, packet length, flow duration, flow bytes/s, flow packets/s...).
    3.  **Chuẩn hóa định dạng:** Vector 24 đặc trưng được chuyển thành 82 đặc trưng, chuẩn hóa qua Scaler và reshape thành 3D Tensor `(1, 82, 1)`.
*   **Tham chiếu code gom luồng:** [backend/analyzer.py (Dòng 164-184)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L164-L184)
    ```python
    flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
    rev_key = (dst_ip, src_ip, dst_port, src_port, proto)
    
    with self.lock:
        stats = self.flow_stats[src_ip]
        # ... Cập nhật thống kê tạm thời ...
        if flow_key in self.active_flows:
            flow = self.active_flows[flow_key]
        elif rev_key in self.active_flows:
            flow = self.active_flows[rev_key]
            is_forward = False
        else:
            self._create_flow(flow_key, src_ip, dst_ip, src_port, dst_port, proto, pkt_len, timestamp)
            return
    ```

---

### Câu 3: Tập dữ liệu huấn luyện của em là gì? Tại sao hàm trích xuất chỉ tính 24 đặc trưng nhưng mô hình lại nhận đầu vào tới 82 đặc trưng?
*   **Trả lời:** 
    *   Mô hình huấn luyện trên tập dữ liệu chuẩn **CICDDoS2019** (gồm 82 đặc trưng từ công cụ CICFlowMeter).
    *   Khi chạy Online thời gian thực, việc tính toán toàn bộ 82 đặc trưng bằng Python cho từng luồng mạng sẽ cực kỳ chậm và gây nghẽn. Do đó, hệ thống chỉ trích xuất **24 đặc trưng quan trọng nhất và dễ tính toán nhất**.
    *   Hệ thống dùng hàm `map_features` để tự động sắp xếp 24 đặc trưng này vào đúng tên cột của tập dữ liệu huấn luyện, đồng thời gán giá trị `0` cho 58 cột đặc trưng còn lại, giúp cân bằng hoàn hảo giữa độ chính xác và hiệu năng thời gian thực.
*   **Tham chiếu code ánh xạ:** [backend/analyzer.py (Dòng 429-486)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L429-L486)
    ```python
    def map_features(self, df):
        df_mapped = df.copy()
        df_mapped.rename(columns=col_map, inplace=True)
        # Bù thêm các cột thiếu và gán bằng 0
        for col in full_features_order:
            if col not in df_mapped.columns:
                df_mapped[col] = 0
        to_drop = ['src_ip', 'dst_ip', 'timestamp', ' Timestamp']
        model_features = [f for f in full_features_order if f not in to_drop]
        X = df_mapped[model_features].astype(float).values
        X_reshaped = X.reshape(X.shape[0], X.shape[1], 1)
        return X_reshaped, df_mapped
    ```

---

### Câu 4: Hãy giải thích cơ chế "Skip ML" (Bỏ qua mô hình Học máy) trong hàm `process_and_predict`? Nó mang lại lợi ích gì?
*   **Trả lời:** 
    *   Trong môi trường thực tế, phần lớn thời gian lưu lượng mạng là bình thường (Benign) với mật độ gói cực thấp. Chạy mô hình deep learning CNN cho từng luồng nhỏ này là lãng phí CPU.
    *   Hệ thống thiết lập cơ chế **Skip ML**: Nếu tốc độ gói tin của luồng cực thấp (PPS < 10) và không vi phạm luật Heuristic, hệ thống sẽ bỏ qua việc gọi dự đoán từ TensorFlow và trực tiếp gán nhãn Benign cùng xác suất DDoS thấp.
*   **Tham chiếu code Skip ML:** [backend/analyzer.py (Dòng 355-377)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L355-L377)
    ```python
    if (packets_per_second > 10 or rule_passed):
        skip_ml = False
    
    if skip_ml or not self.model:
        # Bỏ qua ML dự đoán, gán xác suất an toàn tỉ lệ thuận với PPS thấp
        attack_prob = min(0.19, packets_per_second / 500.0)
    else:
        # Gọi mô hình CNN-1D dự đoán
        pred = self.model.predict(X_reshaped, verbose=0)[0]
        attack_prob = float(pred[1]) if len(pred) > 1 else float(pred[0])
    ```

---

### Câu 5: Hệ thống của em kết hợp Luật Heuristic và Học máy (ML) như thế nào? Tại sao không dùng hoàn toàn Học máy?
*   **Trả lời:** Đây là mô hình kết hợp **Hybrid Detection**:
    *   **Luật Heuristic (Tốc độ):** Nhận diện nhanh các đợt flood thô bạo (như UDP flood lượng gói nhỏ, Port scan). Nếu vi phạm luật này (`rule_passed = True`), ngưỡng quyết định tấn công của mô hình sẽ tự động hạ từ `0.70` xuống `0.50` để tăng độ nhạy.
    *   **Mô hình CNN-1D:** Nhận diện các đợt DDoS tinh vi hơn, có lưu lượng trung bình hoặc giả dạng lưu lượng hợp lệ mà Heuristic tĩnh bỏ sót.
    *   Sử dụng hoàn toàn ML sẽ gây độ trễ tính toán khi lưu lượng tăng đột biến. Heuristic giúp lọc thô nhanh chóng trước tiên.
*   **Tham chiếu Heuristic & Ngưỡng động:** [backend/analyzer.py (Dòng 349-354 & 379-384)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L349-L354)
    ```python
    # Luật Heuristic đánh giá nhanh dựa trên tốc độ và kích thước gói tin
    if (packets_per_second > 100 and total_packets_last_10 >= 10):
        if (avg_packet_size < 800 and (mostly_udp or repeated_dst_port)):
            rule_passed = True
        elif (avg_packet_size >= 800 and packets_per_second > 50):
            rule_passed = True

    # Thay đổi ngưỡng động
    threshold = 0.70
    if rule_passed:
        threshold = 0.50 # Hạ ngưỡng để nhạy hơn
    if attack_prob > threshold:
        is_attack = True
    ```

---

### Câu 6: Trong hàm `packet_callback` có dòng mã `flow['tot_fwd_pkts'] += 100` khi phát hiện IP đang flood dữ liệu. Đây là kỹ thuật gì và tại sao em lại dùng nó?
*   **Trả lời:** 
    *   Đây là kỹ thuật **Flush luồng cưỡng bức (Forced Flow Flushing)**.
    *   Thông thường, luồng mạng chỉ đóng và đưa đi dự đoán sau khi đã không hoạt động 5 giây. Nhưng khi bị tấn công DDoS Flood với hàng nghìn gói/giây, đợi 5 giây thì hệ thống đã bị sập.
    *   Do đó, nếu số gói tin từ 1 IP vượt quá 100 gói trong vòng chưa đầy 0.5 giây (dấu hiệu flood cực nhanh), hệ thống tự động cộng ảo `100` vào số gói tiến (`tot_fwd_pkts`). Lập tức luồng này vi phạm điều kiện duy trì và bị đẩy đi phân tích ngay lập tức (trong vòng mili-giây).
*   **Tham chiếu code Flush luồng:** [backend/analyzer.py (Dòng 192-196)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L192-L196)
    ```python
    if stats["packet_count"] > 100:
         # Nếu IP này đang flood, ép luồng này kết thúc sớm để prediction bắt được PPS tổng
         if timestamp - flow['start_ts'] > 0.5:
              flow['tot_fwd_pkts'] += 100 # trick để flush luồng ngay lập tức
    ```

---

### Câu 7: Làm thế nào hệ thống của em thực hiện giảm thiểu tấn công (Mitigation) trên tường lửa pfSense?
*   **Trả lời:** Hệ thống sử dụng thư viện `paramiko` để kết nối **SSH** trực tiếp đến pfSense và chạy lệnh hệ thống:
    `pfctl -t DDoS_Blocked_IPs -T add {IP_tấn_công} && pfctl -k {IP_tấn_công}`
    *   `pfctl -t DDoS_Blocked_IPs -T add`: Thêm IP nguồn tấn công vào bảng danh sách đen (Alias Table) trên pfSense để chặn đứng các gói tin tiếp theo ở tầng network.
    *   `pfctl -k`: Xóa ngay lập tức mọi State kết nối hiện có của IP này trong bảng trạng thái tường lửa, ngăn chặn kẻ tấn công tiếp tục gửi dữ liệu trên các kết nối đã thiết lập từ trước.
*   **Tham chiếu code SSH Block:** [backend/pfsense.py (Dòng 51-83)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/pfsense.py#L51-L83)
    ```python
    def block_ip(self, ip):
        # Thiết lập kết nối SSH
        ssh = paramiko.SSHClient()
        ssh.connect(self.host_ip, username=self.username, password=self.password, timeout=15)
        # Thêm IP vào bảng chặn pfSense và đồng thời ngắt mọi state hiện tại của IP đó
        command = f"pfctl -t DDoS_Blocked_IPs -T add {ip} && pfctl -k {ip}"
        stdin, stdout, stderr = ssh.exec_command(command)
        ssh.close()
        return True
    ```

---

### Câu 8: Nếu file chuẩn hóa dữ liệu `scaler.pkl` bị mất hoặc lỗi, hệ thống xử lý thế nào? Phép biến đổi `np.log1p(X) / 15.0` hoạt động ra sao?
*   **Trả lời:** 
    *   Hệ thống có cơ chế tự phục hồi (Fallback). Nếu lỗi nạp file scaler, hệ thống sử dụng công thức heuristic toán học để tự chuẩn hóa: $X_{scaled} = \frac{\ln(1 + X)}{15.0}$.
    *   Phép tính Logarit tự nhiên giúp nén dải giá trị cực rộng của các đặc trưng mạng (ví dụ: băng thông byte/s từ 0 đến hàng chục megabytes) về một khoảng tuyến tính nhỏ hơn. Việc chia cho `15.0` là hệ số chuẩn hóa thực nghiệm để đưa các giá trị sau khi lấy log về khoảng $[0, 1]$, giúp mô hình học sâu CNN-1D dự đoán chính xác mà không bị tràn số.
*   **Tham chiếu code Fallback Scaler:** [backend/analyzer.py (Dòng 366-370)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L366-L370)
    ```python
    if getattr(self, 'scaler', None) is not None:
        X_scaled = self.scaler.transform(X_2d)
        X_reshaped = X_scaled.reshape(X_reshaped.shape[0], X_reshaped.shape[1], 1)
    else:
        # Fallback heuristic: log scale dữ liệu về khoảng [0, 1]
        X_reshaped = np.log1p(X_reshaped) / 15.0
    ```

---

### Câu 9: Đối với mô hình CNN-1D của em, tại sao kích thước đầu vào là `(None, 82, 1)` và lớp Flatten đầu ra lại có kích thước là `(None, 64)`?
*   **Trả lời:**
    *   `82` là số lượng đặc trưng mạng (chiều dài chuỗi đầu vào), `1` là số kênh (channels).
    *   **Quá trình giảm kích thước:**
        1.  `Conv1D` thứ nhất (Kernel=8, Filters=64): Output = `(None, 75, 64)` vì $82 - 8 + 1 = 75$.
        2.  `MaxPooling1D` thứ nhất (Pool=2): Output = `(None, 37, 64)` vì $\lfloor 75 / 2 \rfloor = 37$.
        3.  `Conv1D` thứ hai (Kernel=16, Filters=32): Output = `(None, 22, 32)` vì $37 - 16 + 1 = 22$.
        4.  `MaxPooling1D` thứ hai (Pool=2): Output = `(None, 11, 32)` vì $\lfloor 22 / 2 \rfloor = 11$.
        5.  `Conv1D` thứ ba (Kernel=3, Filters=16): Output = `(None, 9, 16)` vì $11 - 3 + 1 = 9$.
        6.  `MaxPooling1D` thứ ba (Pool=2): Output = `(None, 4, 16)` vì $\lfloor 9 / 2 \rfloor = 4$.
    *   **Lớp Flatten đầu ra:** Làm phẳng Tensor bằng cách nhân các chiều đặc trưng lại với nhau: $4 \times 16 = 64$. Do đó kích thước đầu ra sau Flatten là `(None, 64)`.

---

### Câu 10: Quy trình khởi chạy toàn bộ hệ thống như thế nào? Tại sao trong file `app.py` lại sử dụng `gevent` và `monkey.patch_all()`?
*   **Trả lời:**
    *   **Quy trình khởi chạy:** Chạy `app.py` -> tự động build code React (nếu thay đổi) -> khởi tạo `PfSenseClient`, `DDoSDetector`, `TrafficAnalyzer` -> khởi chạy 2 thread nền (`AnalyzerThread` bắt gói tin và `UpdaterThread` đọc hàng đợi) -> khởi chạy server Flask phục vụ API và WebSockets.
    *   **Sử dụng Gevent:** WebSockets truyền dữ liệu thời gian thực lên Dashboard sẽ chiếm dụng luồng (thread) liên tục. `gevent` và `monkey.patch_all()` thay đổi các thư viện hệ thống của Python thành phiên bản bất đồng bộ (non-blocking I/O). Giúp Flask phục vụ đồng thời hàng nghìn kết nối mà không bị khóa luồng xử lý.
*   **Tham chiếu code Gevent Patch:** [app/app.py (Dòng 1-5)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/app/app.py#L1-L5)
    ```python
    try:
        from gevent import monkey
        monkey.patch_all() # Thực hiện patch bất đồng bộ non-blocking I/O
    except ImportError:
        pass
    ```

---

### Câu 11: Làm sao hệ thống đảm bảo truyền dữ liệu thời gian thực lên Dashboard Frontend? Có những cơ chế truyền thông nào được dùng giữa Client và Server?
*   **Trả lời:**
    *   **WebSockets (`ws_routes.py`):** Dành cho dữ liệu giám sát trực tiếp (Real-time flows, PPS, BPS, alerts). Tạo kết nối Full-duplex liên tục. Cứ sau mỗi 1.2 giây, Server sẽ gửi trực tiếp (push) dữ liệu thống kê mới nhất xuống Frontend mà không cần Frontend request lại.
    *   **REST API (HTTP GET/POST):** Dành cho thao tác cấu hình tĩnh (whitelist, đổi ngưỡng cảnh báo, nạp logs thủ công, hoặc lấy thông tin từ pfSense).
*   **Tham chiếu code WebSocket Loop:** [backend/routes/ws_routes.py (Dòng 27-36 & 97-98)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/routes/ws_routes.py#L27-L36)
    ```python
    @sock.route('/api/ws')
    def socket_handler(ws):
        logger.info("[WS] Client connected")
        while True:
            try:
                recent_data = detector.get_recent_data(minutes=5)
                # ... Chuẩn bị dữ liệu JSON gửi đi ...
                ws.send(json.dumps(data, cls=NpEncoder))
                time.sleep(1.2) # Gửi cập nhật định kỳ mỗi 1.2 giây
            except Exception as e:
                break
    ```

---

### Câu 12: Trong file `detector.py`, cơ chế Strike Tracker (`_strike_tracker`) hoạt động như thế nào? Mục đích của nó là gì?
*   **Trả lời:**
    *   **Hoạt động:** Khi một dòng chảy mạng bị nghi ngờ là tấn công, hệ thống sẽ lưu lại thời điểm vi phạm. Sử dụng list comprehension để loại bỏ những vi phạm cũ hơn 5 giây: `self._strike_tracker[src_ip] = [t for t in self._strike_tracker[src_ip] if now - t <= 5]`.
    *   **Mục đích:** Hệ thống chỉ thực sự đưa ra cảnh báo và kích hoạt chặn IP khi số lượng vi phạm đạt tối thiểu **3 strikes** trong vòng 5 giây liên tiếp, hoặc nếu mô hình ML trực tiếp khẳng định đó là DDoS. Điều này giúp giảm thiểu việc chặn nhầm (False Positive) do mạng chập chờn tạm thời.
*   **Tham chiếu code Strike:** [backend/detector.py (Dòng 140-154)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/detector.py#L140-L154)
    ```python
    is_suspect = is_attack or (cnn_prob > 0.5 and rule_passed)
    if is_suspect:
        with self.data_lock:
            self._strike_tracker[src_ip].append(now)
            # Giữ lại các strike trong vòng 5 giây qua
            self._strike_tracker[src_ip] = [t for t in self._strike_tracker[src_ip] if now - t <= 5]
            strikes = len(self._strike_tracker[src_ip])
        # ...
        if strikes >= 3 or is_attack:
            self._handle_attack(flow_data)
    ```

---

### Câu 13: Giải thích cơ chế cảnh báo theo tốc độ luồng (`_check_rate`) trong `detector.py`. Tại sao lại cần nó khi đã có mô hình ML và Heuristic?
*   **Trả lời:**
    *   **Hoạt động:** Mỗi khi ghi nhận một kết nối luồng từ một IP nguồn, hệ thống lưu mốc thời gian. Nếu số lượng luồng vượt quá `RATE_ALERT_THRESHOLD` (50 luồng) trong vòng 5 giây, hệ thống sẽ lập tức tạo ra một cảnh báo giả định với xác suất 1.0 và chặn IP.
    *   **Lý do cần thiết:** Các đợt tấn công như TCP SYN Flood, HTTP Flood, hoặc Port Scan tạo ra hàng ngàn kết nối cực nhanh. Nếu nạp từng luồng vào mô hình ML sẽ gây trễ và treo card mạng. Cơ chế giám sát tốc độ sinh luồng tổng thể (`_check_rate`) giúp ngắt IP nguồn tấn công dựa trên hành vi sinh luồng nhanh trước khi nó kịp làm tê liệt server.
*   **Tham chiếu code Rate limit:** [backend/detector.py (Dòng 163-180)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/detector.py#L163-L180)
    ```python
    def _check_rate(self, src_ip, dst_ip, flow_data):
        now = time.time()
        window_start = now - RATE_WINDOW_SECS
        with self.data_lock:
            self._rate_tracker[src_ip].append(now)
            self._rate_tracker[src_ip] = [t for t in self._rate_tracker[src_ip] if t > window_start]
            count = len(self._rate_tracker[src_ip])

        if count > RATE_ALERT_THRESHOLD:
            # Vượt ngưỡng 50 flows/5s, kích hoạt cảnh báo ddos khẩn cấp
            synthetic = dict(flow_data)
            synthetic['probability'] = 1.0
            synthetic['is_attack'] = True
            synthetic['label'] = 'DDoS'
            self._handle_attack(synthetic)
    ```

---

### Câu 14: Tại sao trong hàm `packet_callback` lại có bộ lọc loại bỏ các dải IP đặc biệt như multicast, loopback, Google hay DNS?
*   **Trả lời:**
    *   Khi Scapy hoạt động ở chế độ Promiscuous, nó bắt mọi gói tin đi qua card mạng.
    *   Hệ thống cần lọc bỏ các dải IP này (như `224.*` / `239.*` của multicast, `127.0.0.1` của loopback, các dải IP Google `142.250.*` hay các DNS `8.8.8.8`) để tránh phân tích lưu lượng mạng LAN và lưu lượng nền của hệ thống, giảm báo động giả và tăng hiệu quả tính toán.
*   **Tham chiếu code lọc IP nhiễu:** [backend/analyzer.py (Dòng 133-150)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L133-L150)
    ```python
    if self.detector and src_ip in self.detector.blocked_ips:
        return
    def is_ignored(ip):
        return (
            ip.startswith('224.') or ip.startswith('239.')
            or ip.startswith('127.') or ip == '255.255.255.255'
            or ip.startswith('142.250.') or ip.startswith('216.239.')
            or ip.startswith('34.54.')
        )
    if is_ignored(src_ip) or is_ignored(dst_ip):
        return
    ```

---

### Câu 15: Thread `UpdaterThread` (`detector_updater`) làm nhiệm vụ gì và tại sao lại sử dụng hàng đợi `detector_queue` giữa Analyzer và Detector?
*   **Trả lời:**
    *   **Hoạt động:** Thread `detector_updater` đọc dữ liệu bất đồng bộ từ `detector_queue`. Khi có gói dữ liệu luồng đã dự đoán từ Analyzer, nó lấy ra và cập nhật vào đối tượng `detector` chính để hiển thị UI và chặn IP.
    *   **Lý do sử dụng Queue (Producer-Consumer):**
        *   Bắt gói tin và chạy mô hình CNN-1D của `TrafficAnalyzer` (Producer) yêu cầu độ trễ cực thấp để tránh mất gói (packet loss).
        *   Các tác vụ của `DDoSDetector` (Consumer) liên quan đến I/O chậm như ghi log file và kết nối SSH từ xa tới pfSense (tốn 1-2 giây).
        *   Sử dụng `Queue` giúp hai tiểu trình hoạt động phi chặn (non-blocking). Analyzer dự đoán xong chỉ việc đẩy vào Queue rồi tiếp tục nghe mạng ngay lập tức, không bị treo chờ Detector.
*   **Tham chiếu code Queue Updater:** [backend/utils.py (Dòng 20-33)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/utils.py#L20-L33)
    ```python
    def detector_updater(queue, detector):
        while detector.running:
            try:
                # Đọc bất đồng bộ từ hàng đợi, thời gian chờ tối đa 0.1 giây
                features, is_attack, priority = queue.get(timeout=0.1)
                detector.add_sample(features, is_attack)
                queue.task_done()
            except Empty:
                continue
    ```

---

### Câu 16: Module `pfsense.py` kết nối và chặn IP như thế nào? Lệnh `pfctl -t DDoS_Blocked_IPs -T add {ip}` hoạt động ra sao trên pfSense?
*   **Trả lời:**
    *   **Phương thức kết nối:** Hệ thống dùng thư viện `paramiko` thiết lập kết nối SSH bằng tài khoản admin/mật khẩu trực tiếp vào pfSense.
    *   **Hoạt động của `pfctl`:** Tường lửa pf trên pfSense cho phép quản lý danh sách IP thông qua các bảng động (Tables). Hệ thống thực hiện gửi lệnh SSH `pfctl -t DDoS_Blocked_IPs -T add {ip}` để thêm IP nguồn tấn công vào bảng `DDoS_Blocked_IPs`. Tường lửa pfSense đã được thiết lập luật chặn từ trước cho bảng này, giúp chặn đứng gói tin tức thì.
*   **Tham chiếu code SSH Command:** [backend/pfsense.py (Dòng 67-74)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/pfsense.py#L67-L74)
    ```python
    # Gửi lệnh SSH sang pfSense
    command = f"pfctl -t DDoS_Blocked_IPs -T add {ip} && pfctl -k {ip}"
    stdin, stdout, stderr = ssh.exec_command(command)
    error = stderr.read().decode()
    ```

---

### Câu 17: Tại sao lại kết hợp lệnh chặn trên pfSense với lệnh `pfctl -k {ip}`? Chỉ chặn IP thôi chưa đủ sao?
*   **Trả lời:**
    *   pfSense là tường lửa Stateful (kiểm soát trạng thái). Khi một kết nối (session) TCP/UDP đã được thiết lập, tường lửa ghi nhận nó vào bảng State Table.
    *   Theo nguyên lý của Stateful Firewall, các gói tin thuộc kết nối đã có trạng thái hợp lệ sẽ **đi thẳng qua tường lửa mà không cần kiểm tra lại các luật chặn mới**.
    *   Do đó, nếu chỉ chặn IP, kẻ tấn công vẫn tiếp tục gửi dữ liệu trên kết nối cũ. Lệnh `pfctl -k {ip}` (kill state) được gọi để xóa bỏ hoàn toàn trạng thái kết nối cũ của IP đó, buộc mọi gói tin sau đó phải đi qua quy tắc kiểm tra mới và bị chặn lại.
*   **Tham chiếu code:** Xem đoạn code ở **Câu 16** (lệnh nối tiếp bằng toán tử `&& pfctl -k {ip}`).

---

### Câu 18: Front-end React được đóng gói và tích hợp với Back-end Flask như thế nào? Cơ chế build tự động hoạt động ra sao?
*   **Trả lời:**
    *   Hệ thống thiết kế theo mô hình Monolith. Khi chạy `app.py`, hàm `build_frontend()` sẽ kiểm tra sự thay đổi của các file React trong thư mục `src/` bằng cách tính toán mã băm MD5.
    *   Nếu phát hiện thay đổi hoặc chạy lần đầu, hệ thống thực hiện chạy lệnh biên dịch `npm run build` để sinh các file tĩnh tối ưu (HTML/JS/CSS) vào thư mục `dist_web`.
    *   Flask nạp thư mục tĩnh `static_folder="../dist_web"` để trực tiếp truyền tải giao diện UI cho người dùng ở cổng 5000.
*   **Tham chiếu code build Frontend:** [app/app.py (Dòng 97-120)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/app/app.py#L97-L120)
    ```python
    # Nếu mã băm nguồn đổi hoặc lần chạy đầu, tiến hành build React sang file tĩnh
    if current_hash == old_hash and os.path.exists(dist_dir):
        logger.info("Frontend source unchanged. Skipping build (using cached dist).")
        return
    logger.info("Frontend source changed or first run. Building...")
    subprocess.run(['npm', 'install'], cwd=root_dir, check=True)
    subprocess.run(['npm', 'run', 'build'], cwd=root_dir, check=True)
    ```

---

### Câu 19: Làm thế nào hệ thống giải quyết vấn đề quá tải bộ nhớ RAM khi phải lưu trữ nhật ký dữ liệu dòng chảy mạng chạy liên tục 24/7?
*   **Trả lời:**
    *   Hệ thống áp dụng cơ chế **Giới hạn thời gian lưu trữ dữ liệu (Data Retention)**.
    *   Sau mỗi lần cập nhật dữ liệu luồng vào dataframe `traffic_data` trong bộ nhớ RAM, hệ thống tính toán thời điểm `cutoff` bằng thời gian hiện tại trừ đi 10 phút. Các bản ghi cũ hơn mốc `cutoff` sẽ bị loại bỏ hoàn toàn khỏi dataframe.
    *   Điều này giúp dung lượng bộ nhớ RAM của hệ thống luôn được giới hạn ổn định, không bị rò rỉ hay phình to theo thời gian.
*   **Tham chiếu code Data Retention:** [backend/detector.py (Dòng 200-203)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/detector.py#L200-L203)
    ```python
    # Loại bỏ các dữ liệu lưu tạm cũ hơn 10 phút để tránh tràn bộ nhớ RAM
    cutoff = time.time() - (10 * 60)
    self.traffic_data = self.traffic_data[self.traffic_data['timestamp'] > cutoff]
    ```

---

### Câu 20: Em đã tích hợp chỉ số phần cứng (CPU) vào quá trình ra quyết định phát hiện DDoS như thế nào? Tại sao lại cần sự đóng góp này?
*   **Trả lời:**
    *   **Cơ chế tích hợp:** Hệ thống sử dụng thư viện `psutil` để liên tục thu thập chỉ số tải CPU. Chúng ta duy trì một hàng đợi vòng tròn (`collections.deque`) lưu lịch sử tải CPU để tính toán tốc độ tăng trưởng tải (`cpu_change`).
    *   **Nguyên lý đóng góp:**
        1.  **Hạ ngưỡng quyết định động (Dynamic Thresholding):** Khi phát hiện CPU quá tải (>70%) hoặc tăng vọt đột ngột (>15% trong thời gian ngắn), hệ thống sẽ chủ động hạ ngưỡng chặn DDoS đi `0.15` (Ví dụ: từ `0.70` xuống `0.55`). Lúc này hệ thống nhạy bén hơn, sẵn sàng ngăn chặn sớm các luồng dữ liệu đáng ngờ.
        2.  **Cộng hưởng xác suất (Probability Boosting):** Nếu CPU tăng cao đồng thời mạng có lưu lượng đáng kể, hệ thống sẽ cộng thêm một lượng xác suất đóng góp `cpu_factor` (tỉ lệ với mức độ tăng của CPU) vào kết quả dự đoán của mô hình AI, phản ánh đúng thực trạng tài nguyên ATM/Server đang bị cạn kiệt do xử lý luồng tấn công.
        3.  **Tự động bật ML dự đoán:** Ngay cả khi lưu lượng mạng chưa vượt quá ngưỡng lớn, nếu CPU bỗng dưng tăng cao kết hợp có lưu lượng mạng đáng kể (>5 PPS), hệ thống sẽ không bỏ qua ML (không skip ML) để tiến hành quét sâu, phát hiện các đợt DDoS thông minh tốc độ thấp (Low-rate DDoS).
*   **Tham chiếu code tích hợp CPU:** [backend/analyzer.py (Dòng 301-318 & Dòng 380-392)](file:///d:/3.%20PTIT/1.%20HK2%2025-26/4.%20ATM%20NC/DoAn/BaoCao/Code_DDoS_ATM_NC/Code_ATMNC/backend/analyzer.py#L301-L318)
    ```python
    # 1. Đo lường tải CPU và tốc độ tăng trưởng
    cpu_usage = psutil.cpu_percent(interval=None)
    self.cpu_history.append(cpu_usage)
    if len(self.cpu_history) > 1:
        cpu_change = self.cpu_history[-1] - self.cpu_history[0]
    cpu_high = cpu_usage > 70.0 or (cpu_change > 15.0 and cpu_usage > 45.0)

    # 2. Điều chỉnh ngưỡng và xác suất dự đoán dựa trên tài nguyên
    if cpu_high:
        threshold = max(0.30, threshold - 0.15)
        if packets_per_second > 10:
            cpu_factor = ((cpu_usage - 45.0) / 100.0) * 0.20
            # Cộng dồn hệ số thay đổi CPU
            if cpu_change > 0:
                cpu_factor += (cpu_change / 100.0) * 0.10
            attack_prob = min(0.99, attack_prob + cpu_factor)
    ```

---
*Báo cáo được biên soạn chi tiết dựa trên mã nguồn thực tế của hệ thống.*
*Chúc bạn có một buổi bảo vệ đồ án thành công tốt đẹp!*
