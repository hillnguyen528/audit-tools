# audit-tools

Bộ script nhỏ để kiểm tra (audit) máy Windows. Hiện có:

| Thư mục | Script | Dùng để |
|---|---|---|
| [`usb/`](usb/) | `UsbReport.ps1` | **1 lệnh** in báo cáo đầy đủ lịch sử USB đã từng cắm vào máy (đọc dấu vết Windows tự ghi sẵn, không cần cài trước). |
| [`usb/`](usb/) | `UsbLogger.ps1` | Cài một tác vụ chạy ngầm ghi log **mỗi lần** cắm/rút USB từ nay về sau, để đếm chính xác. |

> ⚠️ Chỉ dùng trên máy của bạn hoặc máy bạn được giao quyền kiểm tra. Cả hai script chỉ **đọc** dữ liệu
> (riêng `UsbLogger.ps1 -Install` có tạo 1 Scheduled Task và 1 thư mục log, gỡ được bằng `-Uninstall`).

Yêu cầu: Windows 10/11 (hoặc Windows Server 2016+), Windows PowerShell 5.1 có sẵn. Không cần cài thêm gì.

---

## 1. UsbReport.ps1 — báo cáo lịch sử USB (1 file, 1 lệnh)

### Cách dùng

1. Tải file `usb/UsbReport.ps1` về máy Windows (ví dụ để ở `Downloads`).
2. Mở **PowerShell** (hoặc CMD) tại thư mục đó, chạy:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1
   ```

3. Bấm **Yes** khi Windows hỏi quyền Admin (UAC). Một cửa sổ PowerShell mới (quyền Admin) mở ra và in báo cáo.
4. Báo cáo cũng được lưu thành file `USB_Report_<ngày>_<giờ>.txt` trên **Desktop**.

Tuỳ chọn:

```powershell
# Hiện 200 sự kiện gần nhất ở dòng thời gian (mặc định 50)
powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1 -Timeline 200

# Không tự xin quyền Admin (báo cáo sẽ thiếu phần event log)
powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1 -NoElevate
```

Nếu file tải từ Internet bị chặn ("file is not digitally signed"), chạy thêm `Unblock-File .\UsbReport.ps1` trước.

```powershell
# In màn hình không dấu / ép in có dấu / không tự mở Notepad
powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1 -NoDiacritics
powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1 -Unicode
powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1 -NoOpen
```

**Hiển thị tiếng Việt:**

- **Cửa sổ PowerShell cũ (màu xanh, conhost):** font mặc định thường thiếu chữ tiếng Việt có dấu, nên chữ hiện
  thành ô vuông hoặc dấu `?`. Vì vậy script tự **in màn hình KHÔNG DẤU** và **tự mở file `.txt` CÓ DẤU bằng Notepad**.
- **Windows Terminal, PowerShell ISE, VS Code:** in màn hình có dấu bình thường.
  Script nhận biết qua biến `WT_SESSION` / `TERM_PROGRAM` / tên host.
- **File không có BOM UTF-8:** Windows PowerShell 5.1 đọc file không có BOM theo bảng mã ANSI, làm vỡ mọi chữ có dấu
  (hay gặp khi copy nội dung từ GitHub rồi lưu bằng Notepad). Script tự phát hiện và đọc lại chính nó theo UTF-8.
- **File `.txt`** trên Desktop luôn lưu UTF-8 có dấu đầy đủ.

### Nội dung báo cáo

| Mục | Nội dung |
|---|---|
| Tóm tắt | Số ổ USB khác nhau từng cắm, số thiết bị USB khác, số thiết bị đang cắm, **tổng số lần cắm** |
| Phạm vi dữ liệu | Mỗi event log đang bật/tắt, có bao nhiêu event, event cũ nhất từ ngày nào |
| A | **Số lần cắm từng ổ USB**: hãng, model, serial, dung lượng, lần đầu, lần cuối |
| B | Tất cả ổ USB từng cắm vào máy: ngày cài lần đầu, lần cắm cuối, lần rút cuối, đang cắm hay không |
| C | Các thiết bị USB khác (chuột, bàn phím, điện thoại, webcam…): VID:PID, serial, các mốc thời gian |
| D | Số lần mỗi thiết bị USB được Windows khởi động (Kernel-PnP 400/410) |
| E | Số lần cắm USB mọi loại (chỉ có nếu log DriverFrameworks đã được bật từ trước) |
| F | Lần đầu cài driver cho từng thiết bị (setupapi.dev.log) |
| G | Dữ liệu của `UsbLogger.ps1` (nếu đã cài) |
| H | Dòng thời gian các sự kiện gần nhất, gộp từ mọi nguồn |

### Cơ chế hoạt động

Windows **không có bộ đếm "đã cắm USB bao nhiêu lần"**, nhưng tự động để lại dấu vết ở nhiều nơi
**mà không cần bật gì**. Script đọc và gộp các nguồn đó lại:

| Nguồn | Windows tự ghi? | Script lấy được gì | Cách đọc trong script |
|---|---|---|---|
| Cây thiết bị PnP / Registry `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` và `...\Enum\USB` | ✅ mặc định | Danh sách **mọi** thiết bị USB từng cắm (cả thiết bị đã rút), tên, VID:PID, serial | `Get-PnpDevice` (lọc `USBSTOR\*`, `USB\*`) |
| Thuộc tính thiết bị `DEVPKEY_Device_FirstInstallDate`, `LastArrivalDate`, `LastRemovalDate` | ✅ mặc định | Ngày cài lần đầu, lần cắm cuối, lần rút cuối | `Get-PnpDeviceProperty` |
| Event log `Microsoft-Windows-Partition/Diagnostic`, ID **1006** | ✅ mặc định (Win10 1607+) | **Từng lần** cắm/rút ổ lưu trữ: hãng, model, serial, dung lượng | `Get-WinEvent`, lọc `BusType = 7` (USB). `Capacity > 0` = cắm, `Capacity = 0` = rút |
| Event log `Microsoft-Windows-Kernel-PnP/Configuration`, ID **400/410** | ✅ mặc định | Thiết bị được cấu hình (400) / khởi động (410) | `Get-WinEvent`, lọc `DeviceInstanceId` bắt đầu bằng `USB` |
| Event log `Microsoft-Windows-DriverFrameworks-UserMode/Operational`, ID **2003** | ❌ mặc định **tắt** | Từng lần cắm USB mọi loại | `Get-WinEvent` (chỉ có dữ liệu nếu đã bật) |
| File `C:\Windows\INF\setupapi.dev.log` | ✅ mặc định | Thời điểm cắm **lần đầu** mỗi thiết bị (lúc Windows cài driver) | Đọc file, tìm dòng `>>> [Device Install (Hardware initiated) - USB...]` và `Section start <thời gian>` ngay sau |
| `C:\ProgramData\UsbLogger\usb_log.csv` | ❌ chỉ có khi cài `UsbLogger.ps1` | Từng lần cắm/rút/gán ổ, user đang đăng nhập | `Import-Csv` |

Các bước xử lý:

1. **Tự nâng quyền:** nếu chưa phải Admin, script chạy lại chính nó bằng `Start-Process -Verb RunAs`, vì event log cần quyền Admin.
2. **Tách thông tin từ Instance ID:** ví dụ `USB\VID_0781&PID_5581\4C530001231122` → VID:PID `0781:5581`, serial `4C530001231122`.
   Nếu phần cuối có dấu `&` (ví dụ `6&2a3b4c5&0`), đó là ID Windows tự sinh, nghĩa là thiết bị **không có serial thật** (ghi `(không có)`).
3. **Bỏ trùng:**
   - Thiết bị gộp nhiều chức năng (có `&MI_xx` trong ID) chỉ tính thiết bị cha.
   - Bỏ `ROOT_HUB` (hub trong mainboard).
   - Event 1006 cùng ổ, cùng loại (cắm/rút), cách nhau < 10 giây được gộp làm 1.
4. **Đếm:** nhóm theo (model, serial) hoặc Instance ID để ra số lần cắm, lần đầu, lần cuối.
5. **Xuất:** in ra màn hình và ghi file `.txt` (UTF-8) lên Desktop.

### Giới hạn

- **Số lần cắm** chỉ đếm được **trong khoảng thời gian event log còn giữ**. Log có dung lượng cố định, đầy thì Windows ghi đè event cũ (thường còn vài tuần đến vài tháng). Xem mục *Phạm vi dữ liệu* trong báo cáo.
- Mục B/C (registry) liệt kê **mọi** thiết bị từng cắm từ khi cài Windows, nhưng chỉ có **lần đầu / lần cuối**, không có số lần.
- Mục D có thể đếm cả lần bật máy khi thiết bị đang cắm sẵn, chỉ nên dùng để tham khảo.
- Người có quyền Admin có thể xoá event log hoặc registry. Script chỉ đọc những gì còn lại.

---

## 2. UsbLogger.ps1 — ghi log mỗi lần cắm/rút USB

Dùng khi muốn **đếm chính xác từ nay về sau** (không phụ thuộc thời gian giữ event log).

### Cách dùng

Mở PowerShell **bằng quyền Administrator** tại thư mục chứa script:

```powershell
Set-ExecutionPolicy -Scope Process Bypass    # cho phép chạy script trong cửa sổ này

.\UsbLogger.ps1               # chạy thử ở chế độ hiện cửa sổ, cắm/rút USB để xem, Ctrl+C để dừng
.\UsbLogger.ps1 -Install      # cài: chạy ngầm, tự khởi động cùng Windows
.\UsbLogger.ps1 -Report       # xem số lần cắm của từng thiết bị + 20 sự kiện gần nhất
.\UsbLogger.ps1 -Uninstall    # gỡ tác vụ, giữ lại file log
.\UsbLogger.ps1 -Uninstall -RemoveLogs   # gỡ tác vụ và xoá luôn log
```

File log: `C:\ProgramData\UsbLogger\usb_log.csv` (mở bằng Excel được). Mỗi dòng gồm:

| Cột | Ý nghĩa |
|---|---|
| `Time` | Thời điểm |
| `Kind` | `CONNECT` (cắm), `DISCONNECT` (rút), `MOUNT` (gán ký tự ổ), `START`/`STOP` (logger bật/tắt), `ERROR` |
| `Name`, `Manufacturer` | Tên và hãng thiết bị |
| `VID`, `PID`, `Serial` | Mã nhà sản xuất, mã sản phẩm, số serial (`(none)` nếu thiết bị không có serial) |
| `User` | User đang đăng nhập lúc cắm |
| `Extra` | Với `MOUNT`: loại ổ, hệ thống file, dung lượng, serial volume |
| `DeviceID` | Instance ID đầy đủ của Windows |

`UsbReport.ps1` cũng tự đọc file log này (mục G).

### Cơ chế hoạt động

1. **Theo dõi sự kiện bằng WMI** (`Register-CimIndicationEvent`) với 3 truy vấn:
   - `__InstanceCreationEvent WITHIN 2 ... Win32_PnPEntity` có `PNPDeviceID LIKE 'USB\%'` → thiết bị USB **được cắm**.
   - `__InstanceDeletionEvent` (tương tự) → thiết bị USB **bị rút**.
   - `Win32_VolumeChangeEvent WHERE EventType = 2` → có **ổ đĩa mới được gán ký tự** (E:, F:…). Script tra thêm `Win32_LogicalDisk` để lấy nhãn ổ, hệ thống file, dung lượng, serial volume.
2. **Vòng lặp** `Wait-Event` nhận từng sự kiện, bỏ các thiết bị con `&MI_xx` để mỗi thiết bị chỉ tính 1 lần, rồi ghi một dòng CSV (`Export-Csv -Append`).
3. **`-Install`:**
   - Tạo `C:\ProgramData\UsbLogger\` và **khoá quyền thư mục** bằng `icacls`: chỉ `SYSTEM` và `Administrators` được ghi, `Users` chỉ được đọc. Vì tác vụ chạy dưới quyền SYSTEM, nếu user thường sửa được script thì sẽ chiếm được quyền SYSTEM.
   - Chép script vào thư mục đó.
   - Tạo Scheduled Task `UsbLogger`: chạy lúc **khởi động máy**, dưới tài khoản **SYSTEM**, ẩn cửa sổ, không giới hạn thời gian chạy, tự chạy lại sau 1 phút nếu bị tắt.
   - Bật thêm log có sẵn của Windows `DriverFrameworks-UserMode/Operational` (xem trong Event Viewer, ID 2003/2100 khi cắm, 2102 khi rút).
4. **`-Report`:** đọc CSV, nhóm các dòng `CONNECT` theo (VID, PID, Serial) để ra số lần cắm, lần đầu, lần cuối.

### Giới hạn

- Chỉ ghi từ lúc cài trở đi.
- WMI kiểm tra theo chu kỳ 2 giây (`WITHIN 2`): cắm rồi rút ngay trong khoảng đó có thể bị sót.
- File log không tự xoay vòng (mỗi dòng rất nhỏ, dùng nhiều năm vẫn ổn).
- Người có quyền Admin vẫn có thể tắt tác vụ hoặc xoá log.

---

## Kiểm tra thủ công (không dùng script)

| Muốn xem | Cách |
|---|---|
| Thiết bị USB đang cắm | Device Manager → View → **Show hidden devices** (thiết bị mờ = từng cắm, đã rút) |
| Ổ USB từng cắm | `regedit` → `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` |
| Từng lần cắm ổ USB | Event Viewer → Applications and Services Logs → Microsoft → Windows → **Partition** → Diagnostic, ID 1006 |
| Lần đầu cắm | Mở `C:\Windows\INF\setupapi.dev.log`, tìm `USBSTOR` |
