# audit-tools

Bộ script nhỏ để kiểm tra (audit) máy tính và mạng đang kết nối. Hiện có:

| Thư mục | Script | Dùng để |
|---|---|---|
| [`usb/`](usb/) | `UsbReport.ps1` | **1 lệnh** in báo cáo đầy đủ lịch sử USB đã từng cắm vào máy (đọc dấu vết Windows tự ghi sẵn, không cần cài trước). |
| [`usb/`](usb/) | `UsbLogger.ps1` | Cài một tác vụ chạy ngầm ghi log **mỗi lần** cắm/rút USB từ nay về sau, để đếm chính xác. |
| [`network/`](network/) | `netcheck.py` | **1 lệnh** kiểm tra mạng đang kết nối: gateway, DNS, DHCP, captive portal, đoán hãng firewall/router, cổng quản trị đang mở, trang web quản trị, **phiên bản firmware & lỗ hổng đã biết (CVE)**, ghi chú bảo mật. |

> ⚠️ Chỉ dùng trên máy / mạng của bạn hoặc nơi bạn được giao quyền kiểm tra. Các script USB chỉ **đọc** dữ liệu
> (riêng `UsbLogger.ps1 -Install` có tạo 1 Scheduled Task và 1 thư mục log, gỡ được bằng `-Uninstall`).
> `netcheck.py` chỉ kết nối tới **đúng 1 IP gateway** (không quét cả mạng), nhưng vẫn là thao tác dò cổng:
> chỉ chạy trên mạng bạn được phép kiểm tra.

Yêu cầu:

- Script USB: Windows 10/11 (hoặc Windows Server 2016+), Windows PowerShell 5.1 có sẵn. Không cần cài thêm gì.
- `netcheck.py`: Python 3.8+ (chỉ dùng thư viện chuẩn), chạy trên **macOS, Linux, Windows**. Không cần `pip install`.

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

## 3. netcheck.py — kiểm tra mạng đang kết nối (gateway, firewall, captive portal)

Dùng khi vừa vào một mạng (công ty, khách sạn, quán cà phê, Wi-Fi khách…) và muốn biết nhanh:
router/firewall là hãng gì, trang quản trị ở đâu, có cổng quản trị nguy hiểm nào mở cho cả LAN không,
firmware đang chạy phiên bản nào và **dính những CVE nào**, và mạng có captive portal (trang đăng nhập bắt buộc) hay không.

### Cách dùng

```bash
python3 network/netcheck.py                     # kiểm tra đầy đủ
python3 network/netcheck.py --json              # xuất JSON (để lưu / xử lý tiếp)
python3 network/netcheck.py --no-public-ip      # không gọi dịch vụ ngoài để lấy IP public
python3 network/netcheck.py --gateway 192.168.1.1   # kiểm tra IP khác thay vì default gateway
python3 network/netcheck.py --timeout 1         # timeout mỗi kết nối (giây, mặc định 2)
python3 network/netcheck.py --online-oui        # tra hãng theo MAC qua api.macvendors.com nếu bảng nội bộ không có
python3 network/netcheck.py --online-cve        # tra thêm CVE mới nhất trên NVD (khuyên dùng)
python3 network/netcheck.py --fw-version 6.48.6 # tự nhập phiên bản khi thiết bị không để lộ
python3 network/netcheck.py --no-vuln           # bỏ qua phần dò phiên bản & CVE
```

Trên Windows dùng `py network\netcheck.py` hoặc `python network\netcheck.py`. Không cần quyền Admin/root.

| Tuỳ chọn | Ý nghĩa |
|---|---|
| `--gateway IP` | IP cần kiểm tra. Mặc định tự lấy default gateway của máy. |
| `--timeout N` | Timeout mỗi kết nối TCP, tính bằng giây (mặc định `2`). Riêng phần đọc trang web dùng `N + 3`. |
| `--no-public-ip` | Không gọi `api.ipify.org`. |
| `--online-oui` | Nếu MAC gateway không có trong bảng OUI nội bộ, tra qua `api.macvendors.com` (chỉ gửi **3 byte đầu** của MAC, không gửi cả MAC). Mặc định tắt. |
| `--json` | In toàn bộ kết quả dạng JSON thay vì báo cáo chữ. |
| `--online-cve` | Ngoài bảng CVE có sẵn, tra thêm **NVD** (cơ sở dữ liệu CVE của NIST) để lấy CVE mới nhất. Chỉ gửi tên sản phẩm (vd `RouterOS`), không gửi IP / MAC / phiên bản. Mặc định tắt. |
| `--fw-version [SP:]VER` | Tự nhập phiên bản khi script không dò ra (nhiều thiết bị cấu hình tốt sẽ giấu phiên bản). Ví dụ `6.48.6` (khi đã nhận ra MikroTik), `routeros:7.15.3`, `reyeeos:1.300.1422`, `openssh:8.9p1`. |
| `--no-vuln` | Bỏ qua phần dò phiên bản (MNDP, SNMP, banner, trang đăng nhập) và đối chiếu CVE. |

### Ví dụ kết quả

```text
========================================================================
 MẠNG HIỆN TẠI
========================================================================
  Hệ điều hành          : Darwin
  Interface             : en0
  IP máy này            : 192.168.88.50
  Gateway               : 192.168.88.1
  DNS                   : 8.8.8.8, 8.8.4.4
  DHCP dhcp_server      : 192.168.88.1
  DHCP subnet_mask      : 255.255.255.0
  DHCP lease_seconds    : 600

========================================================================
 CAPTIVE PORTAL (trang đăng nhập bắt buộc)
========================================================================
  Apple      HTTP 200  OK
  Google     HTTP 204  OK
  Microsoft  HTTP 200  OK

  => KHÔNG có captive portal.

========================================================================
 FIREWALL / ROUTER 192.168.88.1
========================================================================
  MAC                   : 74:4D:28:xx:xx:xx
  Hãng theo MAC         : MikroTik
  Đoán hãng             : MikroTik RouterOS
    - MAC thuộc hãng MikroTik
    - cổng 8291 (Winbox) mở -> MikroTik

  Cổng đang mở:
       53/tcp  DNS
      443/tcp  HTTPS (web quản trị / VPN?)
     2000/tcp  MikroTik Bandwidth Test
     8291/tcp  MikroTik Winbox

  Trang web quản trị:
    - Cổng 443:
        TLS     : lỗi bắt tay (TLS_ALERT_HANDSHAKE_FAILURE)
        => Cổng mở nhưng không vào được bằng trình duyệt.

========================================================================
 GHI CHÚ BẢO MẬT
========================================================================
  - Winbox (8291) mở cho cả LAN: nên giới hạn IP quản trị và cập nhật RouterOS (từng có lỗ hổng CVE-2018-14847).
  - MikroTik Bandwidth Test (2000) đang mở: tắt nếu không dùng.
```

Phần lỗ hổng khi đã biết phiên bản (ví dụ chạy `--fw-version 6.48.6 --online-cve` với router MikroTik ở trên):

```text
========================================================================
 PHIÊN BẢN & LỖ HỔNG ĐÃ BIẾT (CVE)
========================================================================
  Nguồn đã thử:
    - MNDP: không trả lời
    - SNMP 'public': không trả lời

  Phiên bản phát hiện:
    - MikroTik RouterOS 6.48.6  (từ nhập tay (--fw-version))

  CVE khớp phiên bản (bảng offline, cập nhật 2026-12):
    [HIGH      8.2] CVE-2026-67277  -> vá ở 6.49.21 / 7.23.4 / 7.24.2
        Bandwidth Test (btest): client chưa xác thực chạy được bài test UDP, rò rỉ bộ nhớ kernel.
    [CRITICAL  9.1] CVE-2023-30799  -> vá ở 6.49.7
        Leo thang admin -> super-admin qua Winbox/HTTP, chạy được mã tuỳ ý (cần tài khoản admin).
    [MEDIUM    5.4] CVE-2024-54772  -> vá ở 6.49.18 / 7.18
        Winbox: dò được tên tài khoản hợp lệ.
    [CRITICAL  9.8] CVE-2026-86060  -> vá ở 6.49.21 / 7.23.4 / 7.24.2   [dịch vụ liên quan đang đóng từ LAN]
        Lỗi xử lý tên đăng nhập SSH cho phép leo thang đặc quyền, không cần đăng nhập trước.
    ...

  => Nâng cấp lên RouterOS 6.49.21 (long-term v6), 7.23.4 (long-term v7) hoặc 7.24.2+ (stable).

  NVD (routeros 6.48.6):
    [CRITICAL  9.2] CVE-2026-86060  (đã có ở trên)
    [HIGH      7.5] CVE-2018-5951
        An issue was discovered in Mikrotik RouterOS. Crafting a packet that has a size of 1 byte ...
    ...
```

CVE được xếp theo: dịch vụ liên quan **đang mở từ LAN** lên trước, rồi theo điểm CVSS. CVE có ghi
`[dịch vụ liên quan đang đóng từ LAN]` vẫn là lỗ hổng của phiên bản đó, nhưng từ máy đang chạy script chưa chạm tới được.

### Nội dung báo cáo

| Mục | Nội dung |
|---|---|
| Mạng hiện tại | Hệ điều hành, interface, IP máy, default gateway, DNS server, thông tin DHCP (DHCP server, subnet mask, domain, thời gian lease), IP public |
| Captive portal | Kết quả gọi 3 URL kiểm tra kết nối của Apple / Google / Microsoft, URL trang đăng nhập nếu bị chuyển hướng, DHCP option 114 |
| Firewall / router | MAC gateway, hãng theo MAC, **hãng đoán được** kèm bằng chứng |
| Cổng đang mở | Các cổng quản trị / dịch vụ hay gặp trên router & firewall đang mở trên gateway |
| Trang web quản trị | Với mỗi cổng web: phiên bản TLS, chứng chỉ (subject, issuer, ngày hết hạn), URL, mã HTTP, header `Server`, tiêu đề trang, chuyển hướng |
| Phiên bản & lỗ hổng (CVE) | Nguồn đã thử (MNDP, SNMP, banner, trang đăng nhập), model, **phiên bản firmware**, danh sách CVE khớp phiên bản (mức độ, điểm CVSS, bản đã vá, mô tả), bản nên nâng cấp, kết quả NVD nếu dùng `--online-cve` |
| Ghi chú bảo mật | Telnet/FTP mở, Winbox/RouterOS API mở cho LAN, trang quản trị qua HTTP không mã hoá, TLS 1.0/1.1 lỗi thời, SNMP `public`, MNDP lộ phiên bản… |

### Cơ chế hoạt động

1. **Lấy thông tin mạng bằng lệnh có sẵn của hệ điều hành:**

   | Thông tin | macOS | Linux | Windows |
   |---|---|---|---|
   | Default gateway, interface | `route -n get default` | `ip route show default` | `Get-NetRoute 0.0.0.0/0` (dự phòng `route print`) |
   | DNS | `scutil --dns` | `resolvectl dns` hoặc `/etc/resolv.conf` | `Get-DnsClientServerAddress` |
   | DHCP | `ipconfig getpacket <iface>` (kể cả option 114) | — | `Win32_NetworkAdapterConfiguration` |
   | MAC gateway | `ping` 1 gói rồi `arp -n` | `ping` 1 gói rồi `arp -n` | `ping` 1 gói rồi `arp -a` |

   IP máy được lấy bằng cách `connect()` một socket UDP tới `8.8.8.8:53` rồi đọc IP nguồn (không gửi gói tin nào).

2. **Captive portal:** gửi HTTP (không theo chuyển hướng) tới:
   - `http://captive.apple.com/hotspot-detect.html` → mong đợi `200` + chữ `Success`
   - `http://connectivitycheck.gstatic.com/generate_204` → mong đợi `204`
   - `http://www.msftconnecttest.com/connecttest.txt` → mong đợi `200` + `Microsoft Connect Test`

   Nếu bị trả về `3xx` kèm `Location` → **có captive portal** (in URL). Nếu mã/nội dung khác mong đợi → mạng đang chặn hoặc sửa nội dung.
   Trên macOS còn đọc thêm **DHCP option 114** (RFC 8910, URL captive portal do DHCP cấp).

3. **Hãng theo MAC:** so 3 byte đầu MAC (OUI) với bảng nội bộ (MikroTik, Fortinet, Ubiquiti, Sophos, Palo Alto, DrayTek, Cisco Meraki, Netgate).
   Nếu bit "locally administered" bật → MAC ngẫu nhiên/tự đặt, không xác định được hãng.

4. **Dò cổng trên gateway** (TCP connect, 16 luồng song song), chỉ các cổng sau:

   `21` FTP · `22` SSH · `23` Telnet · `53` DNS · `80` / `443` / `4433` / `4443` / `8080` / `8443` / `8888` / `9443` web ·
   `541` Fortinet FGFM · `1723` PPTP · `2000` MikroTik Bandwidth Test · `4444` Sophos UTM WebAdmin ·
   `8090` Sophos captive portal · `8291` MikroTik Winbox · `8728` / `8729` MikroTik API · `10443` Fortinet SSL-VPN

5. **Đọc trang web quản trị:** với mỗi cổng web đang mở, thử TLS trước (bỏ kiểm tra chứng chỉ, chấp nhận cả TLS 1.0 / cipher cũ vì router cũ hay dùng),
   lấy phiên bản TLS và chứng chỉ, rồi `GET /`. Nếu TLS lỗi thì thử HTTP thường.

6. **Đoán hãng:** gom bằng chứng từ MAC, cổng đặc trưng (8291 → MikroTik, 4444 → Sophos, 541/10443 → Fortinet) và từ khoá trong
   chứng chỉ / header `Server` / tiêu đề / nội dung trang (MikroTik, FortiGate, pfSense, OPNsense, Sophos, SonicWall, Palo Alto, UniFi,
   DrayTek, WatchGuard, Check Point, Zyxel, Cisco, Juniper, Ruijie Reyee, OpenWrt, TP-Link). Hãng có nhiều bằng chứng nhất được chọn.
   Nếu bước 7 lấy được phiên bản firmware thì hãng theo phiên bản đó được ưu tiên.

7. **Dò phiên bản firmware** (bỏ qua bằng `--no-vuln`), từ các nguồn không cần đăng nhập:

   | Nguồn | Cách làm | Lấy được |
   |---|---|---|
   | **MNDP** (MikroTik Neighbor Discovery, UDP 5678) | Chỉ khi nghi là MikroTik: gửi gói yêu cầu 4 byte `00 00 00 00` tới gateway và broadcast, chờ 3 giây | Phiên bản RouterOS, board, identity |
   | **SNMP v2c** (UDP 161) | `GET` với community mặc định `public`: `sysDescr` và OID phiên bản RouterOS `1.3.6.1.4.1.14988.1.1.4.4.0` | Mô tả hệ thống, phiên bản |
   | **Banner** FTP (21), SSH (22), Telnet (23) | Đọc lời chào đầu tiên (Telnet: từ chối mọi thương lượng để server in tiếp) | vd `MikroTik 6.48.6`, `OpenSSH_8.9p1` |
   | **Trang web quản trị** | Header, tiêu đề, nội dung trang `/`; nếu trang `/` chỉ chuyển hướng thì đọc thêm trang đích (`Location`, `/cgi-bin/luci/`) | vd `RouterOS v6.x`, `ReyeeOS 1.420…`, model `EW1800GX-PRO` |

   Sản phẩm nhận được phiên bản: **MikroTik RouterOS**, **Ruijie ReyeeOS**, **OpenSSH**.

8. **Đối chiếu CVE:**
   - **Bảng offline** trong script (khoảng phiên bản lấy theo NVD, cập nhật 2026-12): các lỗi nghiêm trọng / từng bị khai thác hàng loạt
     của RouterOS (Chimay-Red, CVE-2018-14847 Winbox, CVE-2023-30799, lỗi SSH/btest 2026…), ReyeeOS (RCE 2021, lỗi MQTT/cloud 2024…),
     OpenSSH (regreSSHion CVE-2024-6387). Mỗi CVE ghi kèm cổng dịch vụ liên quan để biết có chạm tới được từ LAN không.
   - **NVD** (`--online-cve`): tải toàn bộ CVE theo từ khoá sản phẩm qua NVD API 2.0, rồi **tự lọc trên máy** theo khoảng phiên bản
     trong cấu hình CPE (`versionStart/End Including/Excluding`) của từng CVE. Cách này tránh được việc tên CPE của các hãng không thống nhất.

### Dữ liệu gửi ra ngoài

| Đích | Khi nào | Gửi gì | Tắt bằng |
|---|---|---|---|
| Gateway (hoặc IP `--gateway`) | luôn | ping 1 gói, TCP connect tới các cổng trên, `GET /` ở cổng web | — |
| `captive.apple.com`, `connectivitycheck.gstatic.com`, `www.msftconnecttest.com` | luôn | 1 request HTTP mỗi nơi | — |
| `api.ipify.org` | mặc định | 1 request HTTPS để lấy IP public | `--no-public-ip` |
| `api.macvendors.com` | chỉ khi dùng `--online-oui` và bảng nội bộ không có | 3 byte đầu MAC (OUI) | mặc định tắt |
| Gateway, UDP 161 | mặc định | 1 gói SNMP `GET` với community `public` | `--no-vuln` |
| Gateway + broadcast `255.255.255.255`, UDP 5678 | chỉ khi nghi là MikroTik | 1 gói MNDP 4 byte | `--no-vuln` |
| Gateway, cổng 21/22/23 và trang web | khi cổng đó mở | mở kết nối đọc banner, `GET` thêm trang đăng nhập | `--no-vuln` |
| `services.nvd.nist.gov` | chỉ khi dùng `--online-cve` | từ khoá tên sản phẩm (`RouterOS`, `Reyee`, `OpenSSH`) | mặc định tắt |

User-Agent của mọi request: `netcheck/1.0`.

### Giới hạn

- Chỉ kiểm tra **TCP** và chỉ các cổng trong danh sách trên, không phải port scan đầy đủ. Muốn quét sâu hơn dùng `nmap`.
- "Cổng mở" là nhìn **từ máy đang chạy script** (từ LAN). Không cho biết cổng có mở ra Internet (WAN) hay không.
- Đoán hãng dựa trên dấu hiệu, có thể sai nếu thiết bị đổi MAC, đổi trang đăng nhập hoặc chặn truy cập quản trị từ LAN.
- Bảng OUI nội bộ chỉ có một số hãng router/firewall phổ biến; hãng khác sẽ để trống (dùng `--online-oui` để tra thêm).
- Đọc chứng chỉ dùng hàm nội bộ của CPython (`ssl._ssl._test_decode_cert`); trên bản Python khác có thể không hiện subject/issuer.
- Linux chưa đọc thông tin DHCP. Mạng chỉ có IPv6 chưa được hỗ trợ.
- Nếu đang bật VPN, default gateway có thể là gateway của VPN.
- **Phần CVE chỉ đối chiếu theo số phiên bản, không khai thác thử.** Kết quả có thể thừa (CVE chỉ khai thác được khi bật một tính năng cụ thể,
  hoặc bản distro đã vá ngầm như OpenSSH trên Debian/Ubuntu) hoặc thiếu (hãng chưa có trong danh sách, CVE chưa lên NVD).
- Thiết bị cấu hình tốt thường **giấu phiên bản** (tắt MNDP/SNMP, trang đăng nhập không ghi phiên bản). Khi đó xem phiên bản trong
  trang quản trị rồi chạy lại với `--fw-version`.
- Hiện chỉ nhận phiên bản tự động cho RouterOS, ReyeeOS, OpenSSH. FortiOS, pfSense, Sophos… mới đoán được hãng, chưa lấy được phiên bản.
- Bảng CVE offline cần cập nhật bằng tay; muốn dữ liệu mới nhất hãy dùng `--online-cve`. NVD giới hạn tốc độ ~5 request / 30 giây khi không có API key.

---

## Kiểm tra USB thủ công (không dùng script)

| Muốn xem | Cách |
|---|---|
| Thiết bị USB đang cắm | Device Manager → View → **Show hidden devices** (thiết bị mờ = từng cắm, đã rút) |
| Ổ USB từng cắm | `regedit` → `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` |
| Từng lần cắm ổ USB | Event Viewer → Applications and Services Logs → Microsoft → Windows → **Partition** → Diagnostic, ID 1006 |
| Lần đầu cắm | Mở `C:\Windows\INF\setupapi.dev.log`, tìm `USBSTOR` |
