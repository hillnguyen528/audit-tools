<#
.SYNOPSIS
  UsbReport - báo cáo đầy đủ lịch sử USB trên Windows, 1 file, 1 lệnh.

.USAGE
  powershell -ExecutionPolicy Bypass -File .\UsbReport.ps1

  Tự xin quyền Admin (bấm Yes ở UAC). In báo cáo ra màn hình và lưu
  file USB_Report_<ngày giờ>.txt ra Desktop.

  Nguồn dữ liệu (chỉ đọc, không thay đổi gì trên máy):
    - PnP / Registry : mọi USB từng cắm + lần cài đầu, lần cắm cuối, lần rút cuối
    - Event log Partition/Diagnostic 1006 : TỪNG LẦN cắm/rút ổ USB (Win10 1607+)
    - Event log Kernel-PnP 400/410       : thiết bị USB được cấu hình/khởi động
    - Event log DriverFrameworks 2003    : (nếu đã bật) từng lần cắm USB
    - setupapi.dev.log                    : lần đầu cài driver cho thiết bị
    - C:\ProgramData\UsbLogger\usb_log.csv (nếu có cài UsbLogger.ps1)
#>
param(
    [int]$Timeline = 50,
    [switch]$NoElevate,
    [switch]$NoDiacritics,   # in man hinh KHONG DAU (file .txt van co dau)
    [switch]$Unicode,        # ep in man hinh CO DAU
    [switch]$NoOpen,         # khong tu mo file .txt bang Notepad
    [string]$SelfPath        # internal: path of this file when re-run as UTF-8
)

$ErrorActionPreference = 'Continue'
$passArgs = "-Timeline $Timeline" +
    $(if ($NoDiacritics) { ' -NoDiacritics' }) + $(if ($Unicode) { ' -Unicode' }) + $(if ($NoOpen) { ' -NoOpen' })

# ---------- Fix encoding (keep this block ASCII-only) ----------
# Windows PowerShell 5.1 reads a script without a UTF-8 BOM as ANSI, which breaks
# every Vietnamese string (e.g. file re-saved by Notepad or copied from GitHub).
# Detect that and re-run the file decoded as UTF-8.
if ('ắ'.Length -ne 1 -and $PSCommandPath) {
    $code = [IO.File]::ReadAllText($PSCommandPath, [Text.Encoding]::UTF8)
    & ([scriptblock]::Create($code)) -Timeline $Timeline -NoElevate:$NoElevate `
        -NoDiacritics:$NoDiacritics -Unicode:$Unicode -NoOpen:$NoOpen -SelfPath $PSCommandPath
    return
}
$me = if ($SelfPath) { $SelfPath } else { $PSCommandPath }

# ---------- Console hiển thị tiếng Việt ----------
# Cửa sổ PowerShell cũ (conhost) thường dùng font không có đủ chữ tiếng Việt có dấu,
# nên chữ bị thành ô vuông / dấu ?. Windows Terminal, ISE, VS Code thì hiển thị đúng.
# => Ở conhost: in màn hình KHÔNG DẤU, file .txt vẫn CÓ DẤU và tự mở bằng Notepad.
$inModernHost = $env:WT_SESSION -or $env:TERM_PROGRAM -or ($Host.Name -ne 'ConsoleHost')
$plainConsole = $NoDiacritics -or (-not $Unicode -and -not $inModernHost)
if (-not $plainConsole) { try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { } }

function Remove-Diacritics([string]$s) {
    if (-not $s) { return $s }
    $d = $s.Normalize([Text.NormalizationForm]::FormD)
    $b = New-Object System.Text.StringBuilder
    foreach ($c in $d.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne [Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$b.Append($c)
        }
    }
    $b.ToString().Normalize([Text.NormalizationForm]::FormC).Replace([char]0x111, 'd').Replace([char]0x110, 'D')
}
function Say([string]$Text = '', [string]$Color = '') {
    if ($plainConsole) { $Text = Remove-Diacritics $Text }
    if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}

# ---------- Tự nâng quyền Admin ----------
$isAdmin = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate -and $me) {
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList (
            "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$me`" $passArgs")
        return
    } catch {
        Say 'Không có quyền Admin: báo cáo sẽ thiếu phần event log.' 'Yellow'
    }
}

# ---------- Tiện ích ----------
$sb = New-Object System.Text.StringBuilder
function Add-Line([string]$Text = '') { [void]$sb.AppendLine($Text); Say $Text }
function Add-Section([string]$Title) {
    $bar = '=' * 90
    Add-Line ''; Add-Line $bar; Add-Line " $Title"; Add-Line $bar
}
function Add-Table($Rows) {
    $Rows = @($Rows)
    if ($Rows.Count -eq 0) { Add-Line '  (không có dữ liệu)'; return }
    Add-Line (($Rows | Format-Table -AutoSize | Out-String -Width 400).TrimEnd())
}
function Fmt($d) {
    if ($null -eq $d -or $d -eq '') { return '' }
    try { return ([datetime]$d).ToString('yyyy-MM-dd HH:mm:ss') } catch { return [string]$d }
}
function Get-Serial([string]$Id) {
    $last = (($Id -split '\\')[-1]) -replace '&\d+$', ''
    if ($last -match '&' -or $last -eq '') { '(không có)' } else { $last }
}
function Get-VidPid([string]$Id) {
    if ($Id -match 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') { "$($Matches[1]):$($Matches[2])".ToUpper() } else { '' }
}
function Get-Events([string]$Log, [int[]]$Ids) {
    try { @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids } -ErrorAction Stop) } catch { @() }
}
function Get-EventData($Ev) {
    $h = @{}
    $x = [xml]$Ev.ToXml()
    foreach ($d in @($x.Event.EventData.Data)) { if ($d -and $d.Name) { $h[$d.Name] = $d.'#text' } }
    $h
}
function Get-LogInfo([string]$Log) {
    $info = [ordered]@{ Log = $Log; BatTat = ''; SoEvent = 0; CuNhat = '' }
    try {
        $l = Get-WinEvent -ListLog $Log -ErrorAction Stop
        $info.BatTat = if ($l.IsEnabled) { 'Bật' } else { 'TẮT' }
        $info.SoEvent = $l.RecordCount
        $o = Get-WinEvent -LogName $Log -Oldest -MaxEvents 1 -ErrorAction Stop
        $info.CuNhat = Fmt $o.TimeCreated
    } catch { if (-not $info.BatTat) { $info.BatTat = 'Không đọc được' } }
    [pscustomobject]$info
}

$LogPartition = 'Microsoft-Windows-Partition/Diagnostic'
$LogPnp       = 'Microsoft-Windows-Kernel-PnP/Configuration'
$LogUmdf      = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational'
$LoggerCsv    = Join-Path $env:ProgramData 'UsbLogger\usb_log.csv'
$timelineRows = New-Object System.Collections.Generic.List[object]

Say 'Đang thu thập dữ liệu, vui lòng chờ...' 'Cyan'

# ---------- 0. PnP: danh sách thiết bị + mốc thời gian ----------
$devices = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceId -like 'USBSTOR\*' -or
    ($_.InstanceId -like 'USB\*' -and $_.InstanceId -notmatch '&MI_|ROOT_HUB')
})
$nameOf = @{}
$devRows = foreach ($d in $devices) {
    $nameOf[$d.InstanceId] = $d.FriendlyName
    $p = @{}
    try {
        Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName `
            'DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_LastRemovalDate' `
            -ErrorAction Stop | ForEach-Object { $p[$_.KeyName] = $_.Data }
    } catch { }
    [pscustomobject]@{
        Loai       = if ($d.InstanceId -like 'USBSTOR\*') { 'Ổ lưu trữ' } else { 'USB khác' }
        TrangThai  = if ($d.Status -eq 'OK') { 'ĐANG CẮM' } else { '' }
        Ten        = $d.FriendlyName
        Lop        = $d.Class
        VIDPID     = Get-VidPid $d.InstanceId
        Serial     = Get-Serial $d.InstanceId
        CaiLanDau  = Fmt $p['DEVPKEY_Device_FirstInstallDate']
        CamLanCuoi = Fmt $p['DEVPKEY_Device_LastArrivalDate']
        RutLanCuoi = Fmt $p['DEVPKEY_Device_LastRemovalDate']
        InstanceId = $d.InstanceId
    }
}
$devRows = @($devRows)

# ---------- 1. Partition/Diagnostic 1006: từng lần cắm/rút ổ USB ----------
$partRows = @()
foreach ($ev in (Get-Events $LogPartition 1006 | Sort-Object TimeCreated)) {
    $h = Get-EventData $ev
    if ($h['BusType'] -ne '7') { continue }          # 7 = USB
    $cap = 0L; [void][int64]::TryParse([string]$h['Capacity'], [ref]$cap)
    $partRows += [pscustomobject]@{
        Time     = $ev.TimeCreated
        Kind     = if ($cap -gt 0) { 'CẮM' } else { 'RÚT' }
        Hang     = ([string]$h['Manufacturer']).Trim()
        Model    = ([string]$h['Model']).Trim()
        Serial   = ([string]$h['SerialNumber']).Trim()
        DungLuong = if ($cap -gt 0) { '{0:N1} GB' -f ($cap / 1GB) } else { '' }
        ParentId = [string]$h['ParentId']
    }
}
# Bỏ event trùng (cùng ổ, cùng loại, cách nhau < 10 giây)
$partDedup = @(); $prev = @{}
foreach ($r in $partRows) {
    $k = "$($r.Model)|$($r.Serial)|$($r.Kind)"
    if ($prev.ContainsKey($k) -and ($r.Time - $prev[$k]).TotalSeconds -lt 10) { continue }
    $prev[$k] = $r.Time; $partDedup += $r
}
foreach ($r in $partDedup) {
    $timelineRows.Add([pscustomobject]@{ Time = $r.Time; Nguon = 'Partition'; SuKien = $r.Kind
        ThietBi = "$($r.Hang) $($r.Model)".Trim(); Serial = $r.Serial; GhiChu = $r.DungLuong })
}

# ---------- 2. Kernel-PnP 400/410 ----------
$pnpEvents = foreach ($ev in (Get-Events $LogPnp 400, 410)) {
    $h = Get-EventData $ev
    $id = [string]$h['DeviceInstanceId']
    if (($id -like 'USB\*' -or $id -like 'USBSTOR\*') -and $id -notmatch '&MI_|ROOT_HUB') {
        [pscustomobject]@{ Time = $ev.TimeCreated; EventId = $ev.Id; InstanceId = $id }
    }
}
$pnpEvents = @($pnpEvents)

# ---------- 3. DriverFrameworks 2003 ----------
$umdfEvents = foreach ($ev in (Get-Events $LogUmdf 2003)) {
    $m = [regex]::Match($ev.ToXml(), 'USB(STOR)?\\[^<"\s]+')
    if ($m.Success -and $m.Value -notmatch '&MI_') {
        [pscustomobject]@{ Time = $ev.TimeCreated; InstanceId = $m.Value }
    }
}
$umdfEvents = @($umdfEvents)
foreach ($r in $umdfEvents) {
    $timelineRows.Add([pscustomobject]@{ Time = $r.Time; Nguon = 'DriverFrameworks'; SuKien = 'CẮM'
        ThietBi = $nameOf[$r.InstanceId]; Serial = Get-Serial $r.InstanceId; GhiChu = Get-VidPid $r.InstanceId })
}

# ---------- 4. setupapi.dev.log ----------
$setupRows = @()
Get-ChildItem -Path (Join-Path $env:windir 'INF') -Filter 'setupapi.dev*.log' -ErrorAction SilentlyContinue | ForEach-Object {
    $lines = Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt $lines.Count - 1; $i++) {
        if ($lines[$i] -match '>>>\s+\[Device Install \(Hardware initiated\) - (USB(?:STOR)?\\[^\]]+)\]') {
            $id = $Matches[1]
            if ($id -match '&MI_|ROOT_HUB') { continue }
            if ($lines[$i + 1] -match 'Section start (\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)') {
                $t = [datetime]::ParseExact($Matches[1], 'yyyy/MM/dd HH:mm:ss', $null)
                $setupRows += [pscustomobject]@{ Time = $t; InstanceId = $id }
            }
        }
    }
}
foreach ($r in $setupRows) {
    $timelineRows.Add([pscustomobject]@{ Time = $r.Time; Nguon = 'setupapi'; SuKien = 'CÀI LẦN ĐẦU'
        ThietBi = $nameOf[$r.InstanceId]; Serial = Get-Serial $r.InstanceId; GhiChu = Get-VidPid $r.InstanceId })
}

# ---------- 5. UsbLogger CSV ----------
$loggerRows = @()
if (Test-Path -LiteralPath $LoggerCsv) {
    $loggerRows = @(Import-Csv -LiteralPath $LoggerCsv)
    foreach ($r in $loggerRows | Where-Object { $_.Kind -in 'CONNECT', 'DISCONNECT', 'MOUNT' }) {
        $timelineRows.Add([pscustomobject]@{ Time = [datetime]$r.Time; Nguon = 'UsbLogger'
            SuKien = switch ($r.Kind) { 'CONNECT' {'CẮM'} 'DISCONNECT' {'RÚT'} default {'GÁN Ổ'} }
            ThietBi = $r.Name; Serial = $r.Serial; GhiChu = "$($r.VID):$($r.PID) $($r.User)".Trim(':', ' ') })
    }
}

# ======================= IN BÁO CÁO =======================
Add-Section 'BÁO CÁO LỊCH SỬ USB'
Add-Line ("  Máy        : {0}" -f $env:COMPUTERNAME)
try { $os = Get-CimInstance Win32_OperatingSystem; Add-Line ("  Hệ điều hành: {0} (build {1})" -f $os.Caption, $os.BuildNumber) } catch { }
Add-Line ("  Thời điểm  : {0}" -f (Fmt (Get-Date)))
Add-Line ("  Quyền Admin: {0}" -f $(if ($isAdmin) { 'Có' } else { 'KHÔNG (thiếu dữ liệu event log)' }))

$storCount = @($devRows | Where-Object Loai -eq 'Ổ lưu trữ').Count
$partConnects = @($partDedup | Where-Object Kind -eq 'CẮM')
Add-Section 'TÓM TẮT'
Add-Line ("  Số ổ USB (USB lưu trữ) khác nhau từng cắm vào máy : {0}" -f $storCount)
Add-Line ("  Số thiết bị USB khác (chuột, phím, điện thoại...) : {0}" -f ($devRows.Count - $storCount))
Add-Line ("  Số thiết bị đang cắm hiện tại                      : {0}" -f @($devRows | Where-Object TrangThai).Count)
if ($partConnects.Count -gt 0) {
    Add-Line ("  Tổng số LẦN cắm ổ USB (theo event log)             : {0}  (từ {1} đến {2})" -f `
        $partConnects.Count, (Fmt $partConnects[0].Time), (Fmt $partConnects[-1].Time))
} else {
    Add-Line  '  Tổng số LẦN cắm ổ USB (theo event log)             : không có dữ liệu'
}
if ($umdfEvents.Count -gt 0) {
    Add-Line ("  Tổng số LẦN cắm USB mọi loại (DriverFrameworks)    : {0}" -f $umdfEvents.Count)
}
if ($loggerRows.Count -gt 0) {
    Add-Line ("  Tổng số LẦN cắm USB (UsbLogger)                    : {0}" -f @($loggerRows | Where-Object Kind -eq 'CONNECT').Count)
}

Add-Section 'PHẠM VI DỮ LIỆU EVENT LOG (log cũ bị ghi đè sẽ mất)'
Add-Table @( (Get-LogInfo $LogPartition), (Get-LogInfo $LogPnp), (Get-LogInfo $LogUmdf) )

Add-Section 'A. SỐ LẦN CẮM TỪNG Ổ USB (event Partition/Diagnostic 1006)'
Add-Table ($partConnects | Group-Object Model, Serial | ForEach-Object {
    $g = @($_.Group)
    [pscustomobject]@{
        SoLanCam  = $g.Count
        ThietBi   = "$($g[0].Hang) $($g[0].Model)".Trim()
        Serial    = $g[0].Serial
        DungLuong = $g[-1].DungLuong
        LanDau    = Fmt $g[0].Time
        LanCuoi   = Fmt $g[-1].Time
    }
} | Sort-Object SoLanCam -Descending)

Add-Section 'B. TẤT CẢ Ổ USB TỪNG CẮM VÀO MÁY (registry / PnP)'
Add-Table ($devRows | Where-Object Loai -eq 'Ổ lưu trữ' | Sort-Object CamLanCuoi -Descending |
    Select-Object TrangThai, Ten, Serial, CaiLanDau, CamLanCuoi, RutLanCuoi)

Add-Section 'C. CÁC THIẾT BỊ USB KHÁC (registry / PnP)'
Add-Table ($devRows | Where-Object Loai -eq 'USB khác' | Sort-Object CamLanCuoi -Descending |
    Select-Object TrangThai, Ten, Lop, VIDPID, Serial, CaiLanDau, CamLanCuoi, RutLanCuoi)

Add-Section 'D. SỐ LẦN THIẾT BỊ USB ĐƯỢC KHỞI ĐỘNG (Kernel-PnP 400/410)'
Add-Line '  (410 = thiết bị được start: thường mỗi lần cắm hoặc mỗi lần bật máy nếu đang cắm)'
Add-Table ($pnpEvents | Group-Object InstanceId | ForEach-Object {
    $g = @($_.Group | Sort-Object Time)
    [pscustomobject]@{
        Start410  = @($g | Where-Object EventId -eq 410).Count
        Config400 = @($g | Where-Object EventId -eq 400).Count
        Ten       = $nameOf[$_.Name]
        VIDPID    = Get-VidPid $_.Name
        Serial    = Get-Serial $_.Name
        LanDau    = Fmt $g[0].Time
        LanCuoi   = Fmt $g[-1].Time
    }
} | Sort-Object Start410 -Descending)

Add-Section 'E. SỐ LẦN CẮM USB MỌI LOẠI (DriverFrameworks 2003)'
if ($umdfEvents.Count -eq 0) {
    Add-Line '  (không có dữ liệu: log này mặc định TẮT. Bật bằng lệnh Admin:'
    Add-Line "   wevtutil sl $LogUmdf /e:true   -- chỉ ghi nhận từ lúc bật)"
} else {
    Add-Table ($umdfEvents | Group-Object InstanceId | ForEach-Object {
        $g = @($_.Group | Sort-Object Time)
        [pscustomobject]@{ SoLanCam = $g.Count; Ten = $nameOf[$_.Name]; VIDPID = Get-VidPid $_.Name
            Serial = Get-Serial $_.Name; LanDau = Fmt $g[0].Time; LanCuoi = Fmt $g[-1].Time }
    } | Sort-Object SoLanCam -Descending)
}

Add-Section 'F. LẦN ĐẦU CÀI DRIVER (setupapi.dev.log)'
Add-Table ($setupRows | Sort-Object Time -Descending | ForEach-Object {
    [pscustomobject]@{ Time = Fmt $_.Time; Ten = $nameOf[$_.InstanceId]; VIDPID = Get-VidPid $_.InstanceId
        Serial = Get-Serial $_.InstanceId }
})

if ($loggerRows.Count -gt 0) {
    Add-Section "G. UsbLogger ($LoggerCsv)"
    Add-Table ($loggerRows | Where-Object Kind -eq 'CONNECT' | Group-Object VID, PID, Serial | ForEach-Object {
        $g = @($_.Group)
        [pscustomobject]@{ SoLanCam = $g.Count; Ten = $g[-1].Name; VIDPID = "$($g[0].VID):$($g[0].PID)"
            Serial = $g[0].Serial; LanDau = $g[0].Time; LanCuoi = $g[-1].Time }
    } | Sort-Object SoLanCam -Descending)
}

Add-Section "H. DÒNG THỜI GIAN - $Timeline SỰ KIỆN GẦN NHẤT"
Add-Table ($timelineRows | Sort-Object Time -Descending | Select-Object -First $Timeline | ForEach-Object {
    [pscustomobject]@{ Time = Fmt $_.Time; SuKien = $_.SuKien; ThietBi = $_.ThietBi
        Serial = $_.Serial; GhiChu = $_.GhiChu; Nguon = $_.Nguon }
})

Add-Section 'GHI CHÚ'
Add-Line '  - Windows KHÔNG có bộ đếm tổng số lần cắm USB. Số lần cắm lấy từ event log,'
Add-Line '    chỉ tính được trong khoảng thời gian log còn giữ (xem mục PHẠM VI).'
Add-Line '  - Mục B/C (registry) liệt kê mọi thiết bị từng cắm nhưng chỉ có lần đầu/lần cuối.'
Add-Line '  - Serial "(không có)" = thiết bị không có số serial thật, Windows tự sinh ID.'
Add-Line '  - Muốn đếm chính xác về sau: cài UsbLogger.ps1 -Install.'

# ---------- Lưu file ----------
$desktop = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = $env:TEMP }
$outFile = Join-Path $desktop ("USB_Report_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
$sb.ToString() | Out-File -LiteralPath $outFile -Encoding UTF8 -Width 400
Say ''
Say "Đã lưu báo cáo (có dấu): $outFile" 'Green'
if ($plainConsole) {
    Say 'Màn hình đang in KHÔNG DẤU để tránh lỗi font. Xem bản CÓ DẤU trong file .txt ở trên.' 'Yellow'
    Say '(Muốn in có dấu: chạy trong Windows Terminal, hoặc thêm -Unicode vào lệnh.)' 'Yellow'
    if (-not $NoOpen -and $IsWindows -ne $false) {
        try { Start-Process notepad.exe -ArgumentList "`"$outFile`"" } catch { }
    }
}
