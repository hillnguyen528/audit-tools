#!/usr/bin/env python3
"""
netcheck.py - kiểm tra nhanh mạng đang kết nối: gateway, DNS, captive portal,
firewall/router (hãng, trang quản trị, cổng quản trị đang mở), phiên bản firmware
và lỗ hổng đã biết (CVE).

Chỉ dùng thư viện chuẩn Python 3.8+. Chạy được trên macOS, Linux, Windows.
Chỉ kiểm tra ĐÚNG gateway (hoặc IP truyền vào --gateway), KHÔNG quét cả mạng.

    python3 netcheck.py                 # kiểm tra đầy đủ
    python3 netcheck.py --json          # xuất JSON
    python3 netcheck.py --no-public-ip  # không hỏi dịch vụ ngoài để lấy IP public
    python3 netcheck.py --gateway 192.168.1.1
    python3 netcheck.py --online-cve    # tra thêm CVE mới nhất trên NVD
    python3 netcheck.py --fw-version 6.48.6   # tự nhập phiên bản nếu không dò ra
"""
import argparse
import http.client
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
from concurrent.futures import ThreadPoolExecutor

SYSTEM = platform.system()  # Darwin / Linux / Windows
UA = "netcheck/1.0"

# Cổng quản trị / dịch vụ hay gặp trên router & firewall
MGMT_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet (không mã hoá)",
    53: "DNS",
    80: "HTTP (web quản trị?)",
    443: "HTTPS (web quản trị / VPN?)",
    541: "Fortinet FGFM (FortiManager)",
    1723: "PPTP VPN",
    2000: "MikroTik Bandwidth Test",
    4433: "HTTPS (web quản trị / VPN?)",
    4443: "HTTPS (web quản trị / VPN?)",
    4444: "Sophos UTM WebAdmin",
    8080: "HTTP alt (web quản trị / proxy?)",
    8090: "Sophos captive portal / HTTP alt",
    8291: "MikroTik Winbox",
    8443: "HTTPS alt (web quản trị?)",
    8728: "MikroTik API (không mã hoá)",
    8729: "MikroTik API-SSL",
    8888: "HTTP alt",
    9443: "HTTPS alt",
    10443: "Fortinet SSL-VPN / web",
}
WEB_PORTS = {80, 443, 4433, 4443, 4444, 8080, 8090, 8443, 8888, 9443, 10443}

# OUI (3 byte đầu MAC) của một số hãng router/firewall phổ biến
OUI_VENDORS = {
    "MikroTik": ["74:4D:28", "4C:5E:0C", "64:D1:54", "6C:3B:6B", "B8:69:F4", "CC:2D:E0",
                 "D4:CA:6D", "E4:8D:8C", "48:8F:5A", "2C:C8:1B", "DC:2C:6E", "08:55:31",
                 "C4:AD:34", "18:FD:74"],
    "Fortinet": ["00:09:0F", "70:4C:A5", "90:6C:AC", "E8:1C:BA", "04:D5:90"],
    "Ubiquiti": ["24:A4:3C", "44:D9:E7", "68:72:51", "78:8A:20", "80:2A:A8", "F0:9F:C2",
                 "FC:EC:DA", "74:83:C2", "B4:FB:E4", "E0:63:DA", "18:E8:29", "24:5A:4C"],
    "Sophos": ["00:1A:8C", "7C:5A:1C"],
    "Palo Alto Networks": ["00:1B:17", "B4:0C:25"],
    "DrayTek": ["00:1D:AA", "14:49:BC"],
    "Cisco Meraki": ["00:18:0A", "0C:8D:DB", "E0:55:3D", "88:15:44"],
    "Netgate (pfSense)": ["00:08:A2"],
}
OUI_MAP = {p: v for v, prefixes in OUI_VENDORS.items() for p in prefixes}

# Từ khoá nhận diện hãng trong header / title / chứng chỉ
FINGERPRINTS = [
    ("MikroTik RouterOS", r"mikrotik|routeros|webfig"),
    ("Fortinet FortiGate", r"fortinet|fortigate|fortios|fgt_lang"),
    ("pfSense", r"pfsense"),
    ("OPNsense", r"opnsense"),
    ("Sophos", r"sophos|cyberoam"),
    ("SonicWall", r"sonicwall|sonicos"),
    ("Palo Alto", r"palo alto|pan-os|globalprotect"),
    ("Ubiquiti UniFi", r"unifi|ubiquiti|edgeos"),
    ("DrayTek Vigor", r"draytek|vigor"),
    ("WatchGuard", r"watchguard|fireware"),
    ("Check Point", r"check ?point|gaia"),
    ("Zyxel", r"zyxel|zywall"),
    ("Cisco", r"cisco|meraki|asa "),
    ("Juniper", r"juniper|junos"),
    ("Ruijie Reyee", r"ruijie|reyee|eweb-ehr"),
    ("OpenWrt", r"openwrt|luci"),
    ("TP-Link", r"tp-link|tplink|omada"),
]

CAPTIVE_CHECKS = [
    ("Apple", "http://captive.apple.com/hotspot-detect.html", 200, "Success"),
    ("Google", "http://connectivitycheck.gstatic.com/generate_204", 204, None),
    ("Microsoft", "http://www.msftconnecttest.com/connecttest.txt", 200, "Microsoft Connect Test"),
]


# ----------------------------------------------------------------- helpers
def run(cmd, timeout=8):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def ps(command):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command], timeout=15)


def norm_mac(mac):
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6:
        return None
    return ":".join(p.zfill(2) for p in parts).upper()


# ----------------------------------------------------------------- local info
def default_route():
    """Trả về (gateway, interface)."""
    if SYSTEM == "Darwin":
        out = run(["route", "-n", "get", "default"])
        gw = re.search(r"gateway:\s*(\S+)", out)
        iface = re.search(r"interface:\s*(\S+)", out)
        return (gw and gw.group(1)), (iface and iface.group(1))
    if SYSTEM == "Linux":
        out = run(["ip", "route", "show", "default"])
        m = re.search(r"default via (\S+) dev (\S+)", out)
        return (m.group(1), m.group(2)) if m else (None, None)
    if SYSTEM == "Windows":
        out = ps("Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | "
                 "Select-Object -First 1 | ForEach-Object { $_.NextHop + '|' + $_.InterfaceAlias }")
        if "|" in out:
            gw, iface = out.strip().split("|", 1)
            return gw, iface
        out = run(["route", "print", "-4", "0.0.0.0"])
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", out, re.M)
        return (m.group(1), m.group(2)) if m else (None, None)
    return None, None


def local_ip():
    # UDP connect không gửi gói tin nào, chỉ để hệ điều hành chọn IP nguồn
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def dns_servers():
    servers = []
    if SYSTEM == "Darwin":
        servers = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", run(["scutil", "--dns"]))
    elif SYSTEM == "Linux":
        out = run(["resolvectl", "dns"])
        servers = re.findall(r"(\d+\.\d+\.\d+\.\d+)", out)
        if not servers and os.path.exists("/etc/resolv.conf"):
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
                servers = re.findall(r"^nameserver\s+(\S+)", f.read(), re.M)
    elif SYSTEM == "Windows":
        out = ps("Get-DnsClientServerAddress -AddressFamily IPv4 | "
                 "Select-Object -ExpandProperty ServerAddresses")
        servers = out.split()
    return list(dict.fromkeys(servers))  # bỏ trùng, giữ thứ tự


def dhcp_info(iface):
    info = {}
    if SYSTEM == "Darwin" and iface:
        out = run(["ipconfig", "getpacket", iface])
        for key, label in [("server_identifier", "dhcp_server"), ("subnet_mask", "subnet_mask"),
                           ("domain_name ", "domain"), ("lease_time", "lease_seconds")]:
            m = re.search(re.escape(key) + r"[^:]*:\s*(\S+)", out)
            if m:
                val = m.group(1)
                info[label] = int(val, 16) if val.startswith("0x") else val
        m = re.search(r"option_114[^:]*:\s*(.+)", out)  # RFC 8910 captive portal URL
        if m:
            info["captive_portal_option114"] = m.group(1).strip()
    elif SYSTEM == "Windows":
        out = ps("Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | "
                 "Where-Object DHCPEnabled | Select-Object -First 1 | "
                 "ForEach-Object { $_.DHCPServer + '|' + ($_.IPSubnet -join ',') + '|' + $_.DNSDomain }")
        if "|" in out:
            srv, mask, dom = (out.strip().split("|") + ["", ""])[:3]
            info.update({k: v for k, v in
                         [("dhcp_server", srv), ("subnet_mask", mask), ("domain", dom)] if v})
    return info


def gateway_mac(gw):
    # ping 1 gói để chắc chắn có trong bảng ARP
    if SYSTEM == "Windows":
        run(["ping", "-n", "1", "-w", "1000", gw], timeout=4)
        out = run(["arp", "-a", gw])
    else:
        run(["ping", "-c", "1", "-W", "1" if SYSTEM == "Linux" else "1000", gw], timeout=4)
        out = run(["arp", "-n", gw])
    m = re.search(r"([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})", out)
    return norm_mac(m.group(1)) if m else None


def mac_vendor(mac, online=False):
    if not mac:
        return None
    first = int(mac[:2], 16)
    if first & 0x02:
        return "(MAC ngẫu nhiên / tự đặt - không xác định được hãng)"
    vendor = OUI_MAP.get(mac[:8])
    if vendor or not online:
        return vendor
    try:  # chỉ gửi 3 byte đầu (OUI), không gửi cả MAC
        req = urllib.request.Request("https://api.macvendors.com/" + mac[:8], headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.read().decode("utf-8", "replace").strip() or None
    except Exception:
        return None


# ----------------------------------------------------------------- internet
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def captive_portal_check():
    opener = urllib.request.build_opener(_NoRedirect)
    results = []
    for name, url, want_code, want_body in CAPTIVE_CHECKS:
        res = {"name": name, "url": url}
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=6) as r:
                body = r.read(4096).decode("utf-8", "replace")
                res["status"] = r.status
                ok = r.status == want_code and (want_body is None or want_body in body)
                res["result"] = "OK" if ok else "BỊ CHẶN / SỬA NỘI DUNG"
                if not ok:
                    t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                    res["title"] = t.group(1).strip() if t else body[:120].strip()
        except urllib.error.HTTPError as e:
            res["status"] = e.code
            loc = e.headers.get("Location")
            if loc:
                res["result"] = "CHUYỂN HƯỚNG -> CAPTIVE PORTAL"
                res["portal_url"] = loc
            else:
                res["result"] = "LỖI HTTP"
        except Exception as e:  # noqa: BLE001
            res["result"] = "KHÔNG KẾT NỐI ĐƯỢC"
            res["error"] = str(e)[:120]
        results.append(res)
    return results


def public_ip():
    try:
        req = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.read().decode().strip()
    except Exception:
        return None


# ----------------------------------------------------------------- gateway probe
def tcp_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:  # router cũ hay chỉ hỗ trợ TLS/cipher cũ
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError):
        pass
    return ctx


def _decode_cert(der):
    """Đọc subject/issuer từ chứng chỉ (không cần thư viện ngoài)."""
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        c = ssl._ssl._test_decode_cert(path)  # CPython nội bộ, có thể không có
        flat = lambda seq: ", ".join(f"{k}={v}" for rdn in seq for k, v in rdn)  # noqa: E731
        return {"subject": flat(c.get("subject", ())), "issuer": flat(c.get("issuer", ())),
                "not_after": c.get("notAfter")}
    except Exception:
        return {}
    finally:
        if path:
            os.unlink(path)


def tls_info(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with _ssl_ctx().wrap_socket(s) as t:
                info = {"tls_version": t.version()}
                der = t.getpeercert(binary_form=True)
                if der:
                    info.update(_decode_cert(der))
                return info
    except ssl.SSLError as e:
        return {"tls_error": e.reason or str(e)}
    except OSError as e:
        return {"tls_error": str(e)}


def http_info(host, port, use_tls, timeout, path="/"):
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}" + ("" if port in (80, 443) and
                                  ((port == 443) == use_tls) else f":{port}") + path
    try:
        if use_tls:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_ssl_ctx())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": UA})
        r = conn.getresponse()
        body = r.read(65536).decode("utf-8", "replace")
        conn.close()
        t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        return {"url": url, "status": r.status, "server": r.getheader("Server"),
                "location": r.getheader("Location"),
                "title": re.sub(r"\s+", " ", t.group(1)).strip() if t else None,
                "_body": body[:4000], "_full": body}
    except Exception as e:  # noqa: BLE001
        return {"url": url, "error": str(e)[:120]}


def probe_web(host, port, timeout):
    res = {"port": port}
    tls = tls_info(host, port, timeout)
    res.update(tls)
    if "tls_error" not in tls:
        res["http"] = http_info(host, port, True, timeout)
    else:
        plain = http_info(host, port, False, timeout)
        if "status" in plain:
            res["http"] = plain
    if res.get("http"):
        res["http"].pop("_full", None)
    return res


def fingerprint(mac_vendor_name, open_ports, web):
    hints = []
    if mac_vendor_name and not mac_vendor_name.startswith("("):
        hints.append(f"MAC thuộc hãng {mac_vendor_name}")
    if 8291 in open_ports:
        hints.append("cổng 8291 (Winbox) mở -> MikroTik")
    if 4444 in open_ports:
        hints.append("cổng 4444 mở -> có thể Sophos UTM")
    if 541 in open_ports or 10443 in open_ports:
        hints.append("cổng 541/10443 mở -> có thể Fortinet")
    text = " ".join(
        " ".join(str(x) for x in [w.get("subject"), w.get("issuer"),
                                  (w.get("http") or {}).get("server"),
                                  (w.get("http") or {}).get("title"),
                                  (w.get("http") or {}).get("_body")] if x)
        for w in web).lower()
    for name, pattern in FINGERPRINTS:
        if re.search(pattern, text):
            hints.append(f"trang web/chứng chỉ chứa dấu hiệu '{name}'")
    votes = {}
    for h in hints:
        for name, pattern in FINGERPRINTS:
            if re.search(pattern, h.lower()):
                votes[name] = votes.get(name, 0) + 1
    guess = max(votes, key=votes.get) if votes else None
    return guess, hints


def advice(open_ports, web):
    tips = []
    if 23 in open_ports:
        tips.append("Telnet (23) đang mở: mật khẩu truyền dạng rõ, nên tắt và dùng SSH.")
    if 8291 in open_ports:
        tips.append("Winbox (8291) mở cho cả LAN: nên giới hạn IP quản trị và cập nhật RouterOS "
                    "(từng có lỗ hổng CVE-2018-14847).")
    if 8728 in open_ports:
        tips.append("RouterOS API không mã hoá (8728) đang mở: nên tắt hoặc dùng 8729.")
    if 2000 in open_ports:
        tips.append("MikroTik Bandwidth Test (2000) đang mở: tắt nếu không dùng.")
    if 21 in open_ports:
        tips.append("FTP (21) đang mở: không mã hoá, nên tắt.")
    for w in web:
        h = w.get("http") or {}
        if h.get("url", "").startswith("http://") and h.get("status") == 200:
            tips.append(f"Trang quản trị qua HTTP không mã hoá: {h['url']}")
        if w.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            tips.append(f"Cổng {w['port']} dùng {w['tls_version']} đã lỗi thời.")
    return tips


# ----------------------------------------------------------------- version detection
def mndp_discover(gw, gw_mac, wait=3.0):
    """MikroTik Neighbor Discovery (UDP 5678): gói trả lời có sẵn phiên bản RouterOS, model, identity."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("", 5678))
        s.settimeout(0.3)
        for dest in (gw, "255.255.255.255"):
            try:
                s.sendto(b"\x00\x00\x00\x00", (dest, 5678))
            except OSError:
                pass
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            if len(data) <= 4:
                continue
            fields, i = {}, 4
            while i + 4 <= len(data):
                t, ln = struct.unpack(">HH", data[i:i + 4])
                v = data[i + 4:i + 4 + ln]
                i += 4 + ln
                if t == 1 and len(v) == 6:
                    fields["mac"] = ":".join(f"{b:02X}" for b in v)
                elif t in (5, 7, 8, 12, 16):
                    fields[{5: "identity", 7: "version", 8: "platform", 12: "board",
                            16: "interface"}[t]] = v.decode("utf-8", "replace")
            if addr[0] == gw or (gw_mac and fields.get("mac") == gw_mac):
                return fields
    except OSError:
        return None
    finally:
        s.close()
    return None


def grab_banner(host, port, timeout):
    """Đọc lời chào đầu tiên của dịch vụ (FTP/SSH/Telnet)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = b""
            end = time.time() + timeout
            while len(data) < 2048 and time.time() < end:
                try:
                    chunk = s.recv(1024)
                except socket.timeout:
                    break
                if not chunk:
                    break
                if port == 23:  # trả lời "không" mọi yêu cầu thương lượng Telnet để server in tiếp
                    reply = b""
                    for m in re.finditer(rb"\xff([\xfb-\xfe])(.)", chunk, re.S):
                        # WILL/WONT -> DONT, DO/DONT -> WONT
                        answer = b"\xfe" if m.group(1) in (b"\xfb", b"\xfc") else b"\xfc"
                        reply += b"\xff" + answer + m.group(2)
                    if reply:
                        s.sendall(reply)
                data += chunk
                if port in (21, 22) and b"\n" in data:
                    break
            data = re.sub(rb"\xff[\xfb-\xfe].|\xff.", b"", data, flags=re.S)
            text = data.decode("utf-8", "replace")
            text = "".join(ch if ch.isprintable() or ch == "\n" else " " for ch in text)
            text = "\n".join(line.strip() for line in text.splitlines() if line.strip())
            return text[:300] or None
    except OSError:
        return None


# --- SNMP v2c GET tối giản (BER), chỉ để thử community mặc định
def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber(tag, payload):
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _ber_int(v):
    return _ber(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _ber_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(chunk)
    return _ber(0x06, out)


def _ber_parse(data, i=0):
    """Trả về list (tag, value_bytes) ở 1 cấp."""
    items = []
    while i < len(data):
        tag = data[i]
        ln = data[i + 1]
        i += 2
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(data[i:i + k], "big")
            i += k
        items.append((tag, data[i:i + ln]))
        i += ln
    return items


def snmp_get(host, community, oids, timeout):
    varbinds = b"".join(_ber(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    pdu = _ber(0xA0, _ber_int(0x4E43) + _ber_int(0) + _ber_int(0) + _ber(0x30, varbinds))
    msg = _ber(0x30, _ber_int(1) + _ber(0x04, community.encode()) + pdu)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, (host, 161))
        data, _ = s.recvfrom(8192)
        top = _ber_parse(_ber_parse(data)[0][1])          # version, community, pdu
        resp = _ber_parse(top[2][1])                       # reqid, err, idx, varbinds
        result = []
        for _, vb in _ber_parse(resp[3][1]):
            _, (tag, val) = _ber_parse(vb)
            if tag == 0x04:
                result.append(val.decode("utf-8", "replace").strip())
            elif tag in (0x80, 0x81, 0x82):  # noSuchObject / noSuchInstance / endOfMibView
                result.append(None)
            else:
                result.append(val.hex())
        return result
    except (OSError, IndexError, ValueError):
        return None
    finally:
        s.close()


SNMP_OIDS = ["1.3.6.1.2.1.1.1.0",            # sysDescr
             "1.3.6.1.4.1.14988.1.1.4.4.0"]  # MikroTik: phiên bản RouterOS

VERSION_PATTERNS = [  # (sản phẩm, regex lấy phiên bản)
    ("routeros", r"MikroTik\s+v?(\d+\.\d+(?:\.\d+)?(?:(?:beta|rc)\d+)?)"),
    ("routeros", r"RouterOS\s+v?(\d+\.\d+(?:\.\d+)?(?:(?:beta|rc)\d+)?)"),
    ("openssh", r"OpenSSH_(\d+\.\d+(?:p\d+)?)"),
    ("reyeeos", r"ReyeeOS\s+(\d+\.\d+(?:\.\d+)?)"),
]
PRODUCT_VENDOR = {"routeros": "MikroTik RouterOS", "reyeeos": "Ruijie Reyee"}
PRODUCT_NAMES = {"routeros": "MikroTik RouterOS", "openssh": "OpenSSH", "reyeeos": "Ruijie ReyeeOS"}
MODEL_PATTERN = r"\b((?:RG-)?(?:EW|EG|ES|RAP|EAP)\d{3,5}[A-Z0-9]*(?:-[A-Z0-9]+)*)\b"


def detect_versions(gw, mac, vendor_guess, open_ports, web, timeout):
    """Tìm phiên bản phần mềm của gateway từ mọi nguồn lấy được."""
    found, banners, sources = [], {}, []

    def add(product, version, source):
        if not any(f["product"] == product and f["version"] == version for f in found):
            found.append({"product": product, "version": version, "source": source})
        elif source not in [f["source"] for f in found]:
            for f in found:
                if f["product"] == product and f["version"] == version:
                    f["source"] += ", " + source

    def scan(text, source):
        for product, pattern in VERSION_PATTERNS:
            m = re.search(pattern, text or "", re.I)
            if m:
                add(product, m.group(1), source)

    mndp = None
    if (vendor_guess and "MikroTik" in vendor_guess) or 8291 in open_ports:
        mndp = mndp_discover(gw, mac)
        if mndp and mndp.get("version"):
            add("routeros", mndp["version"].split()[0], "MNDP (UDP 5678)")
        sources.append("MNDP: " + ("có trả lời" if mndp else "không trả lời"))

    snmp = snmp_get(gw, "public", SNMP_OIDS, timeout)
    if snmp:
        sources.append("SNMP community 'public': CÓ trả lời")
        descr, ros_ver = (snmp + [None, None])[:2]
        if ros_ver:
            add("routeros", ros_ver.split()[0], "SNMP")
        scan(descr, "SNMP sysDescr")
    else:
        sources.append("SNMP 'public': không trả lời")

    for port in (21, 22, 23):
        if port in open_ports:
            b = grab_banner(gw, port, timeout + 1)
            if b:
                banners[port] = b
                scan(b, f"banner cổng {port}")

    model = None
    for w in web:
        h = w.get("http") or {}
        if "status" not in h:
            continue
        pages = [" ".join(str(x) for x in (h.get("server"), h.get("title"), h.get("_body")) if x)]
        # trang "/" hay chỉ là JS chuyển hướng: đọc thêm trang đăng nhập LuCI / đích Location
        extra = []
        if "cgi-bin/luci" in (h.get("_body") or ""):
            extra.append("/cgi-bin/luci/")
        loc = h.get("location") or ""
        m = re.match(r"(?:https?://[^/]*)?(/[^\s]*)", loc)
        if m and (not loc.startswith("http") or gw in loc):
            extra.append(m.group(1))
        for path in dict.fromkeys(extra):
            page = http_info(gw, w["port"], h["url"].startswith("https"), timeout + 3, path)
            pages.append(page.get("_full") or "")
        for text in pages:
            scan(text, f"trang web cổng {w['port']}")
            mm = re.search(MODEL_PATTERN, text)
            model = model or (mm and mm.group(1))

    return {"versions": found, "banners": banners, "mndp": mndp, "snmp_public": snmp,
            "model": model, "sources": sources}


# ----------------------------------------------------------------- CVE
# Bảng CVE có sẵn (offline). Khoảng phiên bản [từ, đến) lấy theo NVD; None = từ đầu.
# Chỉ gồm lỗi nghiêm trọng / hay bị khai thác. Muốn đầy đủ & mới nhất: --online-cve.
CVE_DB_DATE = "2026-12"
CVE_DB = [
    {"id": "CVE-2026-86060", "product": "routeros", "cvss": 9.8,
     "ranges": [("6.0", "6.49.21"), ("7.0", "7.23.4"), ("7.24", "7.24.2")], "ports": [22],
     "fixed": "6.49.21 / 7.23.4 / 7.24.2",
     "desc": "Lỗi xử lý tên đăng nhập SSH cho phép leo thang đặc quyền, không cần đăng nhập trước."},
    {"id": "CVE-2026-67279", "product": "routeros", "cvss": 6.5,
     "ranges": [("6.0", "6.49.21"), ("7.0", "7.23.4"), ("7.24", "7.24.2")], "ports": [22],
     "fixed": "6.49.21 / 7.23.4 / 7.24.2",
     "desc": "SSH: client chưa xác thực có thể mở kênh và chạy lệnh tạo/ghi đè file."},
    {"id": "CVE-2026-67277", "product": "routeros", "cvss": 8.2,
     "ranges": [("6.0", "6.49.21"), ("7.0", "7.23.4"), ("7.24", "7.24.2")], "ports": [2000],
     "fixed": "6.49.21 / 7.23.4 / 7.24.2",
     "desc": "Bandwidth Test (btest): client chưa xác thực chạy được bài test UDP, rò rỉ bộ nhớ kernel."},
    {"id": "CVE-2024-54772", "product": "routeros", "cvss": 5.4,
     "ranges": [("6.43", "6.49.18"), ("7.1", "7.18")], "ports": [8291],
     "fixed": "6.49.18 / 7.18", "desc": "Winbox: dò được tên tài khoản hợp lệ."},
    {"id": "CVE-2023-41570", "product": "routeros", "cvss": 5.3,
     "ranges": [("7.1", "7.12")], "ports": [80, 443],
     "fixed": "7.12", "desc": "REST API: kiểm soát truy cập sai (bỏ qua danh sách IP cho phép)."},
    {"id": "CVE-2023-30800", "product": "routeros", "cvss": 7.5,
     "ranges": [("6.0", "6.49.10")], "ports": [80, 443, 8080],
     "fixed": "6.49.10", "desc": "Web server (www): làm hỏng heap, crash trang quản trị, không cần đăng nhập."},
    {"id": "CVE-2023-30799", "product": "routeros", "cvss": 9.1,
     "ranges": [(None, "6.48.7"), ("6.49", "6.49.7")], "ports": [8291, 80, 443],
     "fixed": "6.49.7", "desc": "Leo thang admin -> super-admin qua Winbox/HTTP, chạy được mã tuỳ ý (cần tài khoản admin)."},
    {"id": "CVE-2023-32154", "product": "routeros", "cvss": 7.5,
     "ranges": [(None, "6.48.7")], "ports": [],
     "fixed": "6.48.7", "desc": "RADVD (IPv6 Router Advertisement): ghi tràn bộ nhớ, RCE từ cùng mạng, không cần đăng nhập."},
    {"id": "CVE-2022-45313", "product": "routeros", "cvss": 8.8,
     "ranges": [(None, "7.5")], "ports": [],
     "fixed": "7.5", "desc": "Tiến trình hotspot: đọc ngoài vùng nhớ, có thể chạy mã tuỳ ý."},
    {"id": "CVE-2019-3978", "product": "routeros", "cvss": 7.5,
     "ranges": [(None, "6.44.6"), ("6.45", "6.45.7")], "ports": [8291],
     "fixed": "6.44.6 / 6.45.7", "desc": "Qua cổng 8291 ép router gửi truy vấn DNS tới server kẻ tấn công -> đầu độc DNS cache."},
    {"id": "CVE-2019-3924", "product": "routeros", "cvss": 7.5,
     "ranges": [(None, "6.42.12"), ("6.43", "6.43.12")], "ports": [8291],
     "fixed": "6.42.12 / 6.43.12", "desc": "Dùng router làm trung gian gửi request tới WAN/LAN -> vượt firewall, quét mạng."},
    {"id": "CVE-2018-1156", "product": "routeros", "cvss": 8.8,
     "ranges": [(None, "6.40.9"), ("6.41", "6.42.7")], "ports": [80, 443, 8080],
     "fixed": "6.40.9 / 6.42.7", "desc": "Tràn bộ đệm ở giao diện nâng cấp license, chạy mã tuỳ ý (cần đăng nhập)."},
    {"id": "CVE-2018-14847", "product": "routeros", "cvss": 9.1,
     "ranges": [(None, "6.42.1")], "ports": [8291],
     "fixed": "6.42.1", "desc": "Winbox: đọc file tuỳ ý không cần đăng nhập (lấy được file mật khẩu). Bị khai thác hàng loạt."},
    {"id": "CVE-2017-20149", "product": "routeros", "cvss": 9.8,
     "ranges": [(None, "6.37.5"), ("6.38", "6.38.5")], "ports": [80, 8080],
     "fixed": "6.37.5 / 6.38.5", "desc": "Chimay-Red: lỗi web server, chạy mã tuỳ ý không cần đăng nhập. Bị khai thác thực tế."},
    *[{"id": i, "product": "reyeeos", "cvss": sc, "ranges": [(None, "1.55.1916")], "ports": [80, 443],
       "fixed": "> 1.55.1915", "desc": "RG-EW: chèn lệnh qua API web (" + fn + "), RCE (cần đăng nhập)."}
      for i, sc, fn in [("CVE-2021-43163", 9.8, "checkNet"), ("CVE-2021-43159", 8.8, "setSessionTime"),
                        ("CVE-2021-43160", 8.8, "switchFastDhcp"), ("CVE-2021-43161", 8.8, "doSwitchApi"),
                        ("CVE-2021-43162", 8.8, "runPackDiagnose"), ("CVE-2021-43164", 8.8, "updateVersion")]],
    {"id": "CVE-2024-42936", "product": "reyeeos", "cvss": 9.8,
     "ranges": [("1.300.1422", "1.300.1423")], "ports": [],
     "fixed": "bản mới hơn 1.300.1422", "desc": "mqlink.elf: RCE qua bản tin MQTT giả mạo."},
    {"id": "CVE-2023-53881", "product": "reyeeos", "cvss": 9.2,
     "ranges": [("1.204.1614", "1.204.1615")], "ports": [],
     "fixed": "bản mới hơn 1.204.1614", "desc": "CWMP (TR-069) không mã hoá: nghe lén / sửa được liên lạc quản lý từ xa."},
    *[{"id": i, "product": "reyeeos", "cvss": sc, "ranges": [("2.206", "2.320")], "ports": [],
       "fixed": "2.320", "desc": "Ruijie Cloud / MQTT: " + d}
      for i, sc, d in [("CVE-2024-47547", 9.3, "cơ chế đổi mật khẩu yếu, vượt xác thực."),
                       ("CVE-2024-48874", 9.3, "ép proxy của Ruijie gửi request tuỳ ý (SSRF)."),
                       ("CVE-2024-46874", 9.2, "client MQTT gửi được bản tin tới topic của thiết bị khác."),
                       ("CVE-2024-52324", 9.2, "hàm nguy hiểm, bản tin MQTT độc chạy lệnh trên thiết bị."),
                       ("CVE-2024-45722", 8.7, "tính được thông tin đăng nhập MQTT của thiết bị."),
                       ("CVE-2024-47043", 8.7, "liên kết số serial với SĐT / mật khẩu người dùng."),
                       ("CVE-2024-47791", 8.7, "đăng ký nghe một phần topic MQTT của Ruijie.")]],
    {"id": "CVE-2024-6387", "product": "openssh", "cvss": 8.1,
     "ranges": [(None, "4.4"), ("8.5", "9.8")], "ports": [22],
     "fixed": "9.8p1", "desc": "regreSSHion: race condition ở sshd (glibc Linux), có thể RCE không cần đăng nhập. "
                              "Bản distro có thể đã vá ngầm dù số phiên bản cũ."},
]
LATEST_HINT = {"routeros": "RouterOS 6.49.21 (long-term v6), 7.23.4 (long-term v7) hoặc 7.24.2+ (stable)",
               "openssh": "OpenSSH 9.8p1 trở lên (hoặc bản vá của distro)",
               "reyeeos": "firmware ReyeeOS mới nhất trên Ruijie Cloud / trang hỗ trợ Ruijie"}

# Tra NVD: (từ khoá tìm kiếm, tên product trong CPE)
NVD_CPE = {"routeros": ("RouterOS", {"routeros"}), "openssh": ("OpenSSH", {"openssh"}),
           "reyeeos": ("Reyee", {"reyeeos", "reyee_os"})}


def vtuple(v):
    m = re.match(r"\d+(?:\.\d+)*", v or "")
    t = tuple(int(x) for x in m.group(0).split(".")) if m else ()
    return t + (0,) * (6 - len(t))


def in_ranges(version, ranges):
    v = vtuple(version)
    return any((start is None or v >= vtuple(start)) and v < vtuple(end) for start, end in ranges)


def cve_offline(versions, open_ports):
    hits = []
    for f in versions:
        for c in CVE_DB:
            if c["product"] == f["product"] and in_ranges(f["version"], c["ranges"]):
                exposed = (not c["ports"]) or any(p in open_ports for p in c["ports"])
                hits.append({**{k: c[k] for k in ("id", "cvss", "fixed", "desc", "ports")},
                             "product": f["product"], "version": f["version"],
                             "reachable": exposed, "source": "offline"})
    hits.sort(key=lambda h: (-h["reachable"], -h["cvss"]))
    return hits


def _nvd_match(version, cpe_match, products):
    """Phiên bản có nằm trong 1 cpeMatch 'vulnerable' của NVD không."""
    for x in cpe_match:
        parts = x.get("criteria", "").split(":")
        if not x.get("vulnerable") or len(parts) < 6 or parts[4] not in products:
            continue
        v = vtuple(version)
        if parts[5] not in ("*", "-"):
            if vtuple(parts[5]) == v:
                return True
            continue
        lo_i, lo_e = x.get("versionStartIncluding"), x.get("versionStartExcluding")
        hi_e, hi_i = x.get("versionEndExcluding"), x.get("versionEndIncluding")
        if not any((lo_i, lo_e, hi_e, hi_i)):
            return True  # mọi phiên bản
        if ((not lo_i or v >= vtuple(lo_i)) and (not lo_e or v > vtuple(lo_e))
                and (not hi_e or v < vtuple(hi_e)) and (not hi_i or v <= vtuple(hi_i))):
            return True
    return False


def cve_online(product, version):
    """Tra NVD 2.0 theo từ khoá sản phẩm rồi tự lọc theo khoảng phiên bản. Chỉ gửi tên sản phẩm."""
    keyword, products = NVD_CPE[product]
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&keywordSearch="
           + urllib.parse.quote(keyword))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=40) as r:
            data = json.load(r)
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:120]
    out = []
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        matches = [x for cf in c.get("configurations", []) for n in cf.get("nodes", [])
                   for x in n.get("cpeMatch", [])]
        if not _nvd_match(version, matches, products):
            continue
        metrics = c.get("metrics", {})
        score = None
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(k):
                score = metrics[k][0].get("cvssData", {}).get("baseScore")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"id": c.get("id"), "cvss": score, "desc": re.sub(r"\s+", " ", desc)[:220],
                    "product": product, "version": version, "source": "NVD"})
    out.sort(key=lambda h: -(h["cvss"] or 0))
    return out, None


def vuln_check(args, gw, mac, guess, open_ports, web, tips):
    det = detect_versions(gw, mac, guess, open_ports, web, args.timeout)
    if det["snmp_public"]:
        tips.append("SNMP trả lời với community mặc định 'public': lộ thông tin thiết bị, nên đổi community "
                    "hoặc chỉ cho phép IP quản trị.")
    if det["mndp"]:
        tips.append("MikroTik Neighbor Discovery (MNDP) đang bật trên LAN: lộ model, phiên bản, identity. "
                    "Nên giới hạn ở interface quản trị (IP > Neighbors > Discovery Settings).")
    if any(f["product"] == "reyeeos" for f in det["versions"]):
        tips.append("Trang đăng nhập để lộ phiên bản ReyeeOS cho bất kỳ ai trong LAN.")
    if args.fw_version:
        product, _, ver = args.fw_version.rpartition(":")
        default = ("routeros" if guess and "MikroTik" in guess else
                   "reyeeos" if guess and "Ruijie" in guess else "")
        product = product.lower() or default
        if product in NVD_CPE:
            det["versions"].insert(0, {"product": product, "version": ver, "source": "nhập tay (--fw-version)"})
        else:
            det["error"] = (f"--fw-version: không biết sản phẩm '{product or '?'}'. "
                            f"Ghi dạng <sản phẩm>:<phiên bản>, sản phẩm hỗ trợ: {', '.join(NVD_CPE)}")
    det["cves"] = cve_offline(det["versions"], open_ports)
    if args.online_cve:
        det["nvd"] = {}
        for f in det["versions"]:
            items, err = cve_online(f["product"], f["version"])
            det["nvd"][f"{f['product']} {f['version']}"] = {"items": items, "error": err}
    return det


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Kiểm tra gateway / firewall / captive portal của mạng hiện tại.")
    ap.add_argument("--gateway", help="IP gateway cần kiểm tra (mặc định: tự lấy default gateway)")
    ap.add_argument("--timeout", type=float, default=2.0, help="timeout mỗi kết nối, giây (mặc định 2)")
    ap.add_argument("--no-public-ip", action="store_true", help="không gọi api.ipify.org lấy IP public")
    ap.add_argument("--online-oui", action="store_true",
                    help="tra hãng theo MAC qua api.macvendors.com nếu bảng nội bộ không có (chỉ gửi OUI)")
    ap.add_argument("--json", action="store_true", help="in kết quả dạng JSON")
    ap.add_argument("--no-vuln", action="store_true",
                    help="bỏ qua phần dò phiên bản (MNDP, SNMP, banner) và đối chiếu CVE")
    ap.add_argument("--fw-version", metavar="[SP:]VER",
                    help="tự nhập phiên bản khi script không dò ra, vd 6.48.6 (MikroTik) hoặc "
                         "routeros:7.15.3, openssh:8.9p1")
    ap.add_argument("--online-cve", action="store_true",
                    help="tra thêm CVE mới nhất trên NVD (chỉ gửi tên sản phẩm + phiên bản)")
    args = ap.parse_args()

    gw, iface = default_route()
    gw = args.gateway or gw
    report = {"system": SYSTEM, "interface": iface, "local_ip": local_ip(), "gateway": gw,
              "dns": dns_servers(), "dhcp": dhcp_info(iface)}
    if not args.no_public_ip:
        report["public_ip"] = public_ip()
    report["captive_portal"] = captive_portal_check()

    if gw:
        mac = gateway_mac(gw)
        vendor = mac_vendor(mac, args.online_oui)
        with ThreadPoolExecutor(max_workers=16) as ex:
            states = dict(zip(MGMT_PORTS, ex.map(lambda p: tcp_open(gw, p, args.timeout), MGMT_PORTS)))
        open_ports = sorted(p for p, ok in states.items() if ok)
        with ThreadPoolExecutor(max_workers=8) as ex:
            web = list(ex.map(lambda p: probe_web(gw, p, args.timeout + 3),
                              [p for p in open_ports if p in WEB_PORTS]))
        guess, hints = fingerprint(vendor, open_ports, web)
        tips = advice(open_ports, web)
        report["gateway_info"] = {
            "mac": mac, "mac_vendor": vendor, "open_ports": open_ports,
            "web": web, "vendor_guess": guess, "evidence": hints, "advice": tips,
        }
        if not args.no_vuln:
            det = report["vuln"] = vuln_check(args, gw, mac, guess, open_ports, web, tips)
            det["online"] = args.online_cve
            # phiên bản dò được là bằng chứng mạnh nhất về hãng
            for f in det["versions"]:
                if f["product"] in PRODUCT_VENDOR and "nhập tay" not in f["source"]:
                    report["gateway_info"]["vendor_guess"] = PRODUCT_VENDOR[f["product"]]
                    hints.append(f"phiên bản {PRODUCT_NAMES[f['product']]} {f['version']} lấy từ {f['source']}")
                    break

    if args.json:
        for w in report.get("gateway_info", {}).get("web", []):
            (w.get("http") or {}).pop("_body", None)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print_report(report)


def print_report(r):
    bar = "=" * 72
    sec = lambda t: print(f"\n{bar}\n {t}\n{bar}")  # noqa: E731
    kv = lambda k, v: print(f"  {k:<22}: {v if v not in (None, '', []) else '-'}")  # noqa: E731

    sec("MẠNG HIỆN TẠI")
    kv("Hệ điều hành", r["system"])
    kv("Interface", r["interface"])
    kv("IP máy này", r["local_ip"])
    kv("Gateway", r["gateway"])
    kv("DNS", ", ".join(r["dns"]))
    for k, v in r["dhcp"].items():
        kv("DHCP " + k, v)
    if "public_ip" in r:
        kv("IP public", r["public_ip"])

    sec("CAPTIVE PORTAL (trang đăng nhập bắt buộc)")
    portal = None
    for c in r["captive_portal"]:
        line = f"  {c['name']:<10} HTTP {c.get('status', '-'):<4} {c['result']}"
        if c.get("portal_url"):
            line += f"  -> {c['portal_url']}"
            portal = portal or c["portal_url"]
        elif c.get("title"):
            line += f"  ({c['title']})"
        print(line)
    if r["dhcp"].get("captive_portal_option114"):
        portal = portal or r["dhcp"]["captive_portal_option114"]
        kv("DHCP option 114", r["dhcp"]["captive_portal_option114"])
    blocked = any(c["result"] != "OK" for c in r["captive_portal"])
    print("\n  => " + (f"CÓ captive portal: {portal}" if portal else
                       "Có dấu hiệu bị chặn/sửa nội dung, kiểm tra thêm." if blocked else
                       "KHÔNG có captive portal."))

    g = r.get("gateway_info")
    if not g:
        sec("GATEWAY")
        print("  Không tìm thấy default gateway.")
        return
    sec(f"FIREWALL / ROUTER {r['gateway']}")
    kv("MAC", g["mac"])
    kv("Hãng theo MAC", g["mac_vendor"])
    kv("Đoán hãng", g["vendor_guess"] or "chưa xác định")
    for h in g["evidence"]:
        print(f"    - {h}")

    print("\n  Cổng đang mở:")
    if not g["open_ports"]:
        print("    (không có cổng nào trong danh sách kiểm tra)")
    for p in g["open_ports"]:
        print(f"    {p:>5}/tcp  {MGMT_PORTS[p]}")

    print("\n  Trang web quản trị:")
    if not g["web"]:
        print("    (không có cổng web nào mở)")
    for w in g["web"]:
        h = w.get("http") or {}
        print(f"    - Cổng {w['port']}:")
        if w.get("tls_version"):
            print(f"        TLS     : {w['tls_version']}")
        if w.get("tls_error"):
            print(f"        TLS     : lỗi bắt tay ({w['tls_error']})")
        if w.get("subject"):
            print(f"        Cert    : {w['subject']}")
            print(f"        Issuer  : {w.get('issuer')}  (hết hạn {w.get('not_after')})")
        if "status" in h:
            print(f"        URL     : {h['url']}  -> HTTP {h['status']}")
            for k in ("server", "title", "location"):
                if h.get(k):
                    print(f"        {k.capitalize():<8}: {h[k]}")
        elif w.get("tls_error"):
            print("        => Cổng mở nhưng không vào được bằng trình duyệt.")

    if "vuln" in r:
        print_vuln(r["vuln"], sec, g)

    if g["advice"]:
        sec("GHI CHÚ BẢO MẬT")
        for t in g["advice"]:
            print(f"  - {t}")
    print()


def _sev(score):
    if score is None:
        return "?"
    return ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else
            "MEDIUM" if score >= 4 else "LOW")


def print_vuln(v, sec, g):
    sec("PHIÊN BẢN & LỖ HỔNG ĐÃ BIẾT (CVE)")
    print("  Nguồn đã thử:")
    for s in v["sources"]:
        print(f"    - {s}")
    if v.get("mndp"):
        m = v["mndp"]
        print(f"    - MNDP: identity={m.get('identity', '-')}, board={m.get('board', '-')}, "
              f"version={m.get('version', '-')}")
    for port, b in v["banners"].items():
        print(f"    - Banner cổng {port}: {b.splitlines()[0][:100]}")
    if v.get("model"):
        print(f"    - Model trên trang web: {v['model']}")
    if v.get("error"):
        print(f"\n  ! {v['error']}")

    if not v["versions"]:
        print("\n  Không dò được phiên bản phần mềm của thiết bị (thiết bị không để lộ - đây là cấu hình tốt).")
        if g.get("vendor_guess") and ("MikroTik" in g["vendor_guess"] or "Ruijie" in g["vendor_guess"]):
            print("  Xem phiên bản ở màn hình đăng nhập Winbox hoặc System > Resources, rồi chạy lại:")
            print("      python3 netcheck.py --fw-version 6.48.6            (thay bằng phiên bản thật)")
            print("      python3 netcheck.py --fw-version 6.48.6 --online-cve   (tra thêm NVD)")
        else:
            print("  Nếu biết phiên bản, chạy lại với --fw-version <sản phẩm>:<phiên bản> "
                  f"(sản phẩm hỗ trợ: {', '.join(NVD_CPE)}).")
        return

    print("\n  Phiên bản phát hiện:")
    for f in v["versions"]:
        print(f"    - {PRODUCT_NAMES.get(f['product'], f['product'])} {f['version']}  (từ {f['source']})")

    print(f"\n  CVE khớp phiên bản (bảng offline, cập nhật {CVE_DB_DATE}):")
    if not v["cves"]:
        print("    Không khớp CVE nào trong bảng offline."
              + ("" if v.get("online") else " Dùng --online-cve để tra đầy đủ trên NVD."))
    for c in v["cves"]:
        flag = "" if c["reachable"] else "   [dịch vụ liên quan đang đóng từ LAN]"
        print(f"    [{_sev(c['cvss']):<8} {c['cvss']:>4}] {c['id']}  -> vá ở {c['fixed']}{flag}")
        print(f"        {c['desc']}")
    if v["cves"]:
        for p in dict.fromkeys(c["product"] for c in v["cves"]):
            print(f"\n  => Nâng cấp lên {LATEST_HINT.get(p, 'bản mới nhất')}.")

    for key, res in (v.get("nvd") or {}).items():
        print(f"\n  NVD ({key}):")
        if res["error"]:
            print(f"    Lỗi tra NVD: {res['error']}")
            continue
        if not res["items"]:
            print("    NVD không có CVE nào khớp.")
        offline_ids = {c["id"] for c in v["cves"]}
        for c in res["items"]:
            mark = "  (đã có ở trên)" if c["id"] in offline_ids else ""
            score = "-" if c["cvss"] is None else c["cvss"]
            print(f"    [{_sev(c['cvss']):<8} {score:>4}] {c['id']}{mark}")
            if not mark:
                print(f"        {c['desc']}")
    print("\n  Lưu ý: đối chiếu theo số phiên bản, chưa khai thác thử. Nhiều CVE chỉ khai thác được khi "
          "dịch vụ liên quan bật / truy cập được.")


if __name__ == "__main__":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        main()
    except KeyboardInterrupt:
        sys.exit(130)
