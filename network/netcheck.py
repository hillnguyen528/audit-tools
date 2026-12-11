#!/usr/bin/env python3
"""
netcheck.py - kiểm tra nhanh mạng đang kết nối: gateway, DNS, captive portal,
và firewall/router (hãng, trang quản trị, cổng quản trị đang mở).

Chỉ dùng thư viện chuẩn Python 3.8+. Chạy được trên macOS, Linux, Windows.
Chỉ kiểm tra ĐÚNG gateway (hoặc IP truyền vào --gateway), KHÔNG quét cả mạng.

    python3 netcheck.py                 # kiểm tra đầy đủ
    python3 netcheck.py --json          # xuất JSON
    python3 netcheck.py --no-public-ip  # không hỏi dịch vụ ngoài để lấy IP public
    python3 netcheck.py --gateway 192.168.1.1
"""
import argparse
import http.client
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.error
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


def http_info(host, port, use_tls, timeout):
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}" + ("" if port in (80, 443) and
                                  ((port == 443) == use_tls) else f":{port}") + "/"
    try:
        if use_tls:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_ssl_ctx())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": UA})
        r = conn.getresponse()
        body = r.read(65536).decode("utf-8", "replace")
        conn.close()
        t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        return {"url": url, "status": r.status, "server": r.getheader("Server"),
                "location": r.getheader("Location"),
                "title": re.sub(r"\s+", " ", t.group(1)).strip() if t else None,
                "_body": body[:4000]}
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


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Kiểm tra gateway / firewall / captive portal của mạng hiện tại.")
    ap.add_argument("--gateway", help="IP gateway cần kiểm tra (mặc định: tự lấy default gateway)")
    ap.add_argument("--timeout", type=float, default=2.0, help="timeout mỗi kết nối, giây (mặc định 2)")
    ap.add_argument("--no-public-ip", action="store_true", help="không gọi api.ipify.org lấy IP public")
    ap.add_argument("--online-oui", action="store_true",
                    help="tra hãng theo MAC qua api.macvendors.com nếu bảng nội bộ không có (chỉ gửi OUI)")
    ap.add_argument("--json", action="store_true", help="in kết quả dạng JSON")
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
        report["gateway_info"] = {
            "mac": mac, "mac_vendor": vendor, "open_ports": open_ports,
            "web": web, "vendor_guess": guess, "evidence": hints,
            "advice": advice(open_ports, web),
        }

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

    if g["advice"]:
        sec("GHI CHÚ BẢO MẬT")
        for t in g["advice"]:
            print(f"  - {t}")
    print()


if __name__ == "__main__":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        main()
    except KeyboardInterrupt:
        sys.exit(130)
