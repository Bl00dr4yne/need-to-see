#!/usr/bin/env python3
import base64
from dataclasses import dataclass, field
import hashlib
import ipaddress
import locale
import os
import queue
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk
from urllib.parse import urljoin, urlparse

try:
    locale.setlocale(locale.LC_NUMERIC, "C")
except locale.Error:
    pass

IS_WIN = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
MONO_FONT = "Consolas" if IS_WIN else ("Menlo" if IS_MAC else "DejaVu Sans Mono")

if IS_WIN:
    _base_dir = os.path.dirname(os.path.abspath(__file__))
    for _dll_dir in (
        _base_dir,
        os.path.join(_base_dir, "mpv"),
        r"C:\Program Files\VideoLAN\VLC",
        r"C:\Program Files (x86)\VideoLAN\VLC",
    ):
        if os.path.isdir(_dll_dir):
            try:
                os.add_dll_directory(_dll_dir)
            except Exception:
                pass
            os.environ["PATH"] = _dll_dir + os.pathsep + os.environ.get("PATH", "")

try:
    import mpv
    HAS_MPV = True
except Exception:
    mpv = None
    HAS_MPV = False

try:
    import vlc
    HAS_VLC = True
except Exception:
    vlc = None
    HAS_VLC = False


USER_AGENTS = (
    "Lavf60.3.100",
    "LibVLC/3.0.18 (LIVE555 Streaming Media)",
    "QuickTime/7.6.2 (qtver=7.6.2;os=Windows NT 5.1Service Pack 3)",
)
MAX_LOG_LINES = 1200

PALETTE = {
    "bg": "#0e0e0c",
    "panel": "#151512",
    "border": "#2a2820",
    "void": "#090908",
    "text": "#ebe6dc",
    "sand": "#c4b698",
    "muted": "#827d70",
    "dim": "#545047",
    "gold": "#d4b26a",
    "gold_hi": "#eed494",
    "gold_bg": "#231f14",
    "err": "#b8736a",
    "btn": "#1c1b16",
    "btn_hover": "#27251e",
}

EYE_BIG = "\n".join([
    "       . - ~ ~ ~ - .       ",
    "   . '     . - .     ' .   ",
    " /       /   _   \\       \\ ",
    "(       |  ( o )  |       )",
    " \\       \\   '   /       / ",
    "   ' .     ' - '     . '   ",
    "       ' - . _ . - '       ",
])

SIDE_EYES = {
    "idle": "\n".join([
        "   . - ~ - .   ",
        " /     _     \\ ",
        "(    ( o )    )",
        " \\     '     / ",
        "   ' - _ - '   ",
    ]),
    "left": "\n".join([
        "   . - ~ - .   ",
        " /  _        \\ ",
        "( ( o )       )",
        " \\  '        / ",
        "   ' - _ - '   ",
    ]),
    "right": "\n".join([
        "   . - ~ - .   ",
        " /        _  \\ ",
        "(       ( o ) )",
        " \\        '  / ",
        "   ' - _ - '   ",
    ]),
    "watching": "\n".join([
        "   . - ~ - .   ",
        " /    ___    \\ ",
        "(   (  ●  )   )",
        " \\    '''    / ",
        "   ' - _ - '   ",
    ]),
    "error": "\n".join([
        "   . - ~ - .   ",
        " /           \\ ",
        "(    - - -    )",
        " \\           / ",
        "   ' - _ - '   ",
    ]),
}


@dataclass
class RTSPFrame:
    version: str
    status: int
    reason: str
    headers: dict
    body: bytes = b""


@dataclass
class SDPInfo:
    raw: str = ""
    content_base: str = ""
    video_codec: str = ""
    video_pt: str = "96"
    video_control: str = ""
    has_sprop: bool = False
    video_tracks: int = 0
    fps: str = ""
    resolution: str = ""
    audio_codec: str = ""
    audio_control: str = ""


@dataclass
class PlaybackCandidate:
    engine: str
    transport: str
    boost_probe: bool = False
    genpts: bool = False
    user_agent: str = USER_AGENTS[0]
    note: str = ""
    timeout: float = 8.5

    @property
    def label(self):
        extra = ", genpts" if self.genpts else ""
        return f"{self.engine} ({self.transport}{extra})"


@dataclass
class ProbeReport:
    url: str
    host: str = ""
    port: int = 554
    path: str = "/"
    use_tls: bool = False
    reachable: bool = False
    connect_ms: float = 0.0
    vpn_interfaces: list = field(default_factory=list)
    server_banner: str = ""
    options_status: int = 0
    describe_status: int = 0
    auth_scheme: str = ""
    dialect_relative_uri: bool = False
    dialect_missing_cseq: bool = False
    dialect_user_agent: str = USER_AGENTS[0]
    sdp: SDPInfo = field(default_factory=SDPInfo)
    tcp_supported: bool | None = None
    udp_supported: bool | None = None
    play_status: int = 0
    rtp_packets: int = 0
    rtp_bytes: int = 0
    rtp_idr_seen: bool = False
    dead_media_suspected: bool = False
    error_reason: str = ""
    summary: str = ""
    candidates: list = field(default_factory=list)


TUN_PREFIXES = ("tun", "wg", "tap", "ppp")
WIN_VPN_RE = re.compile(r"(wireguard|wintun|openvpn|tap|tun|ppp|zerotier|tailscale|vpn|anyconnect|forti)", re.IGNORECASE)


def default_port_for_scheme(scheme):
    return 322 if (scheme or "").lower() == "rtsps" else 554


def detect_vpn_interfaces():
    found = []
    if IS_WIN:
        try:
            res = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                timeout=2.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            txt = res.stdout.decode("utf-8", errors="ignore")
            if not txt.strip():
                txt = res.stdout.decode("cp866", errors="ignore")
            cur_name = ""
            has_ip = False
            disconnected = False
            for raw_ln in txt.splitlines():
                ln = raw_ln.rstrip()
                if not ln:
                    continue
                if not raw_ln[0].isspace() and ln.endswith(":"):
                    if cur_name and has_ip and not disconnected and WIN_VPN_RE.search(cur_name):
                        found.append(cur_name)
                    cur_name = ln[:-1].strip()
                    has_ip = False
                    disconnected = False
                else:
                    low = ln.lower()
                    if "media disconnected" in low or "отключен" in low:
                        disconnected = True
                    elif "ipv4" in low or "ip-адрес" in low or "address" in low:
                        if re.search(r"\d+\.\d+\.\d+\.\d+", ln):
                            has_ip = True
            if cur_name and has_ip and not disconnected and WIN_VPN_RE.search(cur_name):
                found.append(cur_name)
        except Exception:
            pass
        return found

    try:
        for iface in sorted(os.listdir("/sys/class/net")):
            if not iface.startswith(TUN_PREFIXES):
                continue
            state_path = f"/sys/class/net/{iface}/operstate"
            try:
                with open(state_path, "r", encoding="utf-8") as fh:
                    state = fh.read().strip().lower()
            except Exception:
                state = "unknown"
            if state != "down":
                found.append(iface)
    except Exception:
        pass
    return found


def is_external_ip(host):
    try:
        ip_obj = ipaddress.ip_address(host)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved)
    except ValueError:
        return False


class RTSPAuthHelper:
    def __init__(self, username="", password=""):
        self.username = username or ""
        self.password = password or ""
        self.scheme = ""
        self.params = {}
        self.nc = 0

    def parse_challenge(self, header_val):
        header_val = (header_val or "").strip()
        if not header_val:
            return
        lower = header_val.lower()
        if lower.startswith("digest "):
            self.scheme = "Digest"
            parsed = {}
            for m in re.finditer(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', header_val[7:]):
                k = m.group(1).lower()
                v = m.group(2) if m.group(2) is not None else m.group(3)
                parsed[k] = v
            self.params = parsed
        elif lower.startswith("basic"):
            self.scheme = "Basic"
            m = re.search(r'realm="([^"]*)"', header_val, re.IGNORECASE)
            self.params = {"realm": m.group(1) if m else ""}

    def build_header(self, method, uri):
        if self.scheme == "Basic":
            token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            return f"Basic {token}"

        if self.scheme == "Digest":
            realm = self.params.get("realm", "")
            nonce = self.params.get("nonce", "")
            qop_raw = self.params.get("qop", "")
            alg = self.params.get("algorithm", "MD5").upper()
            opaque = self.params.get("opaque")
            h_fn = (
                (lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest())
                if alg.startswith("SHA-256")
                else (lambda s: hashlib.md5(s.encode("utf-8")).hexdigest())
            )
            ha1 = h_fn(f"{self.username}:{realm}:{self.password}")
            if alg.endswith("-SESS"):
                ha1 = h_fn(f"{ha1}:{nonce}:{os.urandom(8).hex()}")
            ha2 = h_fn(f"{method}:{uri}")
            qop_opts = [q.strip().lower() for q in qop_raw.split(",") if q.strip()]
            if "auth" in qop_opts:
                self.nc += 1
                nc_str = f"{self.nc:08x}"
                cnonce = os.urandom(8).hex()
                resp = h_fn(f"{ha1}:{nonce}:{nc_str}:{cnonce}:auth:{ha2}")
                parts = [
                    f'username="{self.username}"',
                    f'realm="{realm}"',
                    f'nonce="{nonce}"',
                    f'uri="{uri}"',
                    f'response="{resp}"',
                    "qop=auth",
                    f"nc={nc_str}",
                    f'cnonce="{cnonce}"',
                ]
            else:
                resp = h_fn(f"{ha1}:{nonce}:{ha2}")
                parts = [
                    f'username="{self.username}"',
                    f'realm="{realm}"',
                    f'nonce="{nonce}"',
                    f'uri="{uri}"',
                    f'response="{resp}"',
                ]
            if opaque is not None:
                parts.append(f'opaque="{opaque}"')
            return "Digest " + ", ".join(parts)
        return ""


class SDPParser:
    @staticmethod
    def parse(raw_sdp, content_base="", base_url=""):
        info = SDPInfo(raw=raw_sdp, content_base=content_base)
        current_media = ""
        for raw_line in raw_sdp.splitlines():
            line = raw_line.strip()
            if not line or "=" not in line:
                continue
            key, val = line.split("=", 1)
            if key == "m":
                parts = val.split()
                current_media = parts[0].lower() if parts else ""
                if current_media == "video":
                    info.video_tracks += 1
                    if len(parts) >= 4 and info.video_tracks == 1:
                        info.video_pt = parts[3].strip()
            elif key == "a":
                attr, aval = val.split(":", 1) if ":" in val else (val, "")
                attr = attr.lower().strip()
                aval = aval.strip()
                if attr == "rtpmap":
                    m = re.match(r"^(\d+)\s+([^/\s]+)", aval)
                    if m:
                        pt, codec = m.group(1), m.group(2).upper()
                        if current_media == "video" and not info.video_codec:
                            info.video_codec = codec
                            info.video_pt = pt
                        elif current_media == "audio" and not info.audio_codec:
                            info.audio_codec = codec
                elif attr == "fmtp" and current_media == "video":
                    low = aval.lower()
                    if any(k in low for k in ("sprop-parameter-sets", "sprop-sps", "sprop-vps", "config=")):
                        info.has_sprop = True
                elif attr == "framerate" and current_media == "video" and not info.fps:
                    info.fps = aval
                elif attr in ("x-dimensions", "framesize") and current_media == "video" and not info.resolution:
                    m_dim = re.search(r"(\d+)\s*[,xX\-]\s*(\d+)", aval)
                    if m_dim:
                        info.resolution = f"{m_dim.group(1)}x{m_dim.group(2)}"
                elif attr == "control":
                    resolved = SDPParser._resolve_control(aval, content_base, base_url)
                    if current_media == "video" and not info.video_control:
                        info.video_control = resolved
                    elif current_media == "audio" and not info.audio_control:
                        info.audio_control = resolved

        if not info.video_control:
            info.video_control = content_base or base_url
        return info

    @staticmethod
    def _resolve_control(ctrl, content_base, base_url):
        if ctrl.lower().startswith(("rtsp://", "rtsps://")):
            return ctrl
        base = content_base or base_url
        if not base:
            return ctrl
        if ctrl == "*":
            return base
        if not base.endswith("/") and "/" not in ctrl:
            return base.rstrip("/") + "/" + ctrl
        return urljoin(base if base.endswith("/") else base + "/", ctrl)


class RTSPWire:
    @staticmethod
    def connect(host, port, timeout, use_tls=False):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        t0 = time.monotonic()
        try:
            sock.connect((host, port))
            ms = (time.monotonic() - t0) * 1000.0
            if use_tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sni_host = None
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    sni_host = host or None
                sock = ctx.wrap_socket(sock, server_hostname=sni_host)
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            raise
        return sock, ms

    @staticmethod
    def send_request(sock, method, uri, cseq, user_agent, extra_headers=None):
        lines = [
            f"{method} {uri} RTSP/1.0",
            f"CSeq: {cseq}",
            f"User-Agent: {user_agent}",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii", errors="ignore"))

    @staticmethod
    def read_frame(sock, timeout, carry=b""):
        buf = carry
        deadline = time.monotonic() + timeout

        while True:
            while buf.startswith(b"$"):
                while len(buf) < 4:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise socket.timeout("response timeout")
                    sock.settimeout(rem)
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise EOFError("connection closed")
                    buf += chunk
                plen = struct.unpack("!H", buf[2:4])[0]
                while len(buf) < 4 + plen:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise socket.timeout("response timeout")
                    sock.settimeout(rem)
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise EOFError("connection closed")
                    buf += chunk
                buf = buf[4 + plen :]

            if b"\r\n\r\n" in buf or b"\n\n" in buf:
                break

            rem = deadline - time.monotonic()
            if rem <= 0:
                raise socket.timeout("response timeout")
            sock.settimeout(rem)
            chunk = sock.recv(4096)
            if not chunk:
                if not buf:
                    raise EOFError("connection closed")
                break
            buf += chunk
            if len(buf) > 262144:
                raise ValueError("response header too large")

        if b"\r\n\r\n" in buf:
            head_raw, rest = buf.split(b"\r\n\r\n", 1)
        elif b"\n\n" in buf:
            head_raw, rest = buf.split(b"\n\n", 1)
        else:
            head_raw, rest = buf, b""

        head_lines = [ln for ln in head_raw.decode("latin-1", errors="ignore").splitlines() if ln.strip()]
        if not head_lines:
            raise EOFError("empty response")

        first = head_lines[0].strip()
        m = re.match(r"^RTSP/(\d+\.\d+)\s+(\d{3})(?:\s+(.*))?$", first, re.IGNORECASE)
        if not m:
            raise ValueError(f"non-RTSP reply: {first[:60]}")

        headers = {}
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        body = rest
        cl_val = headers.get("content-length")
        if cl_val is not None:
            try:
                need_len = int(cl_val.strip())
            except ValueError:
                need_len = 0
            while len(body) < need_len:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                sock.settimeout(rem)
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body += chunk
            extra = body[need_len:]
            body = body[:need_len]
        else:
            extra = b""

        return (
            RTSPFrame(
                version="RTSP/" + m.group(1),
                status=int(m.group(2)),
                reason=(m.group(3) or "").strip(),
                headers=headers,
                body=body,
            ),
            extra,
        )


class RTSPProbe:
    def __init__(self, timeout=3.5, allow_udp=False, log_cb=None):
        self.timeout = float(timeout)
        self.allow_udp = bool(allow_udp)
        self.log_cb = log_cb

    def _log(self, level, msg):
        if self.log_cb:
            self.log_cb(level, msg)

    @staticmethod
    def normalize_url(raw_text):
        text = raw_text.strip()
        if not text:
            return ""
        if "://" not in text:
            text = f"rtsp://{text}:554/11"
        parsed = urlparse(text)
        scheme = (parsed.scheme or "rtsp").lower()
        if not parsed.path:
            port_part = f":{parsed.port}" if parsed.port else f":{default_port_for_scheme(scheme)}"
            auth_part = ""
            if parsed.username is not None:
                pwd = parsed.password or ""
                auth_part = f"{parsed.username}:{pwd}@"
            return f"{scheme}://{auth_part}{parsed.hostname}{port_part}/11"
        return text

    @staticmethod
    def strip_auth_url(parsed):
        scheme = (parsed.scheme or "rtsp").lower()
        port = parsed.port or default_port_for_scheme(scheme)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return f"{scheme}://{parsed.hostname}:{port}{path}", path

    def _send_read(self, sock, method, uri, cseq, ua, extra_headers=None, carry=b""):
        RTSPWire.send_request(sock, method, uri, cseq, ua, extra_headers)
        return RTSPWire.read_frame(sock, self.timeout, carry=carry)

    def _sniff_rtp_after_play(self, sock, initial_bytes, codec_name, duration=1.1):
        buf = initial_bytes
        pkts = 0
        total_bytes = 0
        idr_seen = False
        deadline = time.monotonic() + duration

        while time.monotonic() < deadline and (pkts < 6 or total_bytes < 8192):
            while len(buf) >= 4:
                if buf[0] != 0x24:
                    idx = buf.find(b"$")
                    if idx == -1:
                        buf = b""
                        break
                    buf = buf[idx:]
                    if len(buf) < 4:
                        break
                ch = buf[1]
                plen = struct.unpack("!H", buf[2:4])[0]
                if len(buf) < 4 + plen:
                    break
                payload = buf[4 : 4 + plen]
                buf = buf[4 + plen :]
                if ch in (0, 2) and len(payload) >= 12:
                    pkts += 1
                    total_bytes += len(payload)
                    nal_area = payload[12:]
                    if nal_area:
                        if codec_name == "H264":
                            ntype = nal_area[0] & 0x1F
                            if ntype in (5, 7, 8, 28):
                                if ntype == 28 and len(nal_area) > 1 and (nal_area[1] & 0x1F) == 5:
                                    idr_seen = True
                                elif ntype in (5, 7, 8):
                                    idr_seen = True
                        elif codec_name in ("H265", "HEVC"):
                            ntype = (nal_area[0] >> 1) & 0x3F
                            if ntype in (19, 20, 32, 33, 34):
                                idr_seen = True
            if pkts >= 6 and total_bytes >= 8192:
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            sock.settimeout(min(rem, 0.35))
            try:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buf += chunk
            except socket.timeout:
                continue
            except OSError:
                break
        return pkts, total_bytes, idr_seen

    def probe(self, raw_url, _redirect_depth=0):
        url = self.normalize_url(raw_url)
        parsed = urlparse(url)
        scheme = (parsed.scheme or "rtsp").lower()
        use_tls = scheme == "rtsps"
        host = parsed.hostname or ""
        port = parsed.port or default_port_for_scheme(scheme)
        clean_url, rel_path = self.strip_auth_url(parsed)
        report = ProbeReport(url=url, host=host, port=port, path=rel_path, use_tls=use_tls)

        if not host:
            report.error_reason = "invalid rtsp url"
            return self._build_plan(report)

        auth = RTSPAuthHelper(parsed.username or "", parsed.password or "")
        sock = None
        cseq = 1
        session_id = ""
        carry = b""

        def _reconnect():
            s, _ = RTSPWire.connect(host, port, self.timeout, use_tls=use_tls)
            return s, 1, b""

        try:
            proto_note = " (tls)" if use_tls else ""
            self._log("info", f"connecting to {host}:{port}{proto_note}...")
            sock, ms = RTSPWire.connect(host, port, self.timeout, use_tls=use_tls)
            report.reachable = True
            report.connect_ms = ms
            conn_kind = "tls connected" if use_tls else "tcp connected"
            self._log("gold", f"{conn_kind} ({ms:.0f} ms)")
            if ms <= 2.5 and is_external_ip(host):
                vpns = detect_vpn_interfaces()
                report.vpn_interfaces = vpns
                if vpns:
                    self._log("sand", f"vpn is enabled ({', '.join(vpns)}) — {ms:.0f} ms tcp via tunnel/proxy")
                else:
                    self._log("sand", f"note: {ms:.0f} ms tcp on external ip (possible local proxy)")
        except ssl.SSLError as e:
            report.error_reason = f"tls handshake error: {e}"
            self._log("err", report.error_reason)
            return self._build_plan(report)
        except ConnectionRefusedError:
            report.error_reason = f"port {port} closed (connection refused)"
            self._log("err", report.error_reason)
            return self._build_plan(report)
        except socket.timeout:
            report.error_reason = "connection timed out"
            self._log("err", report.error_reason)
            return self._build_plan(report)
        except OSError as e:
            report.error_reason = f"network error: {e}"
            self._log("err", report.error_reason)
            return self._build_plan(report)

        try:
            active_ua = USER_AGENTS[0]
            for opt_uri in (clean_url, "*"):
                try:
                    opt, carry = self._send_read(sock, "OPTIONS", opt_uri, cseq, active_ua, carry=carry)
                    cseq += 1
                    report.options_status = opt.status
                    if "server" in opt.headers:
                        report.server_banner = opt.headers["server"]
                    if "cseq" not in opt.headers:
                        report.dialect_missing_cseq = True
                    banner_txt = f" ({report.server_banner})" if report.server_banner else ""
                    self._log("info", f"OPTIONS -> {opt.status} {opt.reason}{banner_txt}")
                    if opt.status == 401 and "www-authenticate" in opt.headers:
                        auth.parse_challenge(opt.headers["www-authenticate"])
                        report.auth_scheme = auth.scheme
                    if "close" in opt.headers.get("connection", "").lower():
                        sock.close()
                        sock, cseq, carry = _reconnect()
                    break
                except (EOFError, ConnectionResetError, BrokenPipeError, socket.timeout, ssl.SSLError):
                    try:
                        sock.close()
                    except Exception:
                        pass
                    sock, cseq, carry = _reconnect()
                except ValueError as e:
                    report.error_reason = str(e)
                    self._log("err", report.error_reason)
                    return self._build_plan(report)

            desc = None
            attempts = [
                (clean_url, False, USER_AGENTS[0]),
                (rel_path, True, USER_AGENTS[0]),
                (clean_url, False, USER_AGENTS[1]),
                (rel_path, True, USER_AGENTS[1]),
                (clean_url, False, USER_AGENTS[2]),
            ]
            for idx_try, (desc_uri, is_rel, ua) in enumerate(attempts):
                if sock is None:
                    sock, cseq, carry = _reconnect()

                headers = {"Accept": "application/sdp"}
                if auth.scheme:
                    headers["Authorization"] = auth.build_header("DESCRIBE", desc_uri)

                try:
                    frame, carry = self._send_read(sock, "DESCRIBE", desc_uri, cseq, ua, headers, carry=carry)
                    cseq += 1
                except (EOFError, ConnectionResetError, BrokenPipeError, socket.timeout, ssl.SSLError) as e:
                    try:
                        sock.close()
                    except Exception:
                        pass
                    sock = None
                    carry = b""
                    if idx_try == 0:
                        self._log("sand", "DESCRIBE dropped on full URI, retrying relative/alt UA...")
                    if idx_try + 1 < len(attempts):
                        continue
                    report.error_reason = f"dropped on DESCRIBE ({e})"
                    break
                except ValueError as e:
                    report.error_reason = str(e)
                    break

                if "cseq" not in frame.headers:
                    report.dialect_missing_cseq = True
                if "server" in frame.headers and not report.server_banner:
                    report.server_banner = frame.headers["server"]

                if frame.status in (301, 302) and "location" in frame.headers and _redirect_depth < 2:
                    loc = frame.headers["location"].strip()
                    if loc.lower().startswith(("rtsp://", "rtsps://")):
                        self._log("sand", f"redirect {frame.status} -> {loc}")
                        sock.close()
                        sock = None
                        return self.probe(loc, _redirect_depth=_redirect_depth + 1)

                if frame.status == 401 and "www-authenticate" in frame.headers:
                    auth.parse_challenge(frame.headers["www-authenticate"])
                    report.auth_scheme = auth.scheme
                    self._log("sand", f"DESCRIBE -> 401 ({auth.scheme}), sending credentials...")
                    if "close" in frame.headers.get("connection", "").lower():
                        sock.close()
                        sock, cseq, carry = _reconnect()
                    auth_hdr = auth.build_header("DESCRIBE", desc_uri)
                    frame, carry = self._send_read(
                        sock,
                        "DESCRIBE",
                        desc_uri,
                        cseq,
                        ua,
                        {"Accept": "application/sdp", "Authorization": auth_hdr},
                        carry=carry,
                    )
                    cseq += 1

                if frame.status in (400, 403) and idx_try + 1 < len(attempts):
                    if frame.status == 400 and not is_rel:
                        self._log("sand", "DESCRIBE -> 400 on full URI, retrying relative path...")
                    elif frame.status == 403:
                        self._log("sand", f"DESCRIBE -> 403 with {ua.split('/')[0]}, trying next User-Agent...")
                    if "close" in frame.headers.get("connection", "").lower():
                        sock.close()
                        sock = None
                        carry = b""
                    continue

                desc = frame
                active_ua = ua
                report.describe_status = frame.status
                report.dialect_relative_uri = is_rel
                report.dialect_user_agent = ua
                break

            if desc is None:
                if not report.error_reason:
                    report.error_reason = "no DESCRIBE response"
                self._log("err", report.error_reason)
                return self._build_plan(report)

            if desc.status != 200:
                if desc.status == 401:
                    report.error_reason = f"auth required (401 {report.auth_scheme or ''})".strip()
                elif desc.status in (404, 454):
                    report.error_reason = f"stream path '{rel_path}' not found ({desc.status})"
                elif desc.status == 403:
                    report.error_reason = "forbidden (403)"
                else:
                    report.error_reason = f"DESCRIBE returned {desc.status} {desc.reason}"
                self._log("err", report.error_reason)
                return self._build_plan(report)

            sdp_text = desc.body.decode("latin-1", errors="ignore")
            cbase = desc.headers.get("content-base", "") or desc.headers.get("content-location", "")
            effective_base = rel_path if report.dialect_relative_uri else clean_url
            report.sdp = SDPParser.parse(sdp_text, content_base=cbase, base_url=effective_base)

            codec = report.sdp.video_codec or "?"
            audio = report.sdp.audio_codec or "no audio"
            sprop = "sprop in SDP" if report.sdp.has_sprop else "inline SPS/PPS"
            extra = []
            if report.sdp.resolution:
                extra.append(report.sdp.resolution)
            if report.sdp.fps:
                extra.append(f"{report.sdp.fps}fps")
            if report.sdp.video_tracks > 1:
                extra.append(f"{report.sdp.video_tracks} tracks")
            extra_s = f" | {', '.join(extra)}" if extra else ""
            self._log("gold", f"DESCRIBE -> 200 OK | {codec}, {audio}, {sprop}{extra_s}")

            setup_uri = report.sdp.video_control or effective_base
            if report.dialect_relative_uri and setup_uri.lower().startswith(("rtsp://", "rtsps://")):
                sp = urlparse(setup_uri)
                setup_uri = sp.path + (f"?{sp.query}" if sp.query else "")

            if "close" in desc.headers.get("connection", "").lower() or sock is None:
                if sock:
                    sock.close()
                sock, cseq, carry = _reconnect()

            tcp_hdr = {"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"}
            if auth.scheme:
                tcp_hdr["Authorization"] = auth.build_header("SETUP", setup_uri)

            try:
                setup, carry = self._send_read(sock, "SETUP", setup_uri, cseq, active_ua, tcp_hdr, carry=carry)
                cseq += 1
                if setup.status == 401 and "www-authenticate" in setup.headers:
                    auth.parse_challenge(setup.headers["www-authenticate"])
                    tcp_hdr["Authorization"] = auth.build_header("SETUP", setup_uri)
                    setup, carry = self._send_read(sock, "SETUP", setup_uri, cseq, active_ua, tcp_hdr, carry=carry)
                    cseq += 1

                if setup.status == 200:
                    report.tcp_supported = True
                    session_id = setup.headers.get("session", "").split(";", 1)[0].strip()
                    self._log("gold", "SETUP TCP -> 200 OK")

                    if session_id and report.sdp.audio_control:
                        audio_uri = report.sdp.audio_control
                        if report.dialect_relative_uri and audio_uri.lower().startswith(("rtsp://", "rtsps://")):
                            ap = urlparse(audio_uri)
                            audio_uri = ap.path + (f"?{ap.query}" if ap.query else "")
                        aud_hdr = {
                            "Transport": "RTP/AVP/TCP;unicast;interleaved=2-3",
                            "Session": session_id,
                        }
                        if auth.scheme:
                            aud_hdr["Authorization"] = auth.build_header("SETUP", audio_uri)
                        try:
                            aud_setup, carry = self._send_read(
                                sock, "SETUP", audio_uri, cseq, active_ua, aud_hdr, carry=carry
                            )
                            cseq += 1
                            if aud_setup.status == 200:
                                self._log("info", "SETUP audio -> 200 OK")
                        except Exception:
                            pass

                    if session_id:
                        play_hdr = {"Session": session_id, "Range": "npt=0.000-"}
                        if auth.scheme:
                            play_hdr["Authorization"] = auth.build_header("PLAY", effective_base)
                        try:
                            play_f, carry = self._send_read(
                                sock, "PLAY", effective_base, cseq, active_ua, play_hdr, carry=carry
                            )
                            cseq += 1
                            report.play_status = play_f.status
                            if play_f.status == 200:
                                pkts, rbytes, idr = self._sniff_rtp_after_play(
                                    sock, carry, report.sdp.video_codec, duration=1.1
                                )
                                carry = b""
                                report.rtp_packets = pkts
                                report.rtp_bytes = rbytes
                                report.rtp_idr_seen = idr
                                if pkts > 0:
                                    idr_tag = ", keyframe ok" if idr else ""
                                    self._log("gold", f"PLAY -> 200 OK | rtp flowing ({pkts} pkts, {rbytes} B{idr_tag})")
                                else:
                                    self._log("sand", "PLAY -> 200 OK | 0 rtp packets received")
                            else:
                                self._log("sand", f"PLAY -> {play_f.status} {play_f.reason}")
                        except socket.timeout:
                            self._log("sand", "PLAY timed out (camera stalled before sending media)")
                        except Exception as e:
                            self._log("sand", f"PLAY probe note: {e}")

                elif setup.status == 461 and not use_tls:
                    report.tcp_supported = False
                    if not self.allow_udp:
                        self._log("sand", "SETUP TCP -> 461 (requires UDP; udp is off)")
                        report.error_reason = "camera requires UDP (461), turn udp on to try"
                        return self._build_plan(report, allow_udp=self.allow_udp)
                    self._log("sand", "SETUP TCP -> 461 (unsupported), trying UDP...")
                    if "close" in setup.headers.get("connection", "").lower():
                        sock.close()
                        sock, cseq, carry = _reconnect()
                    udp_hdr = {"Transport": "RTP/AVP;unicast;client_port=51400-51401"}
                    if auth.scheme:
                        udp_hdr["Authorization"] = auth.build_header("SETUP", setup_uri)
                    udp_setup, carry = self._send_read(
                        sock, "SETUP", setup_uri, cseq, active_ua, udp_hdr, carry=carry
                    )
                    cseq += 1
                    if udp_setup.status == 200:
                        report.udp_supported = True
                        session_id = udp_setup.headers.get("session", "").split(";", 1)[0].strip()
                        self._log("gold", "SETUP UDP -> 200 OK")
                    else:
                        report.udp_supported = False
                        self._log("sand", f"SETUP UDP -> {udp_setup.status}")
                else:
                    self._log("sand", f"SETUP TCP -> {setup.status} {setup.reason}")
            except Exception as e:
                self._log("sand", f"SETUP error: {e}")

            if session_id and sock is not None:
                try:
                    td_hdr = {"Session": session_id}
                    if auth.scheme:
                        td_hdr["Authorization"] = auth.build_header("TEARDOWN", effective_base)
                    RTSPWire.send_request(sock, "TEARDOWN", effective_base, cseq, active_ua, td_hdr)
                except Exception:
                    pass
        except Exception as e:
            report.error_reason = f"RTSP error: {e}"
            self._log("err", report.error_reason)
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

        return self._build_plan(report, allow_udp=self.allow_udp)

    @staticmethod
    def _build_plan(report: ProbeReport, allow_udp=False) -> ProbeReport:
        if report.error_reason:
            report.summary = report.error_reason
            return report

        cands = []
        boost = not report.sdp.has_sprop or report.rtp_packets == 0
        ua = report.dialect_user_agent or USER_AGENTS[0]
        quirky = report.dialect_relative_uri or report.dialect_missing_cseq or ua != USER_AGENTS[0]

        if report.tcp_supported is False and report.udp_supported and not report.use_tls:
            if allow_udp:
                if HAS_VLC:
                    cands.append(PlaybackCandidate("vlc", "udp", boost, False, USER_AGENTS[1], "udp only"))
                if HAS_MPV:
                    cands.append(PlaybackCandidate("mpv", "udp", boost, False, ua, "udp fallback"))
                    cands.append(PlaybackCandidate("mpv", "udp", True, True, ua, "udp + genpts"))
        elif report.tcp_supported is True and report.rtp_packets == 0:
            report.dead_media_suspected = True
            if HAS_VLC:
                cands.append(PlaybackCandidate("vlc", "tcp", True, False, USER_AGENTS[1], "quick live555 check", timeout=4.5))
            if HAS_MPV:
                cands.append(PlaybackCandidate("mpv", "tcp", True, True, ua, "quick genpts check", timeout=4.5))
            if report.use_tls and HAS_MPV:
                cands.append(PlaybackCandidate("relay", "tcp", True, True, ua, "quick tls relay check", timeout=4.5))
            if allow_udp and not report.use_tls and report.udp_supported is not False and HAS_MPV:
                cands.append(PlaybackCandidate("mpv", "udp", True, True, ua, "quick udp check", timeout=4.5))
        else:
            if quirky and HAS_MPV:
                cands.append(PlaybackCandidate("relay", "tcp", True, True, ua, "dialect normalizer"))
            if HAS_MPV:
                cands.append(PlaybackCandidate("mpv", "tcp", boost, False, ua, "primary tcp"))
                cands.append(PlaybackCandidate("mpv", "tcp", True, True, ua, "tcp + genpts"))
            if HAS_VLC:
                cands.append(PlaybackCandidate("vlc", "tcp", boost, False, USER_AGENTS[1], "live555 tcp"))
            if not quirky and HAS_MPV:
                cands.append(PlaybackCandidate("relay", "tcp", True, True, ua, "local python relay"))
            if allow_udp and not report.use_tls and report.udp_supported is not False:
                if HAS_MPV:
                    cands.append(PlaybackCandidate("mpv", "udp", boost, True, ua, "udp fallback"))
                if HAS_VLC:
                    cands.append(PlaybackCandidate("vlc", "udp", boost, False, USER_AGENTS[1], "vlc udp"))
            if HAS_MPV and not report.use_tls:
                cands.append(PlaybackCandidate("mpv", "http", True, True, ua, "rtsp over http"))

        report.candidates = cands
        codec = report.sdp.video_codec or "video"
        proto = "RTSPS" if report.use_tls else ("TCP" if report.tcp_supported is not False else "UDP")
        report.summary = f"{codec} | {proto}"
        return report


class RTSPRelay:
    def __init__(self, target_url, report: ProbeReport, timeout=4.0):
        self.target_url = target_url
        self.report = report
        self.timeout = timeout
        self._stop = threading.Event()
        self._srv = None
        self._up_sock = None
        self._cli_sock = None
        self._thread = None
        self.local_port = 0

    def start(self):
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(2)
        self._srv.settimeout(0.3)
        self.local_port = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return f"rtsp://127.0.0.1:{self.local_port}/relay"

    def stop(self):
        self._stop.set()
        for s in (self._cli_sock, self._up_sock, self._srv):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        if self._thread and self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.5)

    def _connect_upstream(self):
        parsed = urlparse(self.target_url)
        scheme = (parsed.scheme or "rtsp").lower()
        use_tls = scheme == "rtsps"
        host = parsed.hostname
        port = parsed.port or default_port_for_scheme(scheme)
        clean_url, rel_path = RTSPProbe.strip_auth_url(parsed)
        ua = self.report.dialect_user_agent or USER_AGENTS[0]
        auth = RTSPAuthHelper(parsed.username or "", parsed.password or "")

        def _open():
            s, _ = RTSPWire.connect(host, port, self.timeout, use_tls=use_tls)
            return s, 1, b""

        sock, cseq, carry = _open()

        try:
            RTSPWire.send_request(sock, "OPTIONS", clean_url, cseq, ua)
            cseq += 1
            opt, carry = RTSPWire.read_frame(sock, self.timeout, carry)
            if opt.status == 401 and "www-authenticate" in opt.headers:
                auth.parse_challenge(opt.headers["www-authenticate"])
            if "close" in opt.headers.get("connection", "").lower():
                sock.close()
                sock, cseq, carry = _open()
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            sock, cseq, carry = _open()

        desc_uri = rel_path if self.report.dialect_relative_uri else clean_url
        hdrs = {"Accept": "application/sdp"}
        if auth.scheme:
            hdrs["Authorization"] = auth.build_header("DESCRIBE", desc_uri)
        RTSPWire.send_request(sock, "DESCRIBE", desc_uri, cseq, ua, hdrs)
        cseq += 1
        desc, carry = RTSPWire.read_frame(sock, self.timeout, carry)
        if desc.status == 401 and "www-authenticate" in desc.headers:
            auth.parse_challenge(desc.headers["www-authenticate"])
            if "close" in desc.headers.get("connection", "").lower():
                sock.close()
                sock, cseq, carry = _open()
            RTSPWire.send_request(
                sock,
                "DESCRIBE",
                desc_uri,
                cseq,
                ua,
                {"Accept": "application/sdp", "Authorization": auth.build_header("DESCRIBE", desc_uri)},
            )
            cseq += 1
            desc, carry = RTSPWire.read_frame(sock, self.timeout, carry)

        if desc.status != 200:
            raise RuntimeError(f"relay upstream DESCRIBE {desc.status}")

        raw_sdp = desc.body.decode("latin-1", errors="ignore")
        cbase = desc.headers.get("content-base", "") or desc.headers.get("content-location", "")
        effective_base = rel_path if self.report.dialect_relative_uri else clean_url
        sdp_info = SDPParser.parse(raw_sdp, content_base=cbase, base_url=effective_base)

        if "close" in desc.headers.get("connection", "").lower():
            sock.close()
            sock, cseq, carry = _open()

        setup_uri = sdp_info.video_control or effective_base
        if self.report.dialect_relative_uri and setup_uri.lower().startswith(("rtsp://", "rtsps://")):
            sp = urlparse(setup_uri)
            setup_uri = sp.path + (f"?{sp.query}" if sp.query else "")

        shdr = {"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"}
        if auth.scheme:
            shdr["Authorization"] = auth.build_header("SETUP", setup_uri)
        RTSPWire.send_request(sock, "SETUP", setup_uri, cseq, ua, shdr)
        cseq += 1
        setup, carry = RTSPWire.read_frame(sock, self.timeout, carry)
        if setup.status != 200:
            raise RuntimeError(f"relay upstream SETUP {setup.status}")

        session_id = setup.headers.get("session", "").split(";", 1)[0].strip()

        if session_id and sdp_info.audio_control:
            audio_uri = sdp_info.audio_control
            if self.report.dialect_relative_uri and audio_uri.lower().startswith(("rtsp://", "rtsps://")):
                ap = urlparse(audio_uri)
                audio_uri = ap.path + (f"?{ap.query}" if ap.query else "")
            ahdr = {"Transport": "RTP/AVP/TCP;unicast;interleaved=2-3", "Session": session_id}
            if auth.scheme:
                ahdr["Authorization"] = auth.build_header("SETUP", audio_uri)
            try:
                RTSPWire.send_request(sock, "SETUP", audio_uri, cseq, ua, ahdr)
                cseq += 1
                _, carry = RTSPWire.read_frame(sock, self.timeout, carry)
            except Exception:
                pass

        norm_lines = []
        skip_audio = False
        has_v_ctrl = False
        for ln in raw_sdp.splitlines():
            s = ln.strip()
            if s.startswith("m="):
                skip_audio = not s.lower().startswith("m=video")
            if skip_audio:
                continue
            if s.startswith("a=control:"):
                norm_lines.append("a=control:trackID=0")
                has_v_ctrl = True
            else:
                norm_lines.append(s)
        if not has_v_ctrl:
            norm_lines.append("a=control:trackID=0")
        norm_sdp = "\r\n".join(norm_lines) + "\r\n"

        return sock, cseq, ua, auth, effective_base, session_id, norm_sdp, carry

    def _serve(self):
        try:
            up_sock, cseq, ua, auth, effective_base, session_id, norm_sdp, carry = self._connect_upstream()
            self._up_sock = up_sock
        except Exception:
            return

        cli = None
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
                break
            except socket.timeout:
                continue
            except OSError:
                return
        if cli is None:
            return
        self._cli_sock = cli
        cli.settimeout(2.0)

        try:
            cbuf = b""
            local_base = f"rtsp://127.0.0.1:{self.local_port}/relay/"
            playing = False
            while not self._stop.is_set() and not playing:
                while b"\r\n\r\n" not in cbuf:
                    chunk = cli.recv(4096)
                    if not chunk:
                        return
                    cbuf += chunk
                head, cbuf = cbuf.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1", errors="ignore").splitlines()
                if not lines:
                    return
                method = lines[0].split()[0].upper()
                lcseq = "1"
                ltrans = "RTP/AVP/TCP;unicast;interleaved=0-1"
                for ln in lines[1:]:
                    if ln.lower().startswith("cseq:"):
                        lcseq = ln.split(":", 1)[1].strip()
                    elif ln.lower().startswith("transport:"):
                        ltrans = ln.split(":", 1)[1].strip()

                if method == "OPTIONS":
                    cli.sendall(
                        f"RTSP/1.0 200 OK\r\nCSeq: {lcseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n".encode()
                    )
                elif method == "DESCRIBE":
                    resp = (
                        f"RTSP/1.0 200 OK\r\nCSeq: {lcseq}\r\nContent-Base: {local_base}\r\n"
                        f"Content-Type: application/sdp\r\nContent-Length: {len(norm_sdp)}\r\n\r\n{norm_sdp}"
                    )
                    cli.sendall(resp.encode())
                elif method == "SETUP":
                    cli.sendall(
                        f"RTSP/1.0 200 OK\r\nCSeq: {lcseq}\r\nSession: 87654321\r\nTransport: {ltrans}\r\n\r\n".encode()
                    )
                elif method == "PLAY":
                    phdr = {"Session": session_id, "Range": "npt=0.000-"}
                    if auth.scheme:
                        phdr["Authorization"] = auth.build_header("PLAY", effective_base)
                    RTSPWire.send_request(up_sock, "PLAY", effective_base, cseq, ua, phdr)
                    cseq += 1
                    pframe, carry = RTSPWire.read_frame(up_sock, self.timeout, carry)
                    if pframe.status != 200:
                        cli.sendall(f"RTSP/1.0 {pframe.status} {pframe.reason}\r\nCSeq: {lcseq}\r\n\r\n".encode())
                        return
                    cli.sendall(
                        f"RTSP/1.0 200 OK\r\nCSeq: {lcseq}\r\nSession: 87654321\r\nRange: npt=0.000-\r\n\r\n".encode()
                    )
                    playing = True
                elif method == "TEARDOWN":
                    cli.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {lcseq}\r\n\r\n".encode())
                    return

            up_buf = carry
            carry = b""

            def _pump_up_buf():
                nonlocal up_buf
                while up_buf:
                    if up_buf[0] == 0x24:
                        if len(up_buf) < 4:
                            break
                        ch = up_buf[1]
                        plen = struct.unpack("!H", up_buf[2:4])[0]
                        if len(up_buf) < 4 + plen:
                            break
                        pkt = up_buf[: 4 + plen]
                        up_buf = up_buf[4 + plen :]
                        if ch in (0, 1):
                            cli.sendall(pkt)
                    elif up_buf.startswith(b"RTSP/"):
                        end_hdr = up_buf.find(b"\r\n\r\n")
                        if end_hdr == -1:
                            if len(up_buf) > 8192:
                                up_buf = b""
                            break
                        up_buf = up_buf[end_hdr + 4 :]
                    else:
                        nxt = up_buf.find(b"$")
                        if nxt == -1:
                            up_buf = b""
                            break
                        up_buf = up_buf[nxt:]

            _pump_up_buf()
            last_ka = time.monotonic()
            up_sock.settimeout(0.5)
            cli.settimeout(0.01)
            while not self._stop.is_set():
                try:
                    data = up_sock.recv(16384)
                    if not data:
                        break
                    up_buf += data
                    _pump_up_buf()
                except socket.timeout:
                    pass
                except OSError:
                    break

                try:
                    cmd = cli.recv(1024)
                    if cmd == b"" or b"TEARDOWN" in cmd:
                        break
                except (socket.timeout, BlockingIOError):
                    pass
                except OSError:
                    break

                if time.monotonic() - last_ka >= 20.0:
                    last_ka = time.monotonic()
                    try:
                        kh = {"Session": session_id}
                        if auth.scheme:
                            kh["Authorization"] = auth.build_header("GET_PARAMETER", effective_base)
                        RTSPWire.send_request(up_sock, "GET_PARAMETER", effective_base, cseq, ua, kh)
                        cseq += 1
                    except Exception:
                        break
        except Exception:
            pass
        finally:
            try:
                RTSPWire.send_request(up_sock, "TEARDOWN", effective_base, cseq, ua, {"Session": session_id})
            except Exception:
                pass
            self.stop()


class VideoController:
    def __init__(self, wid, on_drop_cb=None):
        self.wid = wid
        self.on_drop_cb = on_drop_cb
        self._lock = threading.Lock()
        self._mpv = None
        self._vlc_inst = None
        self._vlc_mp = None
        self._relay = None
        self._stop_flag = threading.Event()
        self._volume = 80
        self._active_backend = ""
        self._playing_started = False

    def set_volume(self, value):
        val = max(0, min(100, int(value)))
        self._volume = val
        with self._lock:
            if self._mpv is not None:
                try:
                    self._mpv.volume = val
                except Exception:
                    pass
            if self._vlc_mp is not None:
                try:
                    self._vlc_mp.audio_set_volume(val)
                except Exception:
                    pass

    def get_live_stats(self):
        with self._lock:
            if self._active_backend == "mpv" and self._mpv is not None:
                try:
                    w = self._mpv.width
                    h = self._mpv.height
                    fps = self._mpv.estimated_vf_fps or self._mpv.container_fps
                    br = self._mpv.video_bitrate
                    return {
                        "res": f"{w}x{h}" if (w and h) else "",
                        "fps": f"{fps:.1f}" if fps else "",
                        "kbps": f"{int(br / 1000)}" if br else "",
                    }
                except Exception:
                    pass
            if self._active_backend == "vlc" and self._vlc_mp is not None:
                try:
                    w, h = self._vlc_mp.video_get_size(0)
                    fps = self._vlc_mp.get_fps()
                    kbps = ""
                    media = self._vlc_mp.get_media()
                    if media is not None and HAS_VLC:
                        st = vlc.MediaStats()
                        if media.get_stats(st):
                            kbps = f"{int(st.demux_bitrate * 8000)}" if st.demux_bitrate > 0 else ""
                    if self._playing_started and self._vlc_mp.get_state() in (vlc.State.Error, vlc.State.Ended):
                        if self.on_drop_cb:
                            self.on_drop_cb()
                    return {
                        "res": f"{w}x{h}" if (w and h) else "",
                        "fps": f"{fps:.1f}" if (fps and fps > 0) else "",
                        "kbps": kbps,
                    }
                except Exception:
                    pass
        return {}

    def stop(self):
        self._stop_flag.set()
        self._playing_started = False
        with self._lock:
            self._active_backend = ""
            mpv_p = self._mpv
            self._mpv = None
            vlc_mp = self._vlc_mp
            self._vlc_mp = None
            vlc_inst = self._vlc_inst
            self._vlc_inst = None
            relay = self._relay
            self._relay = None

        if mpv_p is not None:
            try:
                mpv_p.terminate()
            except Exception:
                pass
        if vlc_mp is not None:
            try:
                vlc_mp.stop()
                vlc_mp.release()
            except Exception:
                pass
        if vlc_inst is not None:
            try:
                vlc_inst.release()
            except Exception:
                pass
        if relay is not None:
            try:
                relay.stop()
            except Exception:
                pass

    def try_start(self, url, cand: PlaybackCandidate, report: ProbeReport = None, timeout=8.5):
        self._stop_flag.clear()
        self._playing_started = False
        if cand.engine == "relay":
            if not HAS_MPV or report is None:
                return False, "relay unavailable"
            relay = RTSPRelay(url, report)
            try:
                local_url = relay.start()
            except Exception as e:
                relay.stop()
                return False, f"relay init error: {e}"
            with self._lock:
                self._relay = relay
            mpv_cand = PlaybackCandidate("mpv", "tcp", cand.boost_probe, cand.genpts, cand.user_agent)
            return self._try_mpv(local_url, mpv_cand, timeout)
        if cand.engine == "mpv":
            return self._try_mpv(url, cand, timeout)
        if cand.engine == "vlc":
            return self._try_vlc(url, cand, timeout)
        return False, "unknown backend"

    def _try_mpv(self, url, cand: PlaybackCandidate, timeout):
        if not HAS_MPV:
            return False, "python-mpv unavailable"

        lavf_opts = [f"rtsp_transport={cand.transport}"]
        if cand.boost_probe:
            lavf_opts.extend(["probesize=10000000", "analyzeduration=10000000"])
        if cand.genpts:
            lavf_opts.append("fflags=+genpts+discardcorrupt")
        if url.lower().startswith("rtsps://"):
            lavf_opts.append("tls_verify=0")

        eof_or_err = threading.Event()
        err_msg = ""

        try:
            vo_drv = "gpu" if (IS_WIN or IS_MAC) else "x11"
            player = mpv.MPV(
                wid=str(self.wid),
                vo=vo_drv,
                hwdec="auto-safe",
                keep_open="no",
                cache="yes",
                volume=self._volume,
                demuxer_lavf_o=",".join(lavf_opts),
                user_agent=cand.user_agent,
                input_default_bindings=False,
                input_vo_keyboard=False,
            )

            @player.event_callback("end-file")
            def _on_end(event):
                nonlocal err_msg
                try:
                    data = event.get("event", {}) if isinstance(event, dict) else {}
                    reason = getattr(event, "reason", None) or data.get("reason")
                    if reason is not None:
                        err_msg = f"stream ended ({reason})"
                except Exception:
                    pass
                eof_or_err.set()
                if self._playing_started and not self._stop_flag.is_set() and self.on_drop_cb:
                    self.on_drop_cb()

            with self._lock:
                self._mpv = player
                self._active_backend = "mpv"

            player.play(url)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self._stop_flag.is_set():
                    self.stop()
                    return False, "stopped"
                if eof_or_err.is_set():
                    break
                try:
                    w = player.width
                    h = player.height
                    if w and h and w > 0 and h > 0:
                        player.volume = self._volume
                        self._playing_started = True
                        return True, f"{w}x{h}"
                except Exception:
                    pass
                time.sleep(0.15)
        except Exception as e:
            self.stop()
            return False, f"mpv error: {e}"

        self.stop()
        return False, err_msg or "timed out waiting for video frame"

    def _try_vlc(self, url, cand: PlaybackCandidate, timeout):
        if not HAS_VLC:
            return False, "python-vlc unavailable"

        args = ["--quiet", "--network-caching=1000"]
        if cand.transport == "tcp":
            args.append("--rtsp-tcp")
        else:
            args.append("--no-rtsp-tcp")
        if cand.user_agent:
            args.append(f"--http-user-agent={cand.user_agent}")

        try:
            inst = vlc.Instance(*args)
            mp = inst.media_player_new()
            if IS_WIN:
                mp.set_hwnd(self.wid)
            elif IS_MAC:
                mp.set_nsobject(self.wid)
            else:
                mp.set_xwindow(self.wid)
            media = inst.media_new(url)
            mp.set_media(media)
            media.release()

            with self._lock:
                self._vlc_inst = inst
                self._vlc_mp = mp
                self._active_backend = "vlc"

            if mp.play() == -1:
                self.stop()
                return False, "vlc failed to start"

            mp.audio_set_volume(self._volume)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self._stop_flag.is_set():
                    self.stop()
                    return False, "stopped"
                st = mp.get_state()
                if st in (vlc.State.Error, vlc.State.Ended):
                    self.stop()
                    return False, "vlc stream error"
                try:
                    w, h = mp.video_get_size(0)
                    if w and h and w > 0 and h > 0:
                        mp.audio_set_volume(self._volume)
                        self._playing_started = True
                        return True, f"{w}x{h}"
                except Exception:
                    pass
                if st == vlc.State.Playing and mp.has_vout() > 0:
                    mp.audio_set_volume(self._volume)
                    self._playing_started = True
                    return True, "playing"
                time.sleep(0.15)
        except Exception as e:
            self.stop()
            return False, f"vlc error: {e}"

        self.stop()
        return False, "vlc timed out waiting for video"


def bind_entry_clipboard(entry: tk.Entry):
    def do_paste(_event=None):
        try:
            clip = entry.clipboard_get()
        except tk.TclError:
            return "break"
        if entry.selection_present():
            entry.delete(tk.SEL_FIRST, tk.SEL_LAST)
        entry.insert(tk.INSERT, clip)
        return "break"

    def do_select_all(_event=None):
        entry.select_range(0, tk.END)
        entry.icursor(tk.END)
        return "break"

    def do_copy(_event=None):
        if entry.selection_present():
            entry.clipboard_clear()
            entry.clipboard_append(entry.selection_get())
        return "break"

    def do_cut(_event=None):
        if entry.selection_present():
            entry.clipboard_clear()
            entry.clipboard_append(entry.selection_get())
            entry.delete(tk.SEL_FIRST, tk.SEL_LAST)
        return "break"

    for seq, fn in (
        ("<<Paste>>", do_paste),
        ("<Shift-Insert>", do_paste),
        ("<Control-v>", do_paste),
        ("<Control-V>", do_paste),
        ("<Control-a>", do_select_all),
        ("<Control-A>", do_select_all),
        ("<Control-c>", do_copy),
        ("<Control-C>", do_copy),
        ("<Control-x>", do_cut),
        ("<Control-X>", do_cut),
    ):
        entry.bind(seq, fn)

    if IS_WIN:
        def _win_ctrl_key(event):
            if not (event.state & 0x4):
                return None
            actions = {65: do_select_all, 67: do_copy, 86: do_paste, 88: do_cut}
            fn = actions.get(event.keycode)
            if fn is not None:
                return fn()
            return None

        entry.bind("<KeyPress>", _win_ctrl_key, add="+")
    else:
        for seq, fn in (
            ("<Control-Cyrillic_em>", do_paste),
            ("<Control-Cyrillic_EM>", do_paste),
            ("<Control-Cyrillic_ef>", do_select_all),
            ("<Control-Cyrillic_EF>", do_select_all),
            ("<Control-Cyrillic_es>", do_copy),
            ("<Control-Cyrillic_ES>", do_copy),
            ("<Control-Cyrillic_che>", do_cut),
            ("<Control-Cyrillic_CHE>", do_cut),
        ):
            try:
                entry.bind(seq, fn)
            except tk.TclError:
                pass


class SeeAllApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Need to see all")
        self.root.geometry("960x600")
        self.root.minsize(720, 460)
        self.root.configure(bg=PALETTE["bg"])

        self._ui_queue = queue.SimpleQueue()
        self._closing = False
        self._drain_after_id = None
        self._eye_after_id = None
        self._stats_after_id = None
        self._run_token = 0
        self._eye_state = "idle"
        self._eye_step = 0
        self._active_meta = None
        self._reconnects = 0
        self.udp_enabled = False

        self.url_var = tk.StringVar()
        self.vol_var = tk.IntVar(value=80)
        self.video_ctrl = None

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._setup_styles()
        self._build_ui()
        self._show_welcome()
        self._drain_ui_queue()
        self._animate_eye()
        self._poll_live_stats()

    def _setup_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Eye.Vertical.TScrollbar",
            gripcount=0,
            background="#2a2820",
            darkcolor=PALETTE["panel"],
            lightcolor=PALETTE["panel"],
            troughcolor=PALETTE["void"],
            bordercolor=PALETTE["void"],
            arrowcolor=PALETTE["muted"],
            relief="flat",
            width=9,
        )

    def _build_ui(self):
        self.welcome_frame = tk.Frame(self.root, bg=PALETTE["bg"])

        center_box = tk.Frame(self.welcome_frame, bg=PALETTE["bg"])
        center_box.place(relx=0.5, rely=0.48, anchor="center")

        tk.Label(
            center_box,
            text=EYE_BIG,
            font=(MONO_FONT, 11),
            fg=PALETTE["gold"],
            bg=PALETTE["bg"],
            justify=tk.LEFT,
        ).pack(pady=(0, 8))

        tk.Label(
            center_box,
            text="Need to see all",
            font=(MONO_FONT, 14, "bold"),
            fg=PALETTE["text"],
            bg=PALETTE["bg"],
        ).pack(pady=(0, 18))

        entry_wrap = tk.Frame(
            center_box,
            bg=PALETTE["panel"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=6,
            pady=6,
        )
        entry_wrap.pack()

        self.welcome_entry = tk.Entry(
            entry_wrap,
            textvariable=self.url_var,
            width=46,
            bg=PALETTE["void"],
            fg=PALETTE["text"],
            insertbackground=PALETTE["gold"],
            selectbackground=PALETTE["gold_bg"],
            selectforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 10),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            highlightcolor=PALETTE["gold"],
        )
        self.welcome_entry.pack(side=tk.LEFT, ipady=6, padx=(0, 6))
        self.welcome_entry.bind("<Return>", lambda _e: self.start_stream())
        bind_entry_clipboard(self.welcome_entry)

        self.welcome_btn = tk.Button(
            entry_wrap,
            text="▶",
            command=self.start_stream,
            bg=PALETTE["gold_bg"],
            fg=PALETTE["gold_hi"],
            activebackground="#302b1c",
            activeforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 10, "bold"),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["gold"],
            padx=12,
            pady=5,
            cursor="hand2",
            takefocus=False,
        )
        self.welcome_btn.pack(side=tk.LEFT)

        self.work_frame = tk.Frame(self.root, bg=PALETTE["bg"])
        self.work_frame.grid_rowconfigure(0, weight=1)
        self.work_frame.grid_columnconfigure(0, weight=2, uniform="split")
        self.work_frame.grid_columnconfigure(1, weight=8, uniform="split")

        self.left_col = tk.Frame(
            self.work_frame,
            bg=PALETTE["panel"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=10,
            pady=10,
        )
        self.left_col.grid(row=0, column=0, sticky="nsew", padx=(10, 6), pady=10)

        top_nav = tk.Frame(self.left_col, bg=PALETTE["panel"])
        top_nav.pack(fill=tk.X, pady=(0, 6))

        self.btn_back = tk.Button(
            top_nav,
            text="←",
            command=self.go_home,
            bg=PALETTE["btn"],
            fg=PALETTE["muted"],
            activebackground=PALETTE["btn_hover"],
            activeforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 9, "bold"),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            padx=6,
            pady=1,
            cursor="hand2",
            takefocus=False,
        )
        self.btn_back.pack(side=tk.LEFT)

        tk.Label(
            top_nav,
            text="rtsp",
            font=(MONO_FONT, 8, "bold"),
            fg=PALETTE["gold"],
            bg=PALETTE["panel"],
        ).pack(side=tk.LEFT, padx=(8, 0))

        self.side_entry = tk.Entry(
            self.left_col,
            textvariable=self.url_var,
            bg=PALETTE["void"],
            fg=PALETTE["text"],
            insertbackground=PALETTE["gold"],
            selectbackground=PALETTE["gold_bg"],
            selectforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 9),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            highlightcolor=PALETTE["gold"],
        )
        self.side_entry.pack(fill=tk.X, ipady=5)
        self.side_entry.bind("<Return>", lambda _e: self.start_stream())
        bind_entry_clipboard(self.side_entry)

        btn_row = tk.Frame(self.left_col, bg=PALETTE["panel"])
        btn_row.pack(fill=tk.X, pady=(6, 10))

        self.btn_start = tk.Button(
            btn_row,
            text="start",
            command=self.start_stream,
            bg=PALETTE["gold_bg"],
            fg=PALETTE["gold_hi"],
            activebackground="#302b1c",
            activeforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 8, "bold"),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["gold"],
            padx=8,
            pady=4,
            cursor="hand2",
            takefocus=False,
        )
        self.btn_start.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        self.btn_stop = tk.Button(
            btn_row,
            text="stop",
            command=self.stop_stream,
            bg=PALETTE["btn"],
            fg=PALETTE["muted"],
            activebackground=PALETTE["btn_hover"],
            activeforeground=PALETTE["text"],
            font=(MONO_FONT, 8, "bold"),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            padx=8,
            pady=4,
            cursor="hand2",
            takefocus=False,
        )
        self.btn_stop.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.btn_udp = tk.Button(
            self.left_col,
            text="udp: off",
            command=self.toggle_udp,
            bg=PALETTE["btn"],
            fg=PALETTE["muted"],
            activebackground=PALETTE["btn_hover"],
            activeforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 8, "bold"),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            padx=8,
            pady=3,
            cursor="hand2",
            takefocus=False,
        )
        self.btn_udp.pack(fill=tk.X, pady=(0, 8))

        self.side_eye_lbl = tk.Label(
            self.left_col,
            text=SIDE_EYES["idle"],
            font=(MONO_FONT, 9),
            fg=PALETTE["muted"],
            bg=PALETTE["panel"],
            justify=tk.LEFT,
            pady=8,
        )
        self.side_eye_lbl.pack(fill=tk.X)

        self.summary_label = tk.Label(
            self.left_col,
            text="",
            font=(MONO_FONT, 8),
            fg=PALETTE["muted"],
            bg=PALETTE["panel"],
            justify=tk.LEFT,
            anchor="nw",
            wraplength=170,
        )
        self.summary_label.pack(fill=tk.BOTH, expand=True, pady=(4, 0))
        self.left_col.bind(
            "<Configure>",
            lambda e: self.summary_label.configure(wraplength=max(120, e.width - 24)),
        )

        self.right_col = tk.Frame(
            self.work_frame,
            bg=PALETTE["void"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
        )
        self.right_col.grid(row=0, column=1, sticky="nsew", padx=(0, 10), pady=10)

        self.video_wrap = tk.Frame(self.right_col, bg="#000000")
        self.video_wrap.place(relx=0, rely=0, relwidth=1, relheight=1)

        self.vol_bar = tk.Frame(
            self.video_wrap,
            bg=PALETTE["panel"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            padx=10,
            pady=4,
        )
        self.vol_bar.pack(side=tk.BOTTOM, fill=tk.X)

        tk.Label(
            self.vol_bar,
            text="volume",
            font=(MONO_FONT, 8),
            fg=PALETTE["muted"],
            bg=PALETTE["panel"],
        ).pack(side=tk.LEFT, padx=(0, 8))

        self.vol_slider = tk.Scale(
            self.vol_bar,
            from_=0,
            to=100,
            orient=tk.HORIZONTAL,
            variable=self.vol_var,
            command=self._on_volume_change,
            showvalue=False,
            length=150,
            sliderlength=14,
            width=8,
            bg=PALETTE["panel"],
            fg=PALETTE["gold"],
            troughcolor=PALETTE["void"],
            activebackground=PALETTE["gold_hi"],
            highlightthickness=0,
            bd=0,
            relief=tk.FLAT,
        )
        self.vol_slider.pack(side=tk.LEFT)

        self.vol_pct_lbl = tk.Label(
            self.vol_bar,
            text="80%",
            font=(MONO_FONT, 8),
            fg=PALETTE["sand"],
            bg=PALETTE["panel"],
            width=5,
            anchor="w",
        )
        self.vol_pct_lbl.pack(side=tk.LEFT, padx=(6, 0))

        self.video_frame = tk.Frame(self.video_wrap, bg="#000000")
        self.video_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.log_layer = tk.Frame(self.right_col, bg=PALETTE["void"])
        self.log_layer.place(relx=0, rely=0, relwidth=1, relheight=1)

        scroll = ttk.Scrollbar(
            self.log_layer, orient=tk.VERTICAL, style="Eye.Vertical.TScrollbar"
        )
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.log_area = tk.Text(
            self.log_layer,
            bg=PALETTE["void"],
            fg=PALETTE["text"],
            insertbackground=PALETTE["gold"],
            selectbackground=PALETTE["gold_bg"],
            selectforeground=PALETTE["gold_hi"],
            font=(MONO_FONT, 9),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=0,
            padx=12,
            pady=10,
            wrap=tk.WORD,
            yscrollcommand=scroll.set,
            state=tk.DISABLED,
        )
        self.log_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.configure(command=self.log_area.yview)

        self.log_area.tag_configure("ts", foreground=PALETTE["dim"])
        self.log_area.tag_configure("info", foreground=PALETTE["text"])
        self.log_area.tag_configure("sand", foreground=PALETTE["sand"])
        self.log_area.tag_configure("gold", foreground=PALETTE["gold_hi"])
        self.log_area.tag_configure("err", foreground=PALETTE["err"])

    def toggle_udp(self):
        self.udp_enabled = not self.udp_enabled
        if self.udp_enabled:
            self.btn_udp.configure(
                text="udp: on",
                bg=PALETTE["gold_bg"],
                fg=PALETTE["gold_hi"],
                highlightbackground=PALETTE["gold"],
            )
        else:
            self.btn_udp.configure(
                text="udp: off",
                bg=PALETTE["btn"],
                fg=PALETTE["muted"],
                highlightbackground=PALETTE["border"],
            )

    def _on_volume_change(self, val):
        iv = int(float(val))
        self.vol_pct_lbl.configure(text=f"{iv}%")
        if self.video_ctrl is not None:
            self.video_ctrl.set_volume(iv)

    def _show_welcome(self):
        self.work_frame.pack_forget()
        self.welcome_frame.pack(fill=tk.BOTH, expand=True)
        self.welcome_entry.focus_set()

    def _show_workspace(self):
        self.welcome_frame.pack_forget()
        self.work_frame.pack(fill=tk.BOTH, expand=True)
        self.root.update_idletasks()
        if self.video_ctrl is None:
            self.video_ctrl = VideoController(
                self.video_frame.winfo_id(),
                on_drop_cb=lambda: self._ui_queue.put(self._handle_unexpected_drop),
            )
            self.video_ctrl.set_volume(self.vol_var.get())

    def go_home(self):
        self._run_token += 1
        self._eye_state = "idle"
        self._active_meta = None
        if self.video_ctrl:
            self.video_ctrl.stop()
        self._show_welcome()

    def _animate_eye(self):
        if self._closing:
            return
        self._eye_step = (self._eye_step + 1) % 4
        if self._eye_state == "scanning":
            seq = ("left", "idle", "right", "idle")
            frame = SIDE_EYES[seq[self._eye_step]]
            col = PALETTE["gold"]
        elif self._eye_state == "watching":
            frame = SIDE_EYES["watching"]
            col = PALETTE["gold_hi"]
        elif self._eye_state == "error":
            frame = SIDE_EYES["error"]
            col = PALETTE["err"]
        else:
            frame = SIDE_EYES["idle"]
            col = PALETTE["muted"]

        self.side_eye_lbl.configure(text=frame, fg=col)
        self._eye_after_id = self.root.after(260, self._animate_eye)

    def _poll_live_stats(self):
        if self._closing:
            return
        if self._eye_state == "watching" and self.video_ctrl is not None and self._active_meta is not None:
            st = self.video_ctrl.get_live_stats()
            if st:
                rep, cand, base_detail = self._active_meta
                res = st.get("res") or base_detail
                fps = st.get("fps") or rep.sdp.fps
                kbps = st.get("kbps")
                lines = [f"watching ({cand.label})"]
                if fps:
                    lines.append(f"{res} @ {fps} fps")
                else:
                    lines.append(f"frame: {res}")
                if kbps:
                    lines.append(f"bitrate: {kbps} kbps")
                lines.append(f"codec: {rep.sdp.video_codec or '?'}")
                lines.append(f"audio: {rep.sdp.audio_codec or 'none'}")
                lines.append(f"ping: {rep.connect_ms:.0f} ms")
                if rep.server_banner:
                    lines.append(f"server: {rep.server_banner[:26]}")
                self.summary_label.configure(text="\n".join(lines), fg=PALETTE["gold_hi"])
        self._stats_after_id = self.root.after(1000, self._poll_live_stats)

    def _handle_unexpected_drop(self):
        if self._closing or self._eye_state != "watching":
            return
        if self._reconnects >= 3:
            self._on_failed(self._run_token, "stream dropped repeatedly")
            return
        self._reconnects += 1
        tok = self._run_token
        self._eye_state = "scanning"
        self.log_layer.lift()
        self._append_log("sand", f"stream dropped, reconnecting ({self._reconnects}/3) in 2s...")
        self.summary_label.configure(text="reconnecting...", fg=PALETTE["gold"])
        self.root.after(2000, lambda: self.start_stream(_keep_reconnects=True) if self._run_token == tok else None)

    def _drain_ui_queue(self):
        if self._closing:
            return
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                pass
        self._drain_after_id = self.root.after(50, self._drain_ui_queue)

    def log(self, level, msg):
        if self._closing:
            return
        self._ui_queue.put(lambda l=level, m=msg: self._append_log(l, m))

    def _append_log(self, level, msg):
        ts = time.strftime("%H:%M:%S")
        self.log_area.configure(state=tk.NORMAL)
        self.log_area.insert(tk.END, f"{ts}  ", "ts")
        tag = level if level in ("info", "sand", "gold", "err") else "info"
        self.log_area.insert(tk.END, msg + "\n", tag)
        lines = int(self.log_area.index("end-1c").split(".")[0])
        if lines > MAX_LOG_LINES:
            self.log_area.delete("1.0", f"{lines - MAX_LOG_LINES}.0")
        self.log_area.see(tk.END)
        self.log_area.configure(state=tk.DISABLED)

    def _clear_logs(self):
        self.log_area.configure(state=tk.NORMAL)
        self.log_area.delete("1.0", tk.END)
        self.log_area.configure(state=tk.DISABLED)

    def stop_stream(self):
        self._run_token += 1
        self._eye_state = "idle"
        self._active_meta = None
        if self.video_ctrl:
            self.video_ctrl.stop()
        self.log_layer.lift()
        self._append_log("sand", "stopped")
        self.summary_label.configure(text="stopped", fg=PALETTE["muted"])

    def start_stream(self, _keep_reconnects=False):
        raw_url = self.url_var.get().strip()
        if not raw_url:
            return

        if not _keep_reconnects:
            self._reconnects = 0

        self._run_token += 1
        my_token = self._run_token
        self._eye_state = "scanning"
        self._active_meta = None

        if self.video_ctrl:
            self.video_ctrl.stop()

        self._show_workspace()
        self.log_layer.lift()
        if not _keep_reconnects:
            self._clear_logs()
        self.summary_label.configure(text="connecting...", fg=PALETTE["gold"])

        def worker():
            def on_log(level, msg):
                if self._run_token == my_token:
                    self.log(level, msg)

            probe = RTSPProbe(timeout=3.5, allow_udp=self.udp_enabled, log_cb=on_log)
            rep = probe.probe(raw_url)
            if self._run_token != my_token:
                return

            if rep.url != raw_url:
                self._ui_queue.put(lambda: self.url_var.set(rep.url))

            if rep.error_reason:
                self._ui_queue.put(lambda: self._on_failed(my_token, rep.error_reason))
                return

            if not rep.candidates:
                self._ui_queue.put(
                    lambda: self._on_failed(my_token, "no video backend available (mpv/vlc)")
                )
                return

            self._ui_queue.put(lambda: self._update_probe_summary(my_token, rep))

            for cand in rep.candidates:
                if self._run_token != my_token:
                    return
                on_log("gold", f"trying {cand.label}...")
                ok, detail = self.video_ctrl.try_start(rep.url, cand, report=rep, timeout=cand.timeout)
                if self._run_token != my_token:
                    if ok:
                        self.video_ctrl.stop()
                    return
                if ok:
                    on_log("gold", f"stream live: {cand.label}, {detail}")
                    self._ui_queue.put(lambda c=cand, d=detail: self._on_video_started(my_token, rep, c, d))
                    return
                on_log("sand", f"{cand.label} failed: {detail}")

            fail_msg = (
                "camera answered RTSP, but sent 0 video data on PLAY (empty or stalled channel)"
                if rep.dead_media_suspected
                else "rtsp answered, but no backend received video frames"
            )
            self._ui_queue.put(lambda: self._on_failed(my_token, fail_msg))

        threading.Thread(target=worker, daemon=True).start()

    def _update_probe_summary(self, token, rep: ProbeReport):
        if self._run_token != token:
            return
        lines = [
            "status: opening video",
            f"codec: {rep.sdp.video_codec or '?'}",
            f"audio: {rep.sdp.audio_codec or 'none'}",
            f"transport: {'RTSPS' if rep.use_tls else ('TCP' if rep.tcp_supported is not False else 'UDP')}",
        ]
        if rep.rtp_packets:
            lines.append(f"rtp: {rep.rtp_packets} pkts")
        if rep.server_banner:
            lines.append(f"server: {rep.server_banner[:26]}")
        self.summary_label.configure(text="\n".join(lines), fg=PALETTE["sand"])

    def _on_video_started(self, token, rep: ProbeReport, cand: PlaybackCandidate, detail):
        if self._run_token != token:
            return
        self._eye_state = "watching"
        self._reconnects = 0
        self._active_meta = (rep, cand, detail)
        lines = [
            f"watching ({cand.label})",
            f"frame: {detail}",
            f"codec: {rep.sdp.video_codec or '?'}",
            f"audio: {rep.sdp.audio_codec or 'none'}",
            f"ping: {rep.connect_ms:.0f} ms",
        ]
        if rep.server_banner:
            lines.append(f"server: {rep.server_banner[:26]}")
        self.summary_label.configure(text="\n".join(lines), fg=PALETTE["gold_hi"])
        self.video_wrap.lift()

    def _on_failed(self, token, reason):
        if self._run_token != token:
            return
        self._eye_state = "error"
        self._active_meta = None
        self.log_layer.lift()
        self._append_log("err", f"failed: {reason}")
        self.summary_label.configure(text=f"failed:\n{reason}", fg=PALETTE["err"])

    def on_close(self):
        self._closing = True
        self._run_token += 1
        for aid in (self._drain_after_id, self._eye_after_id, self._stats_after_id):
            if aid is not None:
                try:
                    self.root.after_cancel(aid)
                except Exception:
                    pass
        if self.video_ctrl:
            self.video_ctrl.stop()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = SeeAllApp(root)
    if len(sys.argv) > 1 and sys.argv[1].strip():
        app.url_var.set(sys.argv[1].strip())
        root.after(150, app.start_stream)
    root.mainloop()
