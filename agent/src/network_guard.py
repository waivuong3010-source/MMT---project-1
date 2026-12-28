"""Khóa cấu hình DNS card mạng & bộ lọc WFP cổng 53 chống đổi DNS thủ công (F2 NÊN CÓ).

Cơ chế hai lớp trên Windows 10/11:
1. AdapterDnsGuard: Sao lưu cấu hình DNS gốc vào LocalStore, khóa DNS IPv4 các card đang kết nối
   về 127.0.0.1 (và xử lý rò rỉ IPv6 DNS ngoài). Tự phát hiện và khôi phục ngay nếu có thay đổi
   DNS thủ công (ví dụ 8.8.8.8), đồng thời hoàn nguyên DNS gốc khi dịch vụ dừng sạch.
2. WfpDnsPortGuard: Dùng Windows Filtering Platform (fwpuclnt.dll, phiên FWPM_SESSION_FLAG_DYNAMIC)
   để cho phép loopback 127.0.0.1:53 / [::1]:53 và riêng tiến trình OGK-Agent Service ra cổng 53,
   đồng thời chặn mọi tiến trình khác truy vấn trực tiếp *:53 (UDP/TCP) và *:853 (DoT).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
import ipaddress
import logging
import os
import re
import subprocess
import sys
from typing import Any
import uuid

from src.local_store import LocalStore

logger = logging.getLogger("ogk.network_guard")

DNS_BACKUP_KEY = "dns_backup_v1"

# GUID chuẩn Windows Filtering Platform (fwpmu.h)
FWPM_LAYER_ALE_AUTH_CONNECT_V4 = "c38d57d1-05a7-4c33-904f-7fbceee60e82"
FWPM_LAYER_ALE_AUTH_CONNECT_V6 = "4a72393b-319f-44bc-84c3-ba54dcb3b6b4"
FWPM_SUBLAYER_UNIVERSAL = "b3cdd441-af90-41ba-a745-7c6008ff2300"
FWPM_CONDITION_IP_REMOTE_PORT = "c35a604d-d22b-4e1a-91b4-68f674ee674b"
FWPM_CONDITION_IP_REMOTE_ADDRESS = "b235ae9a-1d64-49b8-a44c-5ff3d9095045"
FWPM_CONDITION_ALE_APP_ID = "d78e1e87-8644-4ea5-9437-d809ecefc971"
FWPM_CONDITION_ALE_USER_ID = "af043a0a-b34d-4f86-979c-c90371af6e66"

FWP_ACTION_BLOCK = 0x00001001
FWP_ACTION_PERMIT = 0x00001002
FWP_UINT16 = 2
FWP_UINT64 = 4
FWP_BYTE_BLOB_TYPE = 12
FWP_SECURITY_DESCRIPTOR_TYPE = 14
FWP_V4_ADDR_MASK = 0x100
FWP_V6_ADDR_MASK = 0x101
FWP_MATCH_EQUAL = 0
FWPM_SESSION_FLAG_DYNAMIC = 0x00000001
RPC_C_AUTHN_WINNT = 10


def _default_cmd_runner(args: list[str]) -> tuple[int, str, str]:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 10,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    proc = subprocess.run(args, **kwargs)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def parse_netsh_interfaces(output: str) -> list[str]:
    """Lấy danh sách tên card mạng đang Connected (bỏ Loopback) từ `netsh interface show interface`."""
    connected: list[str] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Admin State") or set(line) <= {"-"}:
            continue
        match = re.match(r"^(?:Enabled|Disabled)\s+(Connected|Disconnected)\s+\S+\s+(.+)$", line, re.IGNORECASE)
        if not match:
            continue
        state, name = match.group(1).lower(), match.group(2).strip()
        if state == "connected" and "loopback" not in name.lower():
            connected.append(name)
    return connected


def parse_netsh_dns(output: str) -> dict[str, dict[str, Any]]:
    """Phân tích đầu ra `netsh interface ipv4/ipv6 show dnsservers` theo từng interface."""
    result: dict[str, dict[str, Any]] = {}
    current_iface: str | None = None
    reading_servers = False

    for raw_line in output.splitlines():
        hdr = re.match(r'^\s*Configuration for interface\s+"(.+?)"\s*$', raw_line, re.IGNORECASE)
        if hdr:
            current_iface = hdr.group(1)
            result[current_iface] = {"mode": "dhcp", "servers": []}
            reading_servers = False
            continue
        if current_iface is None:
            continue

        stripped = raw_line.strip()
        if not stripped:
            reading_servers = False
            continue

        if ":" in stripped and not re.match(r"^[0-9a-fA-F:]+(%\d+)?$", stripped):
            label, val = stripped.split(":", 1)
            low_label = label.lower()
            if "dns servers" in low_label:
                result[current_iface]["mode"] = "dhcp" if "dhcp" in low_label else "static"
                reading_servers = True
                val_clean = val.strip()
                if val_clean and val_clean.lower() != "none":
                    result[current_iface]["servers"].append(val_clean)
            else:
                reading_servers = False
        elif reading_servers:
            if stripped.lower() != "none":
                result[current_iface]["servers"].append(stripped)

    return result


def _is_non_local_ipv6_dns(servers: list[str]) -> bool:
    for srv in servers:
        clean = srv.split("%", 1)[0].strip().lower()
        if not clean or clean == "::1" or clean.startswith("fec0:0:0:ffff::"):
            continue
        return True
    return False


class AdapterDnsGuard:
    """Khóa và giám sát cấu hình DNS của các card mạng Windows về 127.0.0.1."""

    def __init__(
        self,
        store: LocalStore,
        dns_ip: str = "127.0.0.1",
        cmd_runner: Callable[[list[str]], tuple[int, str, str]] = _default_cmd_runner,
        on_tamper: Callable[[str, list[str]], None] | None = None,
    ) -> None:
        self._store = store
        self._dns_ip = dns_ip
        self._run = cmd_runner
        self._on_tamper = on_tamper
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    def _query_state(self) -> tuple[list[str], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        rc_if, out_if, _ = self._run(["netsh", "interface", "show", "interface"])
        rc_v4, out_v4, _ = self._run(["netsh", "interface", "ipv4", "show", "dnsservers"])
        rc_v6, out_v6, _ = self._run(["netsh", "interface", "ipv6", "show", "dnsservers"])
        if rc_if != 0 or rc_v4 != 0:
            raise RuntimeError("Không đọc được trạng thái card mạng qua netsh.")
        ifaces = parse_netsh_interfaces(out_if)
        v4_map = parse_netsh_dns(out_v4)
        v6_map = parse_netsh_dns(out_v6) if rc_v6 == 0 else {}
        return ifaces, v4_map, v6_map

    def _pin_ipv4(self, iface: str) -> bool:
        rc, _, err = self._run(
            ["netsh", "interface", "ipv4", "set", "dnsservers", f"name={iface}", "static", self._dns_ip, "validate=no"]
        )
        if rc != 0:
            logger.warning("Không thể khóa DNS IPv4 trên '%s': %s", iface, err.strip())
            return False
        return True

    def _pin_ipv6_loopback(self, iface: str) -> bool:
        rc, _, err = self._run(
            ["netsh", "interface", "ipv6", "set", "dnsservers", f"name={iface}", "static", "::1", "validate=no"]
        )
        if rc != 0:
            logger.debug("Không khóa được DNS IPv6 trên '%s': %s", iface, err.strip())
            return False
        return True

    def _ensure_backup_entries(
        self,
        ifaces: list[str],
        v4_map: dict[str, dict[str, Any]],
        v6_map: dict[str, dict[str, Any]],
    ) -> None:
        raw = self._store.get_json_state(DNS_BACKUP_KEY)
        backup: dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
        changed = False
        for iface in ifaces:
            if iface not in backup:
                v4_cfg = v4_map.get(iface, {"mode": "dhcp", "servers": []})
                # Không bao giờ sao lưu chính loopback 127.0.0.1 làm DNS "gốc" (vd. sau lần crash trước)
                if v4_cfg.get("mode") == "static" and v4_cfg.get("servers") == [self._dns_ip]:
                    v4_cfg = {"mode": "dhcp", "servers": []}
                v6_cfg = v6_map.get(iface, {"mode": "dhcp", "servers": []})
                if v6_cfg.get("mode") == "static" and v6_cfg.get("servers") == ["::1"]:
                    v6_cfg = {"mode": "dhcp", "servers": []}
                backup[iface] = {"v4": v4_cfg, "v6": v6_cfg}
                changed = True
        if changed:
            self._store.set_json_state(DNS_BACKUP_KEY, backup)

    def activate(self) -> bool:
        """Sao lưu DNS gốc và khóa tất cả card đang kết nối về 127.0.0.1."""
        ifaces, v4_map, v6_map = self._query_state()
        if not ifaces:
            return False

        self._ensure_backup_entries(ifaces, v4_map, v6_map)

        pinned_any = False
        for iface in ifaces:
            cur_v4 = v4_map.get(iface, {})
            if cur_v4.get("mode") != "static" or cur_v4.get("servers") != [self._dns_ip]:
                if self._pin_ipv4(iface):
                    pinned_any = True
            else:
                pinned_any = True

            cur_v6 = v6_map.get(iface, {})
            if _is_non_local_ipv6_dns(cur_v6.get("servers", [])):
                self._pin_ipv6_loopback(iface)

        self._active = pinned_any
        return pinned_any

    def check_and_repair(self) -> list[tuple[str, list[str]]]:
        """Kiểm tra card mạng đang kết nối; nếu bị đổi khỏi 127.0.0.1 thì khôi phục ngay."""
        tampers: list[tuple[str, list[str]]] = []
        ifaces, v4_map, v6_map = self._query_state()
        if ifaces:
            self._ensure_backup_entries(ifaces, v4_map, v6_map)
        for iface in ifaces:
            cur_v4 = v4_map.get(iface, {"mode": "dhcp", "servers": []})
            servers = list(cur_v4.get("servers", []))
            if cur_v4.get("mode") != "static" or servers != [self._dns_ip]:
                if self._pin_ipv4(iface):
                    tampers.append((iface, servers))
                    if self._on_tamper:
                        self._on_tamper(iface, servers)

            cur_v6 = v6_map.get(iface, {"mode": "dhcp", "servers": []})
            v6_servers = list(cur_v6.get("servers", []))
            if _is_non_local_ipv6_dns(v6_servers):
                if self._pin_ipv6_loopback(iface):
                    tampers.append((iface, v6_servers))
                    if self._on_tamper:
                        self._on_tamper(iface, v6_servers)
        return tampers

    def _restore_family(self, family: str, iface: str, cfg: dict[str, Any]) -> bool:
        mode = cfg.get("mode", "dhcp")
        servers = [s for s in cfg.get("servers", []) if s]
        if mode == "dhcp" or not servers:
            rc, _, _ = self._run(["netsh", "interface", family, "set", "dnsservers", f"name={iface}", "dhcp"])
            return rc == 0
        rc, _, _ = self._run(
            ["netsh", "interface", family, "set", "dnsservers", f"name={iface}", "static", servers[0], "validate=no"]
        )
        ok = rc == 0
        for idx, extra in enumerate(servers[1:], start=2):
            rc2, _, _ = self._run(
                ["netsh", "interface", family, "add", "dnsservers", f"name={iface}", extra, f"index={idx}", "validate=no"]
            )
            ok = ok and (rc2 == 0)
        return ok

    def restore(self) -> bool:
        """Khôi phục lại cấu hình DNS ban đầu từ bản sao lưu khi dừng dịch vụ."""
        backup = self._store.get_json_state(DNS_BACKUP_KEY)
        if not isinstance(backup, dict) or not backup:
            self._active = False
            return False
        all_ok = True
        for iface, families in backup.items():
            if not isinstance(families, dict):
                continue
            if isinstance(families.get("v4"), dict):
                if not self._restore_family("ipv4", iface, families["v4"]):
                    all_ok = False
            v6 = families.get("v6")
            if isinstance(v6, dict):
                if v6.get("mode") == "static" and v6.get("servers"):
                    if not self._restore_family("ipv6", iface, v6):
                        all_ok = False
                elif v6.get("mode") == "dhcp":
                    self._run(["netsh", "interface", "ipv6", "set", "dnsservers", f"name={iface}", "dhcp"])
        if all_ok:
            self._store.delete_state(DNS_BACKUP_KEY)
        self._active = False
        return all_ok


@lru_cache(maxsize=1)
def _build_wfp_ctypes():
    """Định nghĩa cấu trúc ctypes khớp ABI Windows x64 của fwpmu.h / fwptypes.h."""
    import ctypes
    import ctypes.wintypes as wt

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wt.DWORD),
            ("Data2", wt.WORD),
            ("Data3", wt.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

        @classmethod
        def from_str(cls, val: str) -> "GUID":
            return cls.from_buffer_copy(uuid.UUID(val).bytes_le)

    class FWP_BYTE_BLOB(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_uint8))]

    class FWP_V4_ADDR_AND_MASK(ctypes.Structure):
        _fields_ = [("addr", ctypes.c_uint32), ("mask", ctypes.c_uint32)]

    class FWP_V6_ADDR_AND_MASK(ctypes.Structure):
        _fields_ = [("addr", ctypes.c_uint8 * 16), ("prefixLength", ctypes.c_uint8)]

    class FWP_VALUE_UNION(ctypes.Union):
        _fields_ = [
            ("uint8", ctypes.c_uint8),
            ("uint16", ctypes.c_uint16),
            ("uint32", ctypes.c_uint32),
            ("uint64", ctypes.POINTER(ctypes.c_uint64)),
            ("byteBlob", ctypes.POINTER(FWP_BYTE_BLOB)),
            ("sd", ctypes.POINTER(FWP_BYTE_BLOB)),
            ("unicodeString", wt.LPWSTR),
            ("ptr", ctypes.c_void_p),
        ]

    class FWP_VALUE0(ctypes.Structure):
        _fields_ = [("type", ctypes.c_int), ("val", FWP_VALUE_UNION)]

    class FWP_COND_UNION(ctypes.Union):
        _fields_ = [
            ("uint8", ctypes.c_uint8),
            ("uint16", ctypes.c_uint16),
            ("uint32", ctypes.c_uint32),
            ("uint64", ctypes.POINTER(ctypes.c_uint64)),
            ("byteBlob", ctypes.POINTER(FWP_BYTE_BLOB)),
            ("sd", ctypes.POINTER(FWP_BYTE_BLOB)),
            ("v4AddrMask", ctypes.POINTER(FWP_V4_ADDR_AND_MASK)),
            ("v6AddrMask", ctypes.POINTER(FWP_V6_ADDR_AND_MASK)),
            ("ptr", ctypes.c_void_p),
        ]

    class FWP_CONDITION_VALUE0(ctypes.Structure):
        _fields_ = [("type", ctypes.c_int), ("val", FWP_COND_UNION)]

    class FWPM_FILTER_CONDITION0(ctypes.Structure):
        _fields_ = [
            ("fieldKey", GUID),
            ("matchType", ctypes.c_int),
            ("conditionValue", FWP_CONDITION_VALUE0),
        ]

    class FWPM_DISPLAY_DATA0(ctypes.Structure):
        _fields_ = [("name", wt.LPWSTR), ("description", wt.LPWSTR)]

    class FWPM_ACTION0_UNION(ctypes.Union):
        _fields_ = [("filterType", GUID), ("calloutKey", GUID)]

    class FWPM_ACTION0(ctypes.Structure):
        _fields_ = [("type", ctypes.c_uint32), ("u", FWPM_ACTION0_UNION)]

    class FWPM_CTX_UNION(ctypes.Union):
        _fields_ = [("rawContext", ctypes.c_uint64), ("providerContextKey", GUID)]

    class FWPM_FILTER0(ctypes.Structure):
        _fields_ = [
            ("filterKey", GUID),
            ("displayData", FWPM_DISPLAY_DATA0),
            ("flags", ctypes.c_uint32),
            ("providerKey", ctypes.POINTER(GUID)),
            ("providerData", FWP_BYTE_BLOB),
            ("layerKey", GUID),
            ("subLayerKey", GUID),
            ("weight", FWP_VALUE0),
            ("numFilterConditions", ctypes.c_uint32),
            ("filterCondition", ctypes.POINTER(FWPM_FILTER_CONDITION0)),
            ("action", FWPM_ACTION0),
            ("ctx", FWPM_CTX_UNION),
            ("reserved", ctypes.POINTER(GUID)),
            ("filterId", ctypes.c_uint64),
            ("effectiveWeight", FWP_VALUE0),
        ]

    class FWPM_SESSION0(ctypes.Structure):
        _fields_ = [
            ("sessionKey", GUID),
            ("displayData", FWPM_DISPLAY_DATA0),
            ("flags", ctypes.c_uint32),
            ("txnWaitTimeoutInMSec", ctypes.c_uint32),
            ("processId", wt.DWORD),
            ("sid", ctypes.c_void_p),
            ("username", wt.LPWSTR),
            ("kernelMode", wt.BOOL),
        ]

    return {
        "GUID": GUID,
        "FWP_BYTE_BLOB": FWP_BYTE_BLOB,
        "FWP_V4_ADDR_AND_MASK": FWP_V4_ADDR_AND_MASK,
        "FWP_V6_ADDR_AND_MASK": FWP_V6_ADDR_AND_MASK,
        "FWPM_FILTER_CONDITION0": FWPM_FILTER_CONDITION0,
        "FWPM_FILTER0": FWPM_FILTER0,
        "FWPM_SESSION0": FWPM_SESSION0,
    }


def _current_process_sid_string() -> str | None:
    """Lấy SID chuỗi (vd. S-1-5-18 cho LocalSystem) của tiến trình hiện tại."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        import ctypes.wintypes as wt

        advapi32 = ctypes.WinDLL("advapi32")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wt.HANDLE
        kernel32.CloseHandle.argtypes = [wt.HANDLE]
        kernel32.CloseHandle.restype = wt.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        advapi32.OpenProcessToken.restype = wt.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)
        ]
        advapi32.GetTokenInformation.restype = wt.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = wt.BOOL
        TOKEN_QUERY = 0x0008
        TokenUser = 1

        token = wt.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            needed = wt.DWORD(0)
            advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
            if not needed.value:
                return None
            buf = (ctypes.c_ubyte * needed.value)()
            if not advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
                return None
            sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
            sid_str_ptr = wt.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str_ptr)):
                return None
            try:
                return str(sid_str_ptr.value)
            finally:
                kernel32.LocalFree(sid_str_ptr)
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return None


def _resolve_current_process_exe() -> str:
    """Lấy đường dẫn tệp thực thi thật của tiến trình hiện tại (xử lý đúng Python .venv launcher trên Windows)."""
    if sys.platform == "win32":
        try:
            import ctypes
            import ctypes.wintypes as wt

            kernel32 = ctypes.WinDLL("kernel32")
            kernel32.GetModuleFileNameW.argtypes = [wt.HMODULE, wt.LPWSTR, wt.DWORD]
            kernel32.GetModuleFileNameW.restype = wt.DWORD
            buf_len = 32768
            buf = ctypes.create_unicode_buffer(buf_len)
            length = int(kernel32.GetModuleFileNameW(None, buf, buf_len))
            if 0 < length < buf_len and buf.value:
                path = buf.value
                if path.startswith("\\\\?\\") and not path.startswith("\\\\?\\UNC\\"):
                    path = path[4:]
                return path
        except Exception:
            pass
    return getattr(sys, "_base_executable", None) or sys.executable


class WfpDnsPortGuard:
    """Chặn outbound cổng 53 (UDP/TCP) cho mọi tiến trình trừ OGK-Agent Service bằng WFP động."""

    def __init__(self, exe_path: str | None = None, block_dot_853: bool = True) -> None:
        self._exe_path = exe_path or _resolve_current_process_exe()
        self._block_dot_853 = block_dot_853
        self._engine: Any = None
        self._filter_ids: list[int] = []
        self._active = False
        self._last_error = ""

    @property
    def active(self) -> bool:
        return self._active

    @property
    def last_error(self) -> str:
        return self._last_error

    def start(self) -> bool:
        if sys.platform != "win32":
            self._last_error = "WFP chỉ hỗ trợ trên Windows."
            return False
        if self._active:
            return True

        import ctypes
        import ctypes.wintypes as wt

        structs = _build_wfp_ctypes()
        GUID = structs["GUID"]
        FWP_BYTE_BLOB = structs["FWP_BYTE_BLOB"]
        FWP_V4_ADDR_AND_MASK = structs["FWP_V4_ADDR_AND_MASK"]
        FWP_V6_ADDR_AND_MASK = structs["FWP_V6_ADDR_AND_MASK"]
        FWPM_FILTER_CONDITION0 = structs["FWPM_FILTER_CONDITION0"]
        FWPM_FILTER0 = structs["FWPM_FILTER0"]
        FWPM_SESSION0 = structs["FWPM_SESSION0"]

        fwpuclnt = ctypes.WinDLL("fwpuclnt")
        advapi32 = ctypes.WinDLL("advapi32")
        kernel32 = ctypes.WinDLL("kernel32")
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.ULONG)
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        fwpuclnt.FwpmEngineOpen0.argtypes = [
            wt.LPCWSTR, ctypes.c_uint32, ctypes.c_void_p,
            ctypes.POINTER(FWPM_SESSION0), ctypes.POINTER(ctypes.c_void_p),
        ]
        fwpuclnt.FwpmEngineOpen0.restype = wt.DWORD
        fwpuclnt.FwpmEngineClose0.argtypes = [ctypes.c_void_p]
        fwpuclnt.FwpmEngineClose0.restype = wt.DWORD
        fwpuclnt.FwpmFilterAdd0.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(FWPM_FILTER0), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64),
        ]
        fwpuclnt.FwpmFilterAdd0.restype = wt.DWORD
        fwpuclnt.FwpmGetAppIdFromFileName0.argtypes = [
            wt.LPCWSTR, ctypes.POINTER(ctypes.POINTER(FWP_BYTE_BLOB)),
        ]
        fwpuclnt.FwpmGetAppIdFromFileName0.restype = wt.DWORD
        fwpuclnt.FwpmFreeMemory0.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        fwpuclnt.FwpmTransactionBegin0.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        fwpuclnt.FwpmTransactionBegin0.restype = wt.DWORD
        fwpuclnt.FwpmTransactionCommit0.argtypes = [ctypes.c_void_p]
        fwpuclnt.FwpmTransactionCommit0.restype = wt.DWORD
        fwpuclnt.FwpmTransactionAbort0.argtypes = [ctypes.c_void_p]
        fwpuclnt.FwpmTransactionAbort0.restype = wt.DWORD

        app_blob_ptr = ctypes.POINTER(FWP_BYTE_BLOB)()
        rc_app = fwpuclnt.FwpmGetAppIdFromFileName0(self._exe_path, ctypes.byref(app_blob_ptr))
        if rc_app != 0:
            self._last_error = f"FwpmGetAppIdFromFileName0 lỗi 0x{rc_app:x}"
            return False

        sd_ptr = ctypes.c_void_p()
        sd_blob = None
        sid_str = _current_process_sid_string()
        if sid_str:
            sddl = f"O:{sid_str}G:{sid_str}D:(A;;0x1;;;{sid_str})"
            sd_len = wt.ULONG(0)
            if advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wt.LPCWSTR(sddl), 1, ctypes.byref(sd_ptr), ctypes.byref(sd_len)
            ):
                sd_blob = FWP_BYTE_BLOB(
                    size=sd_len.value,
                    data=ctypes.cast(sd_ptr, ctypes.POINTER(ctypes.c_uint8)),
                )

        sess = FWPM_SESSION0()
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC
        sess.displayData.name = "OGK-Agent DNS Guard"
        sess.displayData.description = "Bảo vệ bộ lọc DNS cổng 53 (F2)"

        engine = ctypes.c_void_p()
        rc_open = fwpuclnt.FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, ctypes.byref(sess), ctypes.byref(engine))
        if rc_open != 0:
            vp = ctypes.cast(app_blob_ptr, ctypes.c_void_p)
            fwpuclnt.FwpmFreeMemory0(ctypes.byref(vp))
            if sd_ptr.value:
                kernel32.LocalFree(sd_ptr)
            self._last_error = f"FwpmEngineOpen0 lỗi 0x{rc_open:x}"
            return False

        keepalive: list[Any] = []

        def add_filter(
            name: str,
            layer_guid: str,
            action_type: int,
            weight_val: int,
            conditions: list[Any],
        ) -> int:
            flt = FWPM_FILTER0()
            flt.displayData.name = name
            flt.displayData.description = "OGK Anti-DNS-Bypass (F2)"
            flt.layerKey = GUID.from_str(layer_guid)
            flt.subLayerKey = GUID.from_str(FWPM_SUBLAYER_UNIVERSAL)
            w_num = ctypes.c_uint64(weight_val)
            keepalive.append(w_num)
            flt.weight.type = FWP_UINT64
            flt.weight.val.uint64 = ctypes.pointer(w_num)
            flt.action.type = action_type
            arr = (FWPM_FILTER_CONDITION0 * len(conditions))(*conditions)
            keepalive.append(arr)
            flt.numFilterConditions = len(conditions)
            flt.filterCondition = arr
            fid = ctypes.c_uint64(0)
            rc = fwpuclnt.FwpmFilterAdd0(engine, ctypes.byref(flt), None, ctypes.byref(fid))
            if rc != 0:
                raise OSError(f"FwpmFilterAdd0({name}) lỗi 0x{rc:x}")
            return int(fid.value)

        def cond_port(port: int) -> Any:
            c = FWPM_FILTER_CONDITION0()
            c.fieldKey = GUID.from_str(FWPM_CONDITION_IP_REMOTE_PORT)
            c.matchType = FWP_MATCH_EQUAL
            c.conditionValue.type = FWP_UINT16
            c.conditionValue.val.uint16 = port
            return c

        def cond_v4_loopback() -> Any:
            addr_mask = FWP_V4_ADDR_AND_MASK(
                addr=int.from_bytes(ipaddress.IPv4Address("127.0.0.1").packed, "big"),
                mask=0xFFFFFFFF,
            )
            keepalive.append(addr_mask)
            c = FWPM_FILTER_CONDITION0()
            c.fieldKey = GUID.from_str(FWPM_CONDITION_IP_REMOTE_ADDRESS)
            c.matchType = FWP_MATCH_EQUAL
            c.conditionValue.type = FWP_V4_ADDR_MASK
            c.conditionValue.val.v4AddrMask = ctypes.pointer(addr_mask)
            return c

        def cond_v6_loopback() -> Any:
            raw = (ctypes.c_uint8 * 16).from_buffer_copy(ipaddress.IPv6Address("::1").packed)
            addr_mask = FWP_V6_ADDR_AND_MASK(addr=raw, prefixLength=128)
            keepalive.append(addr_mask)
            c = FWPM_FILTER_CONDITION0()
            c.fieldKey = GUID.from_str(FWPM_CONDITION_IP_REMOTE_ADDRESS)
            c.matchType = FWP_MATCH_EQUAL
            c.conditionValue.type = FWP_V6_ADDR_MASK
            c.conditionValue.val.v6AddrMask = ctypes.pointer(addr_mask)
            return c

        def cond_agent_app() -> list[Any]:
            c_app = FWPM_FILTER_CONDITION0()
            c_app.fieldKey = GUID.from_str(FWPM_CONDITION_ALE_APP_ID)
            c_app.matchType = FWP_MATCH_EQUAL
            c_app.conditionValue.type = FWP_BYTE_BLOB_TYPE
            c_app.conditionValue.val.byteBlob = app_blob_ptr
            out = [c_app]
            if sd_blob is not None:
                c_user = FWPM_FILTER_CONDITION0()
                c_user.fieldKey = GUID.from_str(FWPM_CONDITION_ALE_USER_ID)
                c_user.matchType = FWP_MATCH_EQUAL
                c_user.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE
                c_user.conditionValue.val.sd = ctypes.pointer(sd_blob)
                out.append(c_user)
            return out

        in_tx = False
        try:
            if fwpuclnt.FwpmTransactionBegin0(engine, 0) == 0:
                in_tx = True
            ids = [
                # 1. Luôn cho phép loopback 127.0.0.1:53 và [::1]:53
                add_filter("OGK Allow Loopback DNS v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 15, [cond_port(53), cond_v4_loopback()]),
                add_filter("OGK Allow Loopback DNS v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT, 15, [cond_port(53), cond_v6_loopback()]),
                # 2. Cho phép riêng tiến trình Service của OGK-Agent ra DNS thượng nguồn
                add_filter("OGK Allow Agent Service DNS v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 14, [cond_port(53), *cond_agent_app()]),
                add_filter("OGK Allow Agent Service DNS v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT, 14, [cond_port(53), *cond_agent_app()]),
                # 3. Chặn mọi tiến trình khác đi thẳng ra *:53 (vd. đổi DNS sang 8.8.8.8)
                add_filter("OGK Block Direct Port 53 v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 10, [cond_port(53)]),
                add_filter("OGK Block Direct Port 53 v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, 10, [cond_port(53)]),
            ]
            if self._block_dot_853:
                ids.extend([
                    add_filter("OGK Block DoT 853 v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 10, [cond_port(853)]),
                    add_filter("OGK Block DoT 853 v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, 10, [cond_port(853)]),
                ])
            if in_tx:
                rc_commit = fwpuclnt.FwpmTransactionCommit0(engine)
                if rc_commit != 0:
                    raise OSError(f"FwpmTransactionCommit0 lỗi 0x{rc_commit:x}")
                in_tx = False
            self._engine = engine
            self._filter_ids = ids
            self._active = True
            self._last_error = ""
            return True
        except Exception as exc:
            if in_tx:
                fwpuclnt.FwpmTransactionAbort0(engine)
            fwpuclnt.FwpmEngineClose0(engine)
            self._last_error = str(exc)
            logger.warning("Không cài đặt được bộ lọc WFP cổng 53 (%s)", exc)
            return False
        finally:
            vp = ctypes.cast(app_blob_ptr, ctypes.c_void_p)
            fwpuclnt.FwpmFreeMemory0(ctypes.byref(vp))
            if sd_ptr.value:
                kernel32.LocalFree(sd_ptr)

    def stop(self) -> None:
        if self._engine is not None and sys.platform == "win32":
            try:
                import ctypes
                fwpuclnt = ctypes.WinDLL("fwpuclnt")
                fwpuclnt.FwpmEngineClose0.argtypes = [ctypes.c_void_p]
                fwpuclnt.FwpmEngineClose0(self._engine)
            except Exception:
                pass
        self._engine = None
        self._filter_ids.clear()
        self._active = False


@dataclass
class NetworkGuardStatus:
    enabled: bool
    adapter_pinned: bool
    wfp_port53_blocked: bool
    detail: str


class NetworkDnsGuard:
    """Điều phối khóa DNS card mạng + bộ lọc WFP cổng 53 theo chính sách `lock_manual_dns`."""

    def __init__(
        self,
        store: LocalStore,
        *,
        enabled: bool = True,
        adapter_guard: AdapterDnsGuard | None = None,
        wfp_guard: Any = None,
        on_tamper: Callable[[str, list[str]], None] | None = None,
    ) -> None:
        self._store = store
        self._enabled = enabled
        self._on_tamper = on_tamper
        self.adapter_guard = adapter_guard or AdapterDnsGuard(store, on_tamper=on_tamper)
        self.wfp_guard = wfp_guard or WfpDnsPortGuard(
            block_dot_853=os.environ.get("OGK_BLOCK_DOT_853", "1") != "0"
        )
        self._started = False

    def start(self) -> NetworkGuardStatus:
        if not self._enabled:
            return NetworkGuardStatus(False, False, False, "Tắt theo cấu hình.")
        adapter_ok = False
        wfp_ok = False
        try:
            adapter_ok = self.adapter_guard.activate()
        except Exception as exc:
            logger.warning("Không thể khóa DNS card mạng: %s", exc)
        try:
            wfp_ok = bool(self.wfp_guard.start())
        except Exception as exc:
            logger.warning("Không thể bật WFP cổng 53: %s", exc)
        self._started = adapter_ok or wfp_ok
        detail = f"adapter_pinned={adapter_ok}, wfp_port53_blocked={wfp_ok}"
        return NetworkGuardStatus(True, adapter_ok, wfp_ok, detail)

    def set_enabled(self, enabled: bool) -> None:
        if enabled == self._enabled:
            return
        self._enabled = enabled
        if enabled:
            self.start()
        else:
            self.stop()

    def tick(self) -> list[tuple[str, list[str]]]:
        if not self._enabled:
            return []
        try:
            if not self.adapter_guard.active:
                self.adapter_guard.activate()
                return []
            return self.adapter_guard.check_and_repair()
        except Exception as exc:
            logger.debug("Kiểm tra DNS card mạng lỗi nhẹ: %s", exc)
            return []

    def stop(self) -> None:
        try:
            self.wfp_guard.stop()
        except Exception:
            pass
        try:
            self.adapter_guard.restore()
        except Exception:
            pass
        self._started = False

    def status_summary(self) -> NetworkGuardStatus:
        return NetworkGuardStatus(
            enabled=self._enabled,
            adapter_pinned=self.adapter_guard.active,
            wfp_port53_blocked=bool(getattr(self.wfp_guard, "active", False)),
            detail=getattr(self.wfp_guard, "last_error", "") or "ok",
        )
