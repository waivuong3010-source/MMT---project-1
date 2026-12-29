"""Unit tests cho agent.src.network_guard (khóa DNS card mạng & WFP cổng 53 - F2 NÊN CÓ)."""

from __future__ import annotations

import ctypes
from pathlib import Path
import sys

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.network_guard import (  # noqa: E402
    AdapterDnsGuard,
    NetworkDnsGuard,
    WfpDnsPortGuard,
    _build_wfp_ctypes,
    _resolve_current_process_exe,
    parse_netsh_dns,
    parse_netsh_interfaces,
)
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.service import AgentCoordinator  # noqa: E402
from src.tray_ui import AgentStatus, MockIPCClient, OGKTrayApp  # noqa: E402


SAMPLE_INTERFACES = """
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Disconnected   Dedicated        Ethernet
Enabled        Connected      Dedicated        Wi-Fi
Enabled        Connected      Loopback         Loopback Pseudo-Interface 1
"""

SAMPLE_V4_DHCP = """
Configuration for interface "Wi-Fi"
    DNS servers configured through DHCP:  192.168.0.1
    Register with which suffix:           Primary only

Configuration for interface "Ethernet"
    DNS servers configured through DHCP:  None
    Register with which suffix:           Primary only
"""


def test_parse_netsh_outputs() -> None:
    assert parse_netsh_interfaces(SAMPLE_INTERFACES) == ["Wi-Fi"]
    parsed = parse_netsh_dns(SAMPLE_V4_DHCP)
    assert parsed["Wi-Fi"] == {"mode": "dhcp", "servers": ["192.168.0.1"]}
    assert parsed["Ethernet"] == {"mode": "dhcp", "servers": []}


def test_adapter_dns_guard_pins_detects_8888_and_restores(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "net.db")
    state = {
        "v4": {
            "Wi-Fi": {"mode": "dhcp", "servers": ["192.168.0.1"]},
        },
        "v6": {
            "Wi-Fi": {"mode": "dhcp", "servers": []},
        },
    }
    calls: list[list[str]] = []

    def fake_runner(args: list[str]) -> tuple[int, str, str]:
        calls.append(args)
        if args[:4] == ["netsh", "interface", "show", "interface"]:
            return 0, SAMPLE_INTERFACES, ""
        if args[:4] == ["netsh", "interface", "ipv4", "show"]:
            wifi = state["v4"]["Wi-Fi"]
            hdr = (
                "DNS servers configured through DHCP"
                if wifi["mode"] == "dhcp"
                else "Statically Configured DNS Servers"
            )
            srv = wifi["servers"][0] if wifi["servers"] else "None"
            return 0, f'Configuration for interface "Wi-Fi"\n    {hdr}:  {srv}\n', ""
        if args[:4] == ["netsh", "interface", "ipv6", "show"]:
            return 0, 'Configuration for interface "Wi-Fi"\n    DNS servers configured through DHCP:  None\n', ""
        if args[:4] == ["netsh", "interface", "ipv4", "set"]:
            iface = args[5].split("=", 1)[1]
            if args[6] == "dhcp":
                state["v4"][iface] = {"mode": "dhcp", "servers": ["192.168.0.1"]}
            else:
                state["v4"][iface] = {"mode": "static", "servers": [args[7]]}
            return 0, "", ""
        return 0, "", ""

    tampers: list[tuple[str, list[str]]] = []
    guard = AdapterDnsGuard(
        store,
        cmd_runner=fake_runner,
        on_tamper=lambda iface, srvs: tampers.append((iface, srvs)),
    )
    assert guard.activate() is True
    assert state["v4"]["Wi-Fi"] == {"mode": "static", "servers": ["127.0.0.1"]}
    assert store.get_json_state("dns_backup_v1")["Wi-Fi"]["v4"]["mode"] == "dhcp"

    # Trẻ đổi DNS thủ công sang 8.8.8.8 -> watchdog phát hiện và khóa lại về 127.0.0.1
    state["v4"]["Wi-Fi"] = {"mode": "static", "servers": ["8.8.8.8"]}
    detected = guard.check_and_repair()
    assert detected == [("Wi-Fi", ["8.8.8.8"])]
    assert tampers == [("Wi-Fi", ["8.8.8.8"])]
    assert state["v4"]["Wi-Fi"] == {"mode": "static", "servers": ["127.0.0.1"]}

    # Dừng dịch vụ -> khôi phục DNS DHCP ban đầu
    assert guard.restore() is True
    assert state["v4"]["Wi-Fi"]["mode"] == "dhcp"
    assert store.get_json_state("dns_backup_v1") is None
    store.close()


def test_wfp_ctypes_struct_abi_layout() -> None:
    if sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8:
        structs = _build_wfp_ctypes()
        assert ctypes.sizeof(structs["FWPM_SESSION0"]) == 72
        assert ctypes.sizeof(structs["FWPM_FILTER0"]) == 200
        assert ctypes.sizeof(structs["FWPM_FILTER_CONDITION0"]) == 40


def test_coordinator_network_guard_notifies_tray_and_logs_audit(tmp_path: Path) -> None:
    class FakeWfpGuard:
        def __init__(self) -> None:
            self.active = False
            self.last_error = ""

        def start(self) -> bool:
            self.active = True
            return True

        def stop(self) -> None:
            self.active = False

    class FakeAdapterGuard:
        def __init__(self, on_tamper_ref: list) -> None:
            self.active = False
            self._on_tamper_ref = on_tamper_ref

        def activate(self) -> bool:
            self.active = True
            return True

        def check_and_repair(self) -> list[tuple[str, list[str]]]:
            for cb in self._on_tamper_ref:
                cb("Wi-Fi", ["8.8.8.8"])
            return [("Wi-Fi", ["8.8.8.8"])]

        def restore(self) -> bool:
            self.active = False
            return True

    store = LocalStore(tmp_path / "coord_net.db")
    enforcer = PolicyEnforcer(store, "secret")
    pol = {
        "policy_id": "pol_net",
        "policy_version": 1,
        "child_id": "child_01",
        "lock_manual_dns": True,
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, "secret")
    enforcer.apply_policy(pol)

    callbacks: list = []
    adapter_guard = FakeAdapterGuard(callbacks)
    wfp_guard = FakeWfpGuard()

    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        dns_port=0,
        enable_dns=True,
        enable_ws=False,
        enable_network_dns_guard=True,
    )
    callbacks.append(coord._on_dns_tamper)
    coord.network_guard = NetworkDnsGuard(
        store,
        enabled=True,
        adapter_guard=adapter_guard,  # type: ignore[arg-type]
        wfp_guard=wfp_guard,
        on_tamper=coord._on_dns_tamper,
    )

    coord.start()
    try:
        assert adapter_guard.active is True
        assert wfp_guard.active is True

        coord._last_network_guard_check = 0.0
        coord.step_once()

        logs = store.get_recent_audit_logs()
        assert any("8.8.8.8" in lg["action"] and "127.0.0.1" in lg["action"] for lg in logs)

        payload = coord.ipc_state.get_tray_status_payload()
        st = AgentStatus.from_dict(payload)
        notified: list[tuple[str, str]] = []
        tray = OGKTrayApp(ipc_client=MockIPCClient(st), notifier=lambda t, m: notified.append((t, m)))
        tray.poll_once()
        assert any("8.8.8.8" in msg for _, msg in notified)
    finally:
        coord.stop()
        assert adapter_guard.active is False
        assert wfp_guard.active is False
        store.close()


def test_network_guard_retries_activate_when_adapter_connects_later_and_backs_up_new_ifaces(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "late.db")
    connected = False
    eth_connected = False
    state = {
        "v4": {
            "Wi-Fi": {"mode": "dhcp", "servers": ["192.168.1.1"]},
            "Ethernet": {"mode": "static", "servers": ["1.1.1.1"]},
        }
    }

    class DummyWfp:
        active = False
        last_error = ""

        def start(self) -> bool:
            self.active = True
            return True

        def stop(self) -> None:
            self.active = False

    def runner(args: list[str]) -> tuple[int, str, str]:
        if args[:4] == ["netsh", "interface", "show", "interface"]:
            lines = [
                "Admin State    State          Type             Interface Name",
                "-------------------------------------------------------------------------",
                f"Enabled        {'Connected' if connected else 'Disconnected'}   Dedicated        Wi-Fi",
                f"Enabled        {'Connected' if eth_connected else 'Disconnected'}   Dedicated        Ethernet",
            ]
            return 0, "\n".join(lines), ""
        if args[:4] == ["netsh", "interface", "ipv4", "show"]:
            out = []
            for iface, cfg in state["v4"].items():
                hdr = "DNS servers configured through DHCP" if cfg["mode"] == "dhcp" else "Statically Configured DNS Servers"
                srv = cfg["servers"][0] if cfg["servers"] else "None"
                out.append(f'Configuration for interface "{iface}"\n    {hdr}:  {srv}\n')
            return 0, "\n".join(out), ""
        if args[:4] == ["netsh", "interface", "ipv6", "show"]:
            return 0, "", ""
        if args[:4] == ["netsh", "interface", "ipv4", "set"]:
            iface = args[5].split("=", 1)[1]
            if args[6] == "dhcp":
                state["v4"][iface] = {"mode": "dhcp", "servers": ["192.168.1.1"]}
            else:
                state["v4"][iface] = {"mode": "static", "servers": [args[7]]}
            return 0, "", ""
        return 0, "", ""

    guard = NetworkDnsGuard(
        store,
        enabled=True,
        adapter_guard=AdapterDnsGuard(store, cmd_runner=runner),
        wfp_guard=DummyWfp(),
    )
    st = guard.start()
    assert st.adapter_pinned is False
    assert guard.adapter_guard.active is False

    # Sau khi khởi động 10s, Wi-Fi mới kết nối -> tick() phải tự động activate
    connected = True
    guard.tick()
    assert guard.adapter_guard.active is True
    assert state["v4"]["Wi-Fi"] == {"mode": "static", "servers": ["127.0.0.1"]}

    # Sau đó cắm thêm cáp Ethernet -> phải sao lưu DNS gốc (1.1.1.1) trước khi khóa về 127.0.0.1
    eth_connected = True
    guard.tick()
    assert state["v4"]["Ethernet"] == {"mode": "static", "servers": ["127.0.0.1"]}
    backup = store.get_json_state("dns_backup_v1")
    assert backup["Ethernet"]["v4"] == {"mode": "static", "servers": ["1.1.1.1"]}

    guard.stop()
    assert state["v4"]["Wi-Fi"]["mode"] == "dhcp"
    assert state["v4"]["Ethernet"] == {"mode": "static", "servers": ["1.1.1.1"]}
    store.close()


def test_wfp_guard_resolves_real_process_image_not_venv_launcher() -> None:
    resolved = _resolve_current_process_exe()
    assert Path(resolved).is_file()
    guard = WfpDnsPortGuard()
    assert guard._exe_path == resolved
    if sys.platform == "win32":
        base_exe = getattr(sys, "_base_executable", None)
        if base_exe and Path(base_exe).is_file():
            # Trên bản Python Microsoft Store, sys._base_executable là App Execution Alias
            # trong ...\WindowsApps\python*.exe còn QueryFullProcessImageNameW trả về
            # đường dẫn ảnh tiến trình thật trong Program Files\WindowsApps\... (WFP cần ảnh thật).
            if "windowsapps" in str(base_exe).lower() or "windowsapps" in resolved.lower():
                assert Path(resolved).suffix.lower() == ".exe"
                assert "python" in Path(resolved).name.lower()
            else:
                assert Path(resolved).resolve() == Path(base_exe).resolve()

