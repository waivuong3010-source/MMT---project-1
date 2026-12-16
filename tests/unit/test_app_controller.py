"""Unit tests cho agent.src.app_controller."""

import hashlib
from pathlib import Path
import sys

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.app_controller import AppController  # noqa: E402
from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402

SECRET = "test-secret"


class FakeProc:
    def __init__(self, pid: int, name: str, exe: str) -> None:
        self.info = {"pid": pid, "name": name, "exe": exe}
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float = 2.0) -> None:
        return None

    def kill(self) -> None:
        self.terminated = True


def test_app_controller_blocks_renamed_exe_and_logs_event(tmp_path: Path) -> None:
    fake_game = tmp_path / "hoc_toan.exe"
    fake_game.write_bytes(b"binary-game-payload-v1")
    game_sha = hashlib.sha256(b"binary-game-payload-v1").hexdigest()

    safe_app = tmp_path / "notepad.exe"
    safe_app.write_bytes(b"safe-editor")

    store = LocalStore(tmp_path / "app.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, SECRET)

    pol = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "child_id": "child_01",
        "blocked_apps": [{"name": "game.exe", "sha256": game_sha}],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)

    notifications: list[tuple[str, str]] = []
    controller = AppController(
        store,
        enforcer,
        on_block=lambda name, reason: notifications.append((name, reason)),
    )

    p_game = FakeProc(101, "hoc_toan.exe", str(fake_game))
    p_safe = FakeProc(102, "notepad.exe", str(safe_app))

    hits = controller.scan_and_enforce(process_iter_fn=lambda attrs: [p_game, p_safe])
    assert len(hits) == 1
    assert hits[0][1] == "hoc_toan.exe"
    assert p_game.terminated is True
    assert p_safe.terminated is False
    assert len(notifications) == 1

    events = store.get_pending_events()
    assert len(events) == 1
    assert events[0]["type"] == "blocked_app"
    assert events[0]["subject"] == "hoc_toan.exe"
    store.close()


def test_foreground_app_tracker_logs_app_stop_duration(tmp_path: Path) -> None:
    from src.app_controller import ForegroundAppTracker

    store = LocalStore(tmp_path / "fg.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, SECRET)

    state = {"app": "msedge.exe", "now": 100.0}
    tracker = ForegroundAppTracker(
        store,
        enforcer,
        foreground_fn=lambda: state["app"],
        clock_fn=lambda: state["now"],
    )
    tracker.tick()
    state["now"] = 145.0
    state["app"] = "scratch.exe"
    tracker.tick()
    state["now"] = 165.0
    tracker.flush()

    events = store.get_pending_events()
    assert [(e["type"], e["subject"], e["duration_sec"]) for e in events] == [
        ("app_stop", "msedge.exe", 45),
        ("app_stop", "scratch.exe", 20),
    ]
    store.close()
