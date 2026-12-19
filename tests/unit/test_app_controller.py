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


def test_app_controller_blocks_only_exhausted_group_and_keeps_study_running(tmp_path: Path) -> None:
    game_exe = tmp_path / "roblox_renamed.exe"
    game_exe.write_bytes(b"game-binary-v1")
    game_sha = hashlib.sha256(b"game-binary-v1").hexdigest()

    study_exe = tmp_path / "scratch.exe"
    study_exe.write_bytes(b"study-binary-v1")

    store = LocalStore(tmp_path / "grp_enf.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, SECRET)

    pol = {
        "policy_id": "pol_grp",
        "policy_version": 1,
        "child_id": "child_01",
        "app_group_budgets": [
            {
                "group_id": "study",
                "label": "Học tập",
                "daily_limit_min": None,
                "exempt_from_daily_quota": True,
                "apps": [{"name": "scratch.exe", "sha256": ""}],
            },
            {
                "group_id": "games",
                "label": "Trò chơi",
                "daily_limit_min": 45,
                "exempt_from_daily_quota": False,
                "apps": [{"name": "roblox.exe", "sha256": game_sha}],
            },
        ],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    assert enforcer.apply_policy(pol) is True

    notices: list[tuple[str, str]] = []
    controller = AppController(store, enforcer, on_block=lambda n, r: notices.append((n, r)))
    p_game = FakeProc(201, "roblox_renamed.exe", str(game_exe))
    p_study = FakeProc(202, "scratch.exe", str(study_exe))

    hits = controller.scan_and_enforce(
        process_iter_fn=lambda attrs: [p_game, p_study],
        exhausted_groups={
            "games": {
                "group_id": "games",
                "label": "Trò chơi",
                "limit_minutes": 45,
                "used_minutes": 45,
            }
        },
    )
    assert len(hits) == 1
    assert hits[0][1] == "roblox_renamed.exe"
    assert "Trò chơi" in hits[0][2] and "45 phút" in hits[0][2]
    assert p_game.terminated is True
    assert p_study.terminated is False
    assert len(notices) == 1
    store.close()
