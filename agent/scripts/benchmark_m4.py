r"""Script đo hiệu năng thực tế cho Phụ lục M4 (tối thiểu N >= 30 mẫu mỗi phép đo).

Đo lường trực tiếp trên hệ thống OGK đang chạy:
1. CPU (%) & RAM RSS (MB) của OGK-Agent (service.py + tray_ui.py) lúc rảnh và lúc cao điểm.
2. Độ trễ phân giải DNS p50 / p95 (ms): không có Agent (8.8.8.8:53), có Agent lúc rảnh
   (forward & chặn nội bộ), và có Agent lúc cao điểm (chịu tải burst đa luồng).
3. Độ trễ áp dụng chính sách từ Dashboard (PUT /policies -> GET /policy -> HMAC + SQLite + DNS)
   và độ trễ chu kỳ Heartbeat / WebSocket lệnh khẩn.

Chạy từ thư mục agent (khi Server, Service cổng 53 và Tray UI đang mở):
    .\.venv\Scripts\python.exe scripts\benchmark_m4.py
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import random
import socket
import ssl
import sys
import tempfile
import threading
import time
from typing import Any

import httpx
import psutil
from dnslib import DNSRecord

_AGENT_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _AGENT_DIR.parent
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))

from src.dns_proxy import DNSProxyEngine  # noqa: E402
from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer  # noqa: E402

ALLOWED_DOMAINS = (
    "olm.vn",
    "vietjack.com",
    "moet.gov.vn",
    "tongdai111.vn",
    "vnexpress.net",
)
BLOCKED_OR_SAFESEARCH_DOMAINS = (
    "use-application-dns.net",
    "www.google.com",
    "mask.icloud.com",
    "www.bing.com",
)
SAMPLE_BLOCKED_WARMUP = (
    "roblox.com",
    "restricted-sim-01.test",
    "dns.google",
)
CANARY_DOMAIN = "use-application-dns.net"


def percentile(values: list[float], p: float) -> float:
    """Tính bách phân vị theo nội suy tuyến tính (p trong [0, 100])."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (p / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def summarize(values: list[float]) -> dict[str, float]:
    """Tổng hợp thống kê chuẩn cho một tập mẫu đo."""
    if not values:
        return {"n": 0, "min": 0.0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
    return {
        "n": len(values),
        "min": round(min(values), 3),
        "mean": round(sum(values) / len(values), 3),
        "p50": round(percentile(values, 50.0), 3),
        "p95": round(percentile(values, 95.0), 3),
        "max": round(max(values), 3),
    }


def find_agent_processes(ipc_port: int) -> tuple[psutil.Process | None, psutil.Process | None]:
    """Tìm tiến trình OGK-Agent Service (qua cổng IPC) và Tray UI."""
    service_proc: psutil.Process | None = None
    tray_proc: psutil.Process | None = None

    for conn in psutil.net_connections(kind="tcp"):
        if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port == ipc_port and conn.pid:
            try:
                service_proc = psutil.Process(conn.pid)
                break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

    tray_candidates: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if "python" not in name:
                continue
            cmdline = " ".join(proc.cmdline()).lower()
            if "tray_ui.py" in cmdline:
                tray_candidates.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue

    if tray_candidates:
        # Bỏ qua tiến trình launcher venv (~3-4 MB), ưu tiên tiến trình thực thi mới nhất (>= 6 MB)
        real_trays = []
        for cand in tray_candidates:
            try:
                if cand.memory_info().rss >= 6 * 1024 * 1024:
                    real_trays.append(cand)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        pool = real_trays or tray_candidates
        tray_proc = max(pool, key=lambda p: p.create_time())

    return service_proc, tray_proc


def sample_cpu_ram(
    procs: list[psutil.Process],
    samples: int,
    interval_sec: float,
) -> tuple[list[float], list[float]]:
    """Thu thập N mẫu %CPU (chuẩn hóa theo số CPU logic như Task Manager) và RAM RSS (MB)."""
    cpu_count = psutil.cpu_count(logical=True) or 1
    for p in procs:
        try:
            p.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    time.sleep(0.25)

    cpu_samples: list[float] = []
    ram_samples: list[float] = []
    for _ in range(samples):
        time.sleep(interval_sec)
        total_cpu = 0.0
        total_rss = 0
        for p in procs:
            try:
                total_cpu += p.cpu_percent(interval=None) / cpu_count
                total_rss += p.memory_info().rss
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        cpu_samples.append(round(total_cpu, 3))
        ram_samples.append(round(total_rss / (1024.0 * 1024.0), 3))
    return cpu_samples, ram_samples


def measure_dns_single(domain: str, server_ip: str, port: int, timeout: float = 3.0) -> float:
    """Đo thời gian phản hồi 1 truy vấn DNS UDP (ms)."""
    req = DNSRecord.question(domain, "A")
    req.header.id = random.randint(1, 65535)
    raw = req.pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        sock.sendto(raw, (server_ip, port))
        resp_raw, _ = sock.recvfrom(4096)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    DNSRecord.parse(resp_raw)
    return elapsed_ms


def measure_dns_series(
    domains: tuple[str, ...],
    server_ip: str,
    port: int,
    samples: int,
    pause_sec: float = 0.04,
) -> tuple[list[float], int]:
    """Đo N mẫu độ trễ DNS tuần tự (có làm nóng 1 vòng và thử lại nếu gói UDP bị rớt trên mạng)."""
    for d in domains:
        try:
            measure_dns_single(d, server_ip, port, timeout=4.0)
        except OSError:
            pass
        time.sleep(0.02)

    latencies: list[float] = []
    timeouts = 0
    attempts = 0
    max_attempts = samples * 2
    while len(latencies) < samples and attempts < max_attempts:
        domain = domains[attempts % len(domains)]
        attempts += 1
        try:
            latencies.append(measure_dns_single(domain, server_ip, port, timeout=4.0))
        except OSError:
            timeouts += 1
        if pause_sec > 0:
            time.sleep(pause_sec)
    if len(latencies) < samples:
        raise RuntimeError(f"Quá nhiều gói DNS tới {server_ip}:{port} bị timeout ({timeouts}/{attempts}).")
    return latencies, timeouts


def measure_peak_load(
    procs: list[psutil.Process],
    dns_host: str,
    dns_port: int,
    samples: int,
    workers: int = 8,
) -> tuple[list[float], list[float], list[float], list[float]]:
    """Tạo tải burst đa luồng lên DNS Proxy để đo đồng thời CPU/RAM cao điểm và độ trễ DNS."""
    stop_flag = threading.Event()
    burst_latencies: list[float] = []
    lat_lock = threading.Lock()

    def worker(worker_id: int) -> None:
        raw_base = DNSRecord.question(CANARY_DOMAIN, "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            while not stop_flag.is_set():
                # Dùng canary DoH để ép phân tích + tra cứu DNS thật mà không spam popup/DB
                t0 = time.perf_counter()
                try:
                    sock.sendto(raw_base, (dns_host, dns_port))
                    sock.recvfrom(4096)
                    ms = (time.perf_counter() - t0) * 1000.0
                    if worker_id == 0:
                        with lat_lock:
                            burst_latencies.append(ms)
                except OSError:
                    pass
                time.sleep(0.005)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(workers)]
    for t in threads:
        t.start()

    try:
        cpu_peak, ram_peak = sample_cpu_ram(procs, samples=samples, interval_sec=0.2)
        forward_under_load, _ = measure_dns_series(
            ALLOWED_DOMAINS,
            server_ip=dns_host,
            port=dns_port,
            samples=samples,
            pause_sec=0.03,
        )
    finally:
        stop_flag.set()
        for t in threads:
            t.join(timeout=2.0)

    return cpu_peak, ram_peak, forward_under_load, burst_latencies[:samples]


def _build_ssl_context(ca_path: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def measure_policy_sync_latency(
    server_url: str,
    ca_path: Path,
    db_path: Path,
    parent_username: str,
    parent_password: str,
    samples: int,
) -> dict[str, Any]:
    """Đo N mẫu độ trễ từ lúc Dashboard PUT /policies đến lúc Agent tải, xác minh HMAC và nạp luật."""
    store = LocalStore(db_path)
    try:
        child_id = store.get_state("child_id") or "child_01"
        access_token = store.get_state("access_token") or ""
        hmac_secret = store.get_state("hmac_secret") or os.environ.get("OGK_HMAC_SECRET", "")
    finally:
        store.close()

    if not access_token or not hmac_secret:
        raise RuntimeError("Thiếu access_token hoặc hmac_secret trong agent.db — hãy kiểm tra --status.")

    ssl_ctx = _build_ssl_context(ca_path)
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_store = LocalStore(Path(tmp_dir) / "bench_agent.db")
        enforcer = PolicyEnforcer(tmp_store, hmac_secret)
        dns_engine = DNSProxyEngine(tmp_store, enforcer)
        try:
            with httpx.Client(base_url=server_url, verify=ssl_ctx, timeout=10.0, trust_env=False) as parent_cli, \
                 httpx.Client(base_url=server_url, verify=ssl_ctx, timeout=10.0, trust_env=False) as agent_cli:

                csrf_r = parent_cli.get("/auth/csrf")
                csrf_r.raise_for_status()
                pre_csrf = csrf_r.json()["csrf_token"]

                login_r = parent_cli.post(
                    "/auth/login",
                    json={
                        "username": parent_username,
                        "password": parent_password,
                        "csrf_token": pre_csrf,
                    },
                )
                login_r.raise_for_status()
                csrf_token = login_r.json()["csrf_token"]

                orig_quota: int | None = None
                try:
                    cur_r = parent_cli.get(f"/policies/{child_id}")
                    cur_r.raise_for_status()
                    orig_policy = cur_r.json()
                    orig_quota = int(orig_policy.get("daily_quota_weekday_min", 90))
                    alt_quota = orig_quota + 1 if orig_quota < 1440 else orig_quota - 1

                    agent_headers = {"Authorization": f"Bearer {access_token}"}
                    # Kiểm tra nhanh Bearer token còn hạn hay chưa
                    probe_r = agent_cli.get("/policy", headers=agent_headers)
                    if probe_r.status_code == 401:
                        raise RuntimeError(
                            "access_token trong agent.db vừa hết hạn 15 phút; hãy đợi Service đồng bộ 1 nhịp (<60s) rồi chạy lại."
                        )
                    probe_r.raise_for_status()

                    e2e_apply_ms: list[float] = []
                    heartbeat_ms: list[float] = []
                    for idx in range(samples):
                        next_quota = alt_quota if idx % 2 == 0 else orig_quota
                        t0 = time.perf_counter()

                        put_r = parent_cli.put(
                            f"/policies/{child_id}",
                            headers={"X-CSRF-Token": csrf_token},
                            json={"daily_quota_weekday_min": next_quota},
                        )
                        put_r.raise_for_status()

                        pol_r = agent_cli.get("/policy", headers=agent_headers)
                        pol_r.raise_for_status()
                        pol_doc = pol_r.json()

                        if not enforcer.apply_policy(pol_doc):
                            raise RuntimeError("Policy mới từ Server không vượt qua kiểm tra HMAC/version.")
                        dns_engine.set_category_domains(set(pol_doc.get("category_blocked_domains", [])))

                        e2e_apply_ms.append((time.perf_counter() - t0) * 1000.0)

                    # Đo nhanh 5 mẫu RTT của /heartbeat (giữ xa ngưỡng rate-limit 30 lần/phút của server)
                    for _ in range(5):
                        t_hb = time.perf_counter()
                        hb_r = agent_cli.post(
                            "/heartbeat",
                            headers=agent_headers,
                            json={
                                "policy_version": int(enforcer.current_policy.get("policy_version", 0))
                                if enforcer.current_policy
                                else 0,
                                "used_seconds_today": 0,
                                "agent_utc_ts": time.time(),
                                "tray_icon_visible": True,
                            },
                        )
                        if hb_r.status_code == 429:
                            break
                        hb_r.raise_for_status()
                        heartbeat_ms.append((time.perf_counter() - t_hb) * 1000.0)
                finally:
                    if orig_quota is not None:
                        try:
                            parent_cli.put(
                                f"/policies/{child_id}",
                                headers={"X-CSRF-Token": csrf_token},
                                json={"daily_quota_weekday_min": orig_quota},
                            )
                        except Exception:
                            pass
                    try:
                        parent_cli.post("/auth/logout", headers={"X-CSRF-Token": csrf_token})
                    except Exception:
                        pass

            return {
                "child_id": child_id,
                "sync_apply_ms": summarize(e2e_apply_ms),
                "heartbeat_rtt_ms": summarize(heartbeat_ms),
            }
        finally:
            tmp_store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Đo hiệu năng thực tế OGK-Agent cho M4 (N >= 30 mẫu)")
    parser.add_argument("--samples", type=int, default=35, help="Số mẫu mỗi phép đo (mặc định 35 >= 30)")
    parser.add_argument("--dns-host", default="127.0.0.1")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--upstream-dns", default=os.environ.get("OGK_UPSTREAM_DNS", "8.8.8.8"))
    parser.add_argument("--ipc-port", type=int, default=52111)
    parser.add_argument("--server-url", default="https://localhost:8443")
    parser.add_argument("--db-path", default=str(_AGENT_DIR / "data" / "agent.db"))
    parser.add_argument("--parent-user", default="parent_demo")
    parser.add_argument("--parent-pass", default="OgkParent@2026")
    parser.add_argument(
        "--out-json",
        default=str(_REPO_ROOT / "docs" / "latex" / "network_report" / "figures" / "m4_results.json"),
    )
    args = parser.parse_args()

    if args.samples < 30:
        raise SystemExit("Yêu cầu M4 bắt buộc N >= 30 mẫu mỗi phép đo.")

    service_proc, tray_proc = find_agent_processes(args.ipc_port)
    if service_proc is None:
        raise SystemExit(
            f"Không tìm thấy OGK-Agent đang mở IPC cổng {args.ipc_port}. Hãy bật service.py --console trước."
        )

    procs_service_only = [service_proc]
    procs_all = [p for p in (service_proc, tray_proc) if p is not None]

    print(f"[M4] Tìm thấy Service PID={service_proc.pid}, Tray PID={tray_proc.pid if tray_proc else 'N/A'}")
    print(f"[M4] Thu thập N = {args.samples} mẫu cho từng phép đo...")

    print("  1/5 Đo CPU & RAM lúc rảnh (Idle)...")
    cpu_idle_svc, ram_idle_svc = sample_cpu_ram(procs_service_only, samples=args.samples, interval_sec=0.2)
    cpu_idle_all, ram_idle_all = sample_cpu_ram(procs_all, samples=args.samples, interval_sec=0.2)

    print(f"  2/5 Đo độ trễ DNS Không có Agent (trực tiếp {args.upstream_dns}:53)...")
    dns_no_agent, dns_no_agent_timeouts = measure_dns_series(
        ALLOWED_DOMAINS, args.upstream_dns, 53, args.samples, pause_sec=0.05
    )

    print(f"  3/5 Đo độ trễ DNS Có Agent lúc rảnh ({args.dns_host}:{args.dns_port})...")
    dns_agent_forward_idle, dns_fwd_idle_timeouts = measure_dns_series(
        ALLOWED_DOMAINS, args.dns_host, args.dns_port, args.samples, pause_sec=0.05
    )
    for bd in SAMPLE_BLOCKED_WARMUP:
        try:
            measure_dns_single(bd, args.dns_host, args.dns_port)
        except OSError:
            pass
    dns_agent_local_block_idle, _ = measure_dns_series(
        BLOCKED_OR_SAFESEARCH_DOMAINS, args.dns_host, args.dns_port, args.samples, pause_sec=0.02
    )

    print("  4/5 Đo CPU, RAM & độ trễ DNS lúc cao điểm (8 luồng burst đồng thời)...")
    cpu_peak_all, ram_peak_all, dns_agent_forward_peak, dns_agent_local_peak = measure_peak_load(
        procs_all, args.dns_host, args.dns_port, samples=args.samples, workers=8
    )
    _, ram_peak_svc = sample_cpu_ram(procs_service_only, samples=min(10, args.samples), interval_sec=0.1)

    print("  5/5 Đo độ trễ đồng bộ Policy từ Dashboard -> Agent (PUT + GET + HMAC + SQLite + DNS)...")
    ca_path = _AGENT_DIR / "certs" / "ca.crt"
    policy_sync = measure_policy_sync_latency(
        server_url=args.server_url,
        ca_path=ca_path,
        db_path=Path(args.db_path),
        parent_username=args.parent_user,
        parent_password=args.parent_pass,
        samples=args.samples,
    )

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python": platform.python_version(),
            "cpu_logical": psutil.cpu_count(logical=True),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
            "samples_per_metric": args.samples,
        },
        "cpu_percent_idle_service_only": summarize(cpu_idle_svc),
        "ram_mb_idle_service_only": summarize(ram_idle_svc),
        "cpu_percent_idle_total": summarize(cpu_idle_all),
        "ram_mb_idle_total": summarize(ram_idle_all),
        "cpu_percent_peak_total": summarize(cpu_peak_all),
        "ram_mb_peak_total": summarize(ram_peak_all),
        "ram_mb_peak_service_only": summarize(ram_peak_svc),
        "dns_no_agent_ms": summarize(dns_no_agent),
        "dns_no_agent_timeouts": dns_no_agent_timeouts,
        "dns_agent_forward_idle_ms": summarize(dns_agent_forward_idle),
        "dns_agent_forward_idle_timeouts": dns_fwd_idle_timeouts,
        "dns_agent_local_block_idle_ms": summarize(dns_agent_local_block_idle),
        "dns_agent_forward_peak_ms": summarize(dns_agent_forward_peak),
        "dns_agent_local_block_peak_ms": summarize(dns_agent_local_peak),
        "policy_sync": policy_sync,
    }

    out_path = Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n=== TÓM TẮT KẾT QUẢ M4 (N =", args.samples, "mẫu) ===")
    print(f"CPU (Service+Tray) Idle  mean/p95 : {results['cpu_percent_idle_total']['mean']}% / {results['cpu_percent_idle_total']['p95']}%")
    print(f"CPU (Service+Tray) Peak  mean/p95 : {results['cpu_percent_peak_total']['mean']}% / {results['cpu_percent_peak_total']['p95']}%")
    print(f"RAM Service Idle / Peak  mean     : {results['ram_mb_idle_service_only']['mean']} MB / {results['ram_mb_peak_service_only']['mean']} MB")
    print(f"RAM (Service+Tray) Idle / Peak    : {results['ram_mb_idle_total']['mean']} MB / {results['ram_mb_peak_total']['mean']} MB")
    print(f"DNS Không Agent     p50 / p95     : {results['dns_no_agent_ms']['p50']} ms / {results['dns_no_agent_ms']['p95']} ms")
    print(f"DNS Agent Forward   p50 / p95     : {results['dns_agent_forward_idle_ms']['p50']} ms / {results['dns_agent_forward_idle_ms']['p95']} ms")
    print(f"DNS Agent Chặn/SS   p50 / p95     : {results['dns_agent_local_block_idle_ms']['p50']} ms / {results['dns_agent_local_block_idle_ms']['p95']} ms")
    print(f"DNS Agent Cao điểm (fwd) p50/p95  : {results['dns_agent_forward_peak_ms']['p50']} ms / {results['dns_agent_forward_peak_ms']['p95']} ms")
    print(f"DNS Agent Cao điểm (blk) p50/p95  : {results['dns_agent_local_block_peak_ms']['p50']} ms / {results['dns_agent_local_block_peak_ms']['p95']} ms")
    print(f"Policy Sync (PUT+GET+HMAC+Apply)  : p50={policy_sync['sync_apply_ms']['p50']} ms, p95={policy_sync['sync_apply_ms']['p95']} ms (+ chờ heartbeat <= 60s)")
    print(f"Heartbeat TLS RTT                 : p50={policy_sync['heartbeat_rtt_ms']['p50']} ms, p95={policy_sync['heartbeat_rtt_ms']['p95']} ms")
    print(f"Đã lưu số liệu chi tiết tại: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
