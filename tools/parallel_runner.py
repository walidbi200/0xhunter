#!/usr/bin/env python3
"""
parallel_runner.py — Parallel task execution using the OpenMultiAgent pattern.

Implements TaskQueue with dependency graph + AgentPool with Semaphore,
entirely in Python stdlib (threading + concurrent.futures).

The bug bounty hunt decomposes into independent and dependent tasks:

  Independent (run in parallel):
    subfinder, httpx, nmap, waybackurls, gau, JS download

  Dependent (wait for recon):
    nuclei (needs live hosts), sqlmap (needs params), JS analysis (needs JS files)

  Sequential (wait for everything):
    brain analysis, report generation

Usage:
    from parallel_runner import ParallelHunt
    ph = ParallelHunt(domain="eurid.eu", max_workers=3, rate_limit=5)
    results = ph.run()
"""

from __future__ import annotations

import os
import re
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed, Future
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Any

try:
    import sys
    _REPO_ROOT = Path(__file__).resolve().parent.parent
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    from memory.audit_log import RateLimiter
except Exception:
    RateLimiter = None

# Shared output lock (prevents garbled terminal output)
_PRINT_LOCK = threading.Lock()

def _log(msg: str) -> None:
    with _PRINT_LOCK:
        print(msg, flush=True)


@dataclass
class Task:
    """A single hunt task with optional dependencies."""
    name:         str
    fn:           Callable[[], Any]
    depends_on:   list[str] = field(default_factory=list)   # task names that must finish first
    timeout_sec:  int = 300
    result:       Any = None
    error:        str = ""
    done:         bool = False
    skipped:      bool = False
    succeeded:    bool = False


class TaskQueue:
    """
    Dependency-aware task queue.
    Tasks with no unfinished dependencies are immediately runnable.
    Mirrors the TaskQueue in the OpenMultiAgent diagram.
    """

    def __init__(self, tasks: list[Task]):
        self._tasks   = {t.name: t for t in tasks}
        self._lock    = threading.Lock()
        self._done_ev = threading.Event()

    def get_runnable(self) -> list[Task]:
        """Return tasks that are ready to run (deps satisfied, not yet done)."""
        with self._lock:
            return [
                t for t in self._tasks.values()
                if not t.done and not t.skipped
                   and all(
                       self._tasks[dep].succeeded
                       for dep in t.depends_on
                       if dep in self._tasks
                   )
            ]

    def mark_done(self, name: str, result: Any = None,
                  error: str = "", succeeded: bool = False) -> None:
        with self._lock:
            t = self._tasks.get(name)
            if t:
                t.done      = True
                t.result    = result
                t.error     = error
                t.succeeded = succeeded

    def cascade_failure(self, failed_name: str) -> None:
        """
        If a task fails, skip all tasks that depend on it (cascade failure).
        Mirrors 'cascade failure' in the TaskQueue node of the diagram.
        """
        with self._lock:
            stack = [failed_name]
            seen = set()
            while stack:
                dep_name = stack.pop()
                if dep_name in seen:
                    continue
                seen.add(dep_name)
                for t in self._tasks.values():
                    if dep_name in t.depends_on and not t.done and not t.skipped:
                        t.skipped = True
                        _log(f"\033[33m[TaskQueue] Skipping '{t.name}' — dependency '{dep_name}' failed\033[0m")
                        stack.append(t.name)

    def all_done(self) -> bool:
        with self._lock:
            return all(t.done or t.skipped for t in self._tasks.values())

    def summary(self) -> dict:
        with self._lock:
            return {
                name: (
                    "succeeded" if t.succeeded else
                    "failed" if t.done and not t.succeeded else
                    "skipped" if t.skipped else
                    "pending"
                )
                for name, t in self._tasks.items()
            }

    def details(self) -> dict:
        with self._lock:
            return {
                name: {
                    "status": (
                        "succeeded" if t.succeeded else
                        "failed" if t.done and not t.succeeded else
                        "skipped" if t.skipped else
                        "pending"
                    ),
                    "error": t.error,
                    "result": t.result,
                }
                for name, t in self._tasks.items()
            }


class AgentPool:
    """
    Thread pool with Semaphore for concurrency control.
    Mirrors AgentPool in the OpenMultiAgent diagram.
    """

    def __init__(self, max_workers: int = 3):
        self._semaphore = threading.Semaphore(max_workers)
        self._executor  = ThreadPoolExecutor(max_workers=max_workers,
                                             thread_name_prefix="hunter")

    def submit(self, task: Task, queue: TaskQueue) -> Future:
        """Submit a task to the pool. Returns a Future."""

        def _run():
            with self._semaphore:
                _log(f"\033[36m[AgentPool] → {task.name} starting\033[0m")
                t0 = time.monotonic()
                try:
                    result = task.fn()
                    elapsed = round(time.monotonic() - t0, 1)
                    succeeded = bool(result)
                    status = "✓" if succeeded else "⚠"
                    color = "32" if succeeded else "33"
                    _log(f"\033[{color}m[AgentPool] {status} {task.name} "
                         f"done in {elapsed}s (succeeded={succeeded})\033[0m")
                    queue.mark_done(task.name, result=result, succeeded=succeeded)
                    if not succeeded:
                        queue.cascade_failure(task.name)
                    return result
                except Exception as exc:
                    elapsed = round(time.monotonic() - t0, 1)
                    _log(f"\033[31m[AgentPool] ✗ {task.name} FAILED in {elapsed}s: {exc}\033[0m")
                    queue.mark_done(task.name, error=str(exc), succeeded=False)
                    queue.cascade_failure(task.name)
                    return None

        return self._executor.submit(_run)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True)


class ParallelHunt:
    """
    Orchestrates a parallel bug bounty hunt using TaskQueue + AgentPool.

    Phase 1 (parallel): subfinder, httpx, nmap, JS download, waybackurls
    Phase 2 (parallel, after recon): nuclei, JS analysis, secret hunt
    Phase 3 (sequential): brain analysis, report

    Rate limit is enforced at the task level via a shared token bucket.
    """

    def __init__(
        self,
        domain: str,
        max_workers: int = 3,
        rate_limit_per_sec: int = 5,
        recon_dir: str = "",
        cookies: str = "",
        target_profile: dict[str, Any] | None = None,
    ):
        self.domain     = domain
        self.max_workers = max_workers
        self.rate_limit  = rate_limit_per_sec
        self.cookies     = cookies
        self.target_profile = target_profile or self._infer_target_profile()
        self._rate_limiter = RateLimiter(recon_rps=rate_limit_per_sec, test_rps=1.0) if RateLimiter else None

        repo_root = Path(__file__).resolve().parent.parent
        self.recon_dir = Path(recon_dir) if recon_dir else \
                         repo_root / "recon" / domain
        self.recon_dir.mkdir(parents=True, exist_ok=True)

        # Shared results dict (the SharedMemory in the diagram)
        self._shared: dict[str, Any] = {}
        self._lock = threading.Lock()

    def _infer_target_profile(self) -> dict[str, Any]:
        labels = self.domain.split(".")
        first = labels[0].lower() if labels else self.domain.lower()
        authenticated = bool(self.cookies)
        storefront = self.domain.endswith(".myshopify.com")
        api_first = any(token in first for token in ("api", "graphql", "gateway"))
        single_host = authenticated or storefront or len(labels) > 2
        mode = (
            "authenticated-single-host" if authenticated and single_host else
            "authenticated" if authenticated else
            "api-first" if api_first else
            "single-host" if single_host else
            "public-multi-host"
        )
        return {
            "mode": mode,
            "authenticated": authenticated,
            "single_host": single_host,
            "api_first": api_first,
            "storefront": storefront,
        }

    def _write(self, key: str, value: Any) -> None:
        with self._lock:
            self._shared[key] = value

    def _read(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._shared.get(key, default)

    def _run_cmd(self, cmd: list[str], output_file: str, timeout: int = 120) -> bool:
        """Run a shell command, write output to file. Returns True on success."""
        out_path = self.recon_dir / output_file
        try:
            if self._rate_limiter:
                self._rate_limiter.wait(self.domain, is_recon=True)
            with open(out_path, "w") as f:
                result = subprocess.run(
                    cmd, stdout=f, stderr=subprocess.DEVNULL,
                    timeout=timeout, check=False,
                )
            lines = sum(1 for _ in open(out_path) if _.strip())
            self._write(output_file, lines)
            return lines > 0
        except subprocess.TimeoutExpired:
            lines = 0
            if out_path.exists():
                try:
                    lines = sum(1 for _ in open(out_path) if _.strip())
                except Exception:
                    lines = 0
            self._write(output_file, lines)
            if lines > 0:
                _log(
                    f"\033[33m[ParallelHunt] {cmd[0]} timed out after {timeout}s "
                    f"but produced {lines} lines; treating as partial success\033[0m"
                )
                return True
            _log(f"\033[33m[ParallelHunt] {cmd[0]} timed out after {timeout}s\033[0m")
            return False
        except FileNotFoundError:
            _log(f"\033[33m[ParallelHunt] Tool not found: {cmd[0]} — install it first\033[0m")
            return False

    def _extra_http_headers(self) -> list[str]:
        args: list[str] = []
        if self.cookies:
            args += ["-H", f"Cookie: {self.cookies}"]
        h1_handle = os.environ.get("H1_RESEARCH_HANDLE", "").strip()
        if h1_handle:
            args += ["-H", f"X-HackerOne-Research: {h1_handle}"]
        return args

    def _python_probe_targets(self, targets: list[str], output_file: str) -> bool:
        """Fallback liveness probing when httpx is not installed."""
        out_path = self.recon_dir / output_file
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        lines: list[str] = []

        for host in targets:
            if self._rate_limiter:
                self._rate_limiter.wait(host, is_recon=True)
            for scheme in ("https", "http"):
                url = host if "://" in host else f"{scheme}://{host}"
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                try:
                    with opener.open(req, timeout=8) as resp:
                        status = getattr(resp, "status", 200)
                        body = resp.read(1024).decode(errors="replace")
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    body = exc.read(1024).decode(errors="replace")
                except Exception:
                    continue

                title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
                line = f"{url} [{status}]"
                if title:
                    line += f" [{title}]"
                lines.append(line)
                break

        out_path.write_text("\n".join(lines) + ("\n" if lines else ""))
        self._write(output_file, len(lines))
        return len(lines) > 0

    def _python_seed_urls(self) -> bool:
        """Fallback URL seeding when waybackurls is unavailable."""
        out_path = self.recon_dir / "wayback_urls.txt"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        seeds = [f"https://{self.domain}", f"https://www.{self.domain}"]
        found: list[str] = []

        for url in seeds:
            try:
                if self._rate_limiter:
                    self._rate_limiter.wait(self.domain, is_recon=True)
                with opener.open(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=8) as resp:
                    body = resp.read(65536).decode(errors="replace")
            except Exception:
                continue

            for match in re.findall(r'''(?:href|src)=["']([^"']+)["']''', body, re.IGNORECASE):
                absolute = urllib.parse.urljoin(url, match.strip())
                if absolute.startswith(("http://", "https://")) and self.domain in absolute:
                    found.append(absolute)

        unique = list(dict.fromkeys(found))
        out_path.write_text("\n".join(unique) + ("\n" if unique else ""))
        self._write("wayback_urls.txt", len(unique))
        return len(unique) > 0

    # ── Phase 1 tasks (parallel, no deps) ─────────────────────────────────────

    def _task_subfinder(self) -> bool:
        return self._run_cmd(
            ["subfinder", "-d", self.domain, "-silent", "-o",
             str(self.recon_dir / "subdomains.txt")],
            "subdomains.txt", timeout=120,
        )

    def _task_httpx(self) -> bool:
        subs_file = self.recon_dir / "subdomains.txt"
        live_out  = str(self.recon_dir / "live_hosts.txt")

        # Probe discovered hosts, but always include the original target too.
        targets = []
        if subs_file.exists():
            for line in subs_file.read_text(errors="replace").splitlines():
                host = line.strip()
                if host:
                    targets.append(host)
        if self.domain not in targets:
            targets.append(self.domain)
        targets = list(dict.fromkeys(targets))

        if targets:
            probe_file = self.recon_dir / "httpx_targets.txt"
            probe_file.write_text("\n".join(targets) + "\n")
            if shutil.which("httpx") is None:
                self._write("httpx_probe_mode", "python-fallback")
                self._write("httpx_targets", len(targets))
                _log("[ParallelHunt] httpx missing — using Python liveness probe fallback")
                return self._python_probe_targets(targets, "live_hosts.txt")

            self._write("httpx_probe_mode", "authenticated" if self.cookies else "default")
            self._write("httpx_targets", len(targets))
            return self._run_cmd(
                ["httpx", "-l", str(probe_file), "-silent", "-status-code",
                 "-title", "-tech-detect", "-rate-limit", str(self.rate_limit),
                 *self._extra_http_headers(),
                 "-o", live_out],
                "live_hosts.txt", timeout=180,
            )
        return False

    def _task_nmap(self) -> bool:
        return self._run_cmd(
            [
                "nmap",
                "-T4",              # aggressive timing (faster)
                "--open",
                "-p", "80,443,8080,8443,3000,8000,9200,6379,5000,4443",
                "--max-retries", "1",
                "--host-timeout", "30s",   # 30s per host max
                self.domain,
                "-oN", str(self.recon_dir / "nmap.txt"),
            ],
            "nmap.txt",
            timeout=45,    # 45s total timeout, not 120s
        )

    def _task_waybackurls(self) -> bool:
        if shutil.which("waybackurls") is None:
            _log("[ParallelHunt] waybackurls missing — using homepage URL seeding fallback")
            return self._python_seed_urls()
        return self._run_cmd(
            ["waybackurls", self.domain],
            "wayback_urls.txt", timeout=90,
        )

    # ── Phase 2 tasks (parallel, depend on Phase 1) ────────────────────────────

    def _task_nuclei(self) -> bool:
        hosts_file = self.recon_dir / "live_hosts.txt"
        nuclei_out = str(self.recon_dir / "nuclei_results.txt")
        hosts_content = hosts_file.read_text(errors="replace").strip() if hosts_file.exists() else ""

        if hosts_content:
            target_args = ["-l", str(hosts_file)]
        else:
            # No live hosts file — run against domain directly
            _log(f"[ParallelHunt] No live_hosts.txt — running nuclei on {self.domain} directly")
            target_args = ["-u", f"https://{self.domain}"]

        self._run_cmd(
            ["nuclei"] + target_args + [
                "-severity", "critical,high,medium",
                "-rate-limit", str(self.rate_limit), "-concurrency", "5",
                "-no-color",
                *self._extra_http_headers(),
                "-o", nuclei_out,
            ],
            "nuclei_results.txt", timeout=600,
        )

        nuclei_path = Path(nuclei_out)
        if nuclei_path.exists():
            lines = [l for l in nuclei_path.read_text().splitlines()
                     if l.strip() and '[WRN]' not in l and '[INF]' not in l]
            nuclei_path.write_text('\n'.join(lines))
            self._write("nuclei_results.txt", len(lines))
            return len(lines) > 0
        return False

    def _task_js_analysis(self) -> bool:
        urls = self.recon_dir / "wayback_urls.txt"
        if not urls.exists():
            return False
        js_dir = self.recon_dir / "js"
        js_dir.mkdir(exist_ok=True)
        # Extract JS file URLs
        js_urls = [
            l.strip() for l in open(urls)
            if l.strip().endswith(".js") and self.domain in l
        ][:50]  # cap at 50 JS files
        self._write("js_url_count", len(js_urls))
        js_url_file = self.recon_dir / "js_urls.txt"
        js_url_file.write_text("\n".join(js_urls))
        return len(js_urls) > 0

    def _task_secret_hunt(self) -> bool:
        js_file = self.recon_dir / "js_urls.txt"
        if not js_file.exists():
            return False
        return self._run_cmd(
            ["trufflehog", "filesystem", str(self.recon_dir),
             "--only-verified", "--json"],
            "secrets.txt", timeout=120,
        )

    def build_task_graph(self) -> list[Task]:
        """
        Build the dependency graph for a full hunt.
        Independent tasks run in parallel; dependent tasks wait.
        """
        httpx_deps = [] if (
            self.target_profile.get("single_host")
            or self.target_profile.get("authenticated")
            or self.target_profile.get("api_first")
        ) else ["subfinder"]

        return [
            # Phase 1 — parallel, no deps
            Task("subfinder",    self._task_subfinder,    depends_on=[]),
            Task("nmap",         self._task_nmap,         depends_on=[]),
            Task("waybackurls",  self._task_waybackurls,  depends_on=[]),

            # Phase 1b — target-aware dependency
            Task("httpx",        self._task_httpx,        depends_on=httpx_deps),

            # Phase 2 — parallel, depend on Phase 1
            Task("nuclei",       self._task_nuclei,       depends_on=["httpx"]),
            Task("js_analysis",  self._task_js_analysis,  depends_on=["waybackurls"]),
            Task("secret_hunt",  self._task_secret_hunt,  depends_on=["js_analysis"]),
        ]

    def run(self, quick: bool = False) -> dict[str, Any]:
        """
        Run all tasks respecting the dependency graph.
        Returns shared memory dict with all results.
        """
        tasks  = self.build_task_graph()
        if quick:
            # Quick mode: only subfinder + httpx + nuclei
            tasks = [t for t in tasks if t.name in
                     ("subfinder", "httpx", "nuclei")]

        queue  = TaskQueue(tasks)
        pool   = AgentPool(max_workers=self.max_workers)
        futures: dict[str, Future] = {}

        _log(f"\033[1m[ParallelHunt] Starting parallel hunt on {self.domain}"
             f" ({len(tasks)} tasks, {self.max_workers} workers)\033[0m")

        submitted = set()
        while not queue.all_done():
            runnable = queue.get_runnable()
            for task in runnable:
                if task.name not in submitted:
                    futures[task.name] = pool.submit(task, queue)
                    submitted.add(task.name)
            time.sleep(0.5)  # poll interval

        pool.shutdown()

        summary = queue.summary()
        details = queue.details()
        _log(f"\033[1m[ParallelHunt] Complete. Summary: {summary}\033[0m")

        return {
            "domain":   self.domain,
            "state": (
                "success" if summary and all(v == "succeeded" for v in summary.values()) else
                "partial" if any(v == "succeeded" for v in summary.values()) else
                "blocked"
            ),
            "summary":  summary,
            "details":  details,
            "target_profile": self.target_profile,
            "recon_dir": str(self.recon_dir),
            **self._shared,
        }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Parallel bug bounty hunt")
    parser.add_argument("--target", required=True)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--rate",    type=int, default=5)
    parser.add_argument("--quick",   action="store_true")
    args = parser.parse_args()

    ph = ParallelHunt(
        domain=args.target,
        max_workers=args.workers,
        rate_limit_per_sec=args.rate,
    )
    result = ph.run(quick=args.quick)
    import json
    print(json.dumps(result, indent=2))
