"""Common orchestration and reporting for a controlled, six-container course lab."""
from __future__ import annotations
import csv
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

@dataclass
class Result:
    code: str
    status: str
    description: str
    details: str = ""
    evidence: str = ""

@dataclass
class Config:
    lab: Path
    shared: Path
    e2e: Path
    out: Path
    profile: str
    count: int
    continue_on_failure: bool
    with_load: bool
    submission: Path | None = None
    last_success: Path | None = None
    latest_evidence: Path | None = None
    runs: list[Path] = field(default_factory=list)
    results: list[Result] = field(default_factory=list)

    def record(self, code: str, status: str, description: str, details: str = "", evidence: Path | str = "") -> Result:
        r = Result(code, status, description, details, str(evidence))
        self.results.append(r)
        print(f"[{status:8}] {code}: {description}" + (f" — {details[:180]}" if details else ""), flush=True)
        self.report()
        return r

    def report(self):
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / "summary.json").write_text(json.dumps({
            "created_at": datetime.now(timezone.utc).isoformat(),
            "profile": self.profile,
            "lab": str(self.lab),
            "results": [asdict(x) for x in self.results],
        }, indent=2) + "\n")
        with (self.out / "summary.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["code", "status", "description", "details", "evidence"])
            for x in self.results:
                w.writerow([x.code, x.status, x.description, x.details, x.evidence])


def command(argv: list[str], cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(argv, 124, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), f"TIMEOUT after {timeout}s")
    except OSError as e:
        return subprocess.CompletedProcess(argv, 127, "", str(e))


def save_command(cfg: Config, basename: str, argv: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    r = command(argv, cfg.lab, timeout)
    (cfg.out / basename).write_text(f"$ {' '.join(argv)}\nexit_code={r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def docker(cfg: Config, container: str, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return command(["docker", "exec", container, *args], cfg.lab, timeout)


def cache(cfg: Config) -> str:
    return docker(cfg, "resolver", "cache-table").stdout


def target(cfg: Config) -> str:
    label = docker(cfg, "attacker-client", "printenv", "TARGET_LABEL").stdout.strip()
    zone = docker(cfg, "attacker-client", "printenv", "TARGET_ZONE").stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", label) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", zone):
        raise RuntimeError("Invalid or missing TARGET_LABEL / TARGET_ZONE in attacker-client")
    return f"{label}.{zone}.cybercourse.example.com".lower()


def cache_row(cache_text: str, name: str, record_type: str, contains: str | None = None) -> bool:
    for line in cache_text.splitlines():
        columns = [s.strip() for s in line.split("|")]
        if len(columns) >= 4 and columns[0].rstrip(".").lower() == name.rstrip(".").lower() and columns[1] == record_type:
            if contains is None or contains in columns[3]:
                return True
    return False


def get_evidence_dir(text: str) -> Path | None:
    matches = re.findall(r"^All evidence:\s*(.+)$", text, re.MULTILINE)
    return Path(matches[-1].strip()) if matches else None


def resolve_archive(evidence: Path) -> Path | None:
    return evidence if evidence.exists() else None


def preflight(cfg: Config) -> bool:
    required = ["root-server", "victim-ns", "resolver", "attacker-ns", "attacker-client", "victim-client"]
    if not cfg.e2e.is_file():
        cfg.record("PRE.1", "FAIL", "E2E script exists", f"Missing {cfg.e2e}")
        return False
    if not cfg.lab.joinpath("src").is_dir():
        cfg.record("PRE.2", "FAIL", "Modular source directory exists", f"Missing {cfg.lab / 'src'}")
        return False
    dead = []
    for c in required:
        r = command(["docker", "inspect", "-f", "{{.State.Running}}", c], cfg.lab)
        if r.returncode or r.stdout.strip() != "true":
            dead.append(c)
    if dead:
        cfg.record("PRE.3", "FAIL", "All six course containers are running", ", ".join(dead))
        return False
    cfg.record("PRE.3", "PASS", "All six course containers are running")
    return True
