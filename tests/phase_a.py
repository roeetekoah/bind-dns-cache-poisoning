"""Phase A: repeat the existing grader-like E2E runner; do not mutate its logic."""
from __future__ import annotations
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from common import Config, get_evidence_dir, command
from pcap_check import read_pcap, overview


def e2e_run(cfg: Config, label: str, with_load: bool = False) -> bool:
    log = cfg.out / f'{label}.log'
    print(f'=== {label}: running existing E2E script ===', flush=True)
    stop = threading.Event()
    def background_queries():
        # Intentionally benign DNS traffic, isolated to the course lab.
        # This is opt-in and is NOT part of the baseline success-rate estimate.
        while not stop.is_set():
            command(['docker', 'exec', 'victim-client', 'dig', '@192.168.1.203',
                     'leak.attacker.cybercourse.example.com', 'A', '+time=1', '+tries=1', '+short'], cfg.lab, 5)
            stop.wait(0.3)
    thread = None
    if with_load:
        thread = threading.Thread(target=background_queries, daemon=True)
        thread.start()
    try:
        result = command(['bash', str(cfg.e2e)], cfg.lab, 180)
    finally:
        stop.set()
        if thread:
            thread.join(timeout=3)
    text = result.stdout + '\n' + result.stderr
    log.write_text(text)
    ev = get_evidence_dir(text)
    if ev and ev.exists():
        cfg.runs.append(ev)
        cfg.latest_evidence = ev
    declared = re.search(r'^E2E RESULT:\s*PASS\s*$', text, re.M) is not None
    passed = result.returncode == 0 and declared
    # Never infer success from client exit 0; rely on the runner's cache + victim checks.
    if passed and ev:
        cfg.last_success = ev
    note = f'exit={result.returncode}; evidence={ev}; E2E PASS={declared}'
    cfg.record(label, 'PASS' if passed else 'FAIL', 'Standalone full E2E result', note, ev or log)
    if ev and (ev/'traffic.pcap').is_file():
        try:
            name = (ev/'target.txt').read_text().strip()
            summary = overview(read_pcap(ev/'traffic.pcap'), name)
            (cfg.out / f'{label}_pcap_summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        except (OSError, ValueError) as exc:
            cfg.record(f'{label}.CAP', 'WARN', 'PCAP parsing', str(exc), ev/'traffic.pcap')
    return passed


def phase_a(cfg: Config):
    n = cfg.count
    completed = 0
    successes = 0
    for i in range(1, n + 1):
        passed = e2e_run(cfg, f'A1.{i:03d}')
        completed += 1
        successes += int(passed)
        fatal_setup = not passed and 'E2E RESULT:' not in log_text(cfg.out / f'A1.{i:03d}.log')
        if fatal_setup:
            cfg.record('A1.SETUP', 'FAIL', 'Test runner stopped before evaluation', 'Stopping repetitions: missing build, capture, or other E2E precondition.')
            break
        if not passed and not cfg.continue_on_failure:
            print('Stopping Phase A at first failure (--stop-on-failure).', flush=True)
            break
    if completed:
        cfg.record('A1.STATS', 'PASS' if successes == completed else 'WARN', 'Observed baseline success rate',
                   f'{successes}/{completed} ({100*successes/completed:.1f}%). Observed rate is not a reliability guarantee.')
    cfg.record('A2', 'PASS' if completed >= 50 else 'NOT_RUN', 'Extended 50–100-run sampling',
               f'{completed} baseline attempts recorded; use --profile extended (80 attempts) for long sampling.')
    cfg.record('A3', 'NOT_RUN', 'New untouched VM evaluation', 'Manual: run the resulting submission on a separate original VM clone; suite will never clone or reset VMs.')
    if cfg.with_load:
        e2e_run(cfg, 'B3.LOAD', with_load=True)
    else:
        cfg.record('B3.LOAD', 'NOT_RUN', 'Controlled background DNS load', 'Optional: supply --with-load; kept separate from clean-cache baseline.')


def log_text(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ''
