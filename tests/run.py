#!/usr/bin/env python3
"""Controlled DNS Exercise 2 validation. Never recreates containers or changes DNS configs."""
from __future__ import annotations
import argparse
import sys
from datetime import datetime
from pathlib import Path
from common import Config, preflight
from phase_a import phase_a
from phase_b import phase_b
from phase_c import phase_c


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--lab', type=Path, default=Path.home()/'Desktop/lab')
    ap.add_argument('--shared', type=Path, default=Path('/mnt/hgfs/ex2v2_shared'))
    ap.add_argument('--e2e', type=Path, default=Path('/mnt/hgfs/ex2v2_shared/run_standalone_e2e.sh'))
    ap.add_argument('--profile', choices=('smoke','full','extended'), default='smoke', help='3, 20, or 80 ordinary E2E runs')
    ap.add_argument('--runs', type=int, help='Explicit number of ordinary E2E repetitions')
    ap.add_argument('--phases', default='A,B,C', help='Comma-separated A,B,C; C runs offline tests and packet checks')
    ap.add_argument('--stop-on-failure', action='store_true', help='Stop Phase A at its first unsuccessful run (default keeps testing)')
    ap.add_argument('--with-load', action='store_true', help='Opt-in extra E2E run alongside benign DNS traffic')
    ap.add_argument('--submission', type=Path, help='Optional finished ex2.zip to validate (does not create it)')
    ap.add_argument('--out', type=Path, help='Output directory for combined report')
    args = ap.parse_args()
    count = args.runs if args.runs is not None else {'smoke':3,'full':20,'extended':80}[args.profile]
    if not (1 <= count <= 1000):
        ap.error('--runs must be between 1 and 1000')
    phases = [s.strip().upper() for s in args.phases.split(',')]
    if not phases or any(p not in ('A','B','C') for p in phases):
        ap.error('--phases must be comma-separated A,B,C')
    out = args.out or (args.lab/'evidence'/f"stress-suite-{datetime.now().strftime('%Y%m%d-%H%M%S')}")
    out.mkdir(parents=True, exist_ok=True)
    cfg = Config(args.lab.resolve(), args.shared.resolve(), args.e2e.resolve(), out.resolve(), args.profile, count,
                 not args.stop_on_failure, args.with_load, args.submission.resolve() if args.submission else None)
    print('DNS lab stress suite — source-preserving, existing containers only')
    print('Results directory:', cfg.out)
    print('Phases:', ','.join(phases), '| E2E attempts:', count)
    if not preflight(cfg):
        return 2
    # Tests are deliberately ordered A -> offline unit fixtures -> B live lecture scenarios
    # to avoid a B warmup contaminating A's clean baseline.
    if 'A' in phases:
        phase_a(cfg)
    if 'C' in phases:
        phase_c(cfg)
    if 'B' in phases:
        phase_b(cfg)
    elif 'C' not in phases:
        cfg.record('B1', 'NOT_RUN', 'Offline PRNG/lecture tests', 'Include phase B and C.')
    counts = {x: sum(r.status==x for r in cfg.results) for x in ('PASS','FAIL','WARN','NOT_RUN')}
    print('--- COMPLETE ---')
    print('Results:', counts)
    print('CSV:', cfg.out/'summary.csv')
    print('JSON:', cfg.out/'summary.json')
    # Bundle the aggregate report, not all nested E2E archives (already written by the existing runner).
    try:
        import zipfile
        cfg.shared.mkdir(parents=True, exist_ok=True)
        archive = cfg.shared / (cfg.out.name + '.zip')
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for file in sorted(cfg.out.iterdir()):
                if file.is_file():
                    z.write(file, arcname=cfg.out.name + '/' + file.name)
        print('Aggregate ZIP:', archive)
    except OSError as exc:
        print('WARNING: aggregate ZIP unavailable:', exc)
    return 1 if counts['FAIL'] else 0


if __name__ == '__main__':
    sys.exit(main())
