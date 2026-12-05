"""Phase C: offline fixtures, source/package checks, and passive packet metrics."""
from __future__ import annotations
import json
import re
import shlex
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from common import Config, command, save_command
from pcap_check import overview, read_pcap


def run_c_tests(cfg: Config):
    target = '/tmp/dns_stress_suite/src'
    r = save_command(cfg, 'C_copy_source.log', ['docker', 'cp', str(cfg.lab/'src')+'/.', 'attacker-client:'+target])
    # docker cp needs the directory to exist first; retry only if that predictable precondition occurred.
    if r.returncode:
        mk = save_command(cfg, 'C_mkdir.log', ['docker', 'exec', 'attacker-client', 'mkdir', '-p', target])
        if mk.returncode:
            cfg.record('C.UNITS', 'FAIL', 'Prepare isolated offline fixture directory', mk.stderr)
            return
        r = save_command(cfg, 'C_copy_source.log', ['docker', 'cp', str(cfg.lab/'src')+'/.', 'attacker-client:'+target])
        if r.returncode:
            cfg.record('C.UNITS', 'FAIL', 'Copy modular code into isolated container directory', r.stderr)
            return
    fixtures = Path(__file__).resolve().parent/'fixtures'
    for f in ('test_extended.c', 'test_network.c', 'test_stash.c', 'test_target_client.c', 'test_target_server.c'):
        r = save_command(cfg, 'copy_'+f+'.log', ['docker', 'cp', str(fixtures/f), 'attacker-client:'+target+'/tests/'+f])
        if r.returncode:
            cfg.record('C.UNITS', 'FAIL', 'Copy bundled C fixtures', r.stderr)
            return

    tests = {
        'wire': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_wire.c ../dns_protocol.c ../prng_analysis.c -o test_wire && ./test_wire',
        'prng': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_prng.c ../dns_protocol.c ../prng_analysis.c -o test_prng && ./test_prng',
        'extended_prng': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_extended.c ../prng_analysis.c -o test_extended && ./test_extended',
        'network': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_network.c ../dns_communications.c ../dns_protocol.c -lnet -lpcap -o test_network && ./test_network',
        'target_client': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_target_client.c ../dns_protocol.c ../dns_communications.c ../prng_analysis.c -lnet -lpcap -o test_target_client && ./test_target_client',
        'target_server': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_target_server.c ../dns_protocol.c -o test_target_server && ./test_target_server',
        'client_stash': 'gcc -Wall -Wextra -Werror -Wconversion -I.. test_stash.c ../dns_protocol.c ../dns_communications.c ../prng_analysis.c -lnet -lpcap -o test_stash && ./test_stash',
        'server_loopback': 'gcc -Wall -Wextra -Werror -Wconversion -I.. -DDNS_PORT=5353 ../attacker_server.c ../dns_protocol.c ../prng_analysis.c -o attacker_server_test && gcc -Wall -Wextra -Werror -Wconversion -I.. test_server.c ../dns_protocol.c ../prng_analysis.c ../dns_communications.c -lnet -lpcap -o test_server && ./test_server',
    }
    outcome = {}
    for name, script in tests.items():
        r = save_command(cfg, 'C_unit_'+name+'.log', ['docker', 'exec', 'attacker-client', 'sh', '-lc', 'cd '+target+'/tests && '+script], timeout=60)
        outcome[name] = r.returncode == 0
        code = {'wire':'C1','prng':'B1.BASE','extended_prng':'B1.EXTENDED','network':'C2.C3','client_stash':'C3.STASH','target_client':'C7.CLIENT','target_server':'C7.SERVER','server_loopback':'C1.SERVER'}[name]
        cfg.record(code, 'PASS' if r.returncode == 0 else 'FAIL', 'C unit: '+name,
                   (r.stdout.strip() or 'compiled/ran with no stdout') if r.returncode == 0 else (r.stderr.strip() or r.stdout.strip())[-320:], cfg.out/('C_unit_'+name+'.log'))
    (cfg.out/'offline_results.json').write_text(json.dumps(outcome, indent=2)+'\n')
    cfg.record('C4', 'PASS' if outcome.get('extended_prng') else 'FAIL', 'Unknown PRNG advances / safe synchronization failure',
               'Uses actual C synchronize(), including out-of-range gap and tracker unchanged on failure.')


def static_checks(cfg: Config):
    src = cfg.lab/'src'
    names = ['attacker_client.c', 'attacker_server.c']
    if not all((src/x).is_file() for x in names):
        cfg.record('C7', 'FAIL', 'Runtime target configuration', 'Missing modular C files')
        return
    text = '\n'.join((src/x).read_text(errors='replace') for x in names)
    # Strip comments before searching for hard-coded target strings (best-effort heuristic only).
    no_comments = re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)
    env_ok = 'getenv("TARGET_ZONE")' in no_comments and 'getenv("TARGET_LABEL")' in no_comments
    hardcoded = 'login.bank.cybercourse.example.com' in no_comments
    checks = {}
    results = cfg.out/'offline_results.json'
    if results.exists():
        checks = json.loads(results.read_text())
    dynamic_ok = checks.get('target_client') is True and checks.get('target_server') is True
    cfg.record('C7', 'PASS' if env_ok and not hardcoded and dynamic_ok else 'FAIL', 'Alternate runtime target labels: client/server unit tests + static check',
               f'getenv both={env_ok}; fixed example target literal={hardcoded}; alternate-label unit tests passed={dynamic_ok}. Full alternate DNS-zone network test requires a separate prepared environment.')


def package_check(cfg: Config):
    if not cfg.submission:
        cfg.record('C8', 'NOT_RUN', 'Flat five-file submission ZIP validation', 'Supply --submission /path/to/ex2.zip after writing the three required text files.')
        return
    if not cfg.submission.is_file():
        cfg.record('C8', 'FAIL', 'Submission ZIP exists', str(cfg.submission))
        return
    required = {'attacker_client.c','attacker_server.c','explanation.txt','readme.txt','llm_report.txt'}
    try:
        with zipfile.ZipFile(cfg.submission) as z:
            actual = set(z.namelist())
            mismatch = actual.symmetric_difference(required)
            nonempty = all(len(z.read(x).strip()) > 0 for x in required if x.endswith('.txt') and x in actual)
            source_match = True
            for name in ('attacker_client.c','attacker_server.c'):
                p = cfg.lab/'submission_build'/name
                if not p.is_file() or name not in actual or p.read_bytes() != z.read(name):
                    source_match = False
            ids = z.read('readme.txt').decode(errors='replace').strip() if 'readme.txt' in actual else ''
            ids_ok = bool(re.fullmatch(r'\d{9}(,\d{9})?', ids))
            ok = not mismatch and nonempty and source_match and ids_ok
            cfg.record('C8', 'PASS' if ok else 'FAIL', 'Exactly five required submission files, with content and current C bytes',
                       f'file mismatch={sorted(mismatch)}; text nonempty={nonempty}; ID format valid={ids_ok}; C files match latest generated={source_match}', cfg.submission)
    except (OSError, zipfile.BadZipFile) as exc:
        cfg.record('C8', 'FAIL', 'Readable submission ZIP', str(exc))


def passive_metrics(cfg: Config):
    if not cfg.last_success:
        cfg.record('C5', 'NOT_RUN', 'Nonzero, valid UDP checksum of constructed DNS response', 'Requires an E2E capture in this suite run.')
        cfg.record('C6', 'NOT_RUN', 'Attacker-server packet efficiency', 'Requires a timed E2E capture.')
        return
    ev = cfg.last_success
    try:
        pkts = read_pcap(ev/'traffic.pcap')
        name = (ev/'target.txt').read_text().strip()
        summary = overview(pkts, name)
        cfg.record('C5', 'PASS' if summary['spoofed_udp_checksums_valid'] else 'FAIL', 'Nonzero and verified UDP checksums of constructed DNS responses',
                   f"constructed={summary['spoofed_packets']}; all valid={summary['spoofed_udp_checksums_valid']}", ev/'traffic.pcap')
        timing = (ev/'timing.txt').read_text()
        start = re.search(r'^Attack start UTC:\s*(\S+)', timing, re.M)
        end = re.search(r'^Attack end UTC:\s*(\S+)', timing, re.M)
        if not start or not end:
            cfg.record('C6', 'NOT_RUN', 'Attacker-server DNS response count during client execution', 'Missing timing markers')
            return
        def stamp(s: str) -> float:
            return datetime.fromisoformat(s.replace('Z','+00:00')).timestamp()
        lo, hi = stamp(start.group(1)), stamp(end.group(1))
        sent = [p for p in pkts if p.ip_src == '192.168.1.201' and p.response and lo <= p.ts <= hi]
        n = len(sent)
        cfg.record('C6', 'PASS' if n <= 2 else 'WARN', 'Attacker-server response count during attack only',
                   f'{n} authoritative responses in attack window; lecture optimum is 2. Final victim verification is excluded.', ev/'traffic.pcap')
    except Exception as exc:
        cfg.record('C5', 'WARN', 'UDP checksum analysis unavailable', str(exc))
        cfg.record('C6', 'WARN', 'Server packet-count analysis unavailable', str(exc))


def phase_c(cfg: Config):
    run_c_tests(cfg)
    static_checks(cfg)
    passive_metrics(cfg)
    package_check(cfg)
    cfg.record('A4', 'PASS' if any(r.code.startswith('A1.') and r.status=='PASS' for r in cfg.results) else 'NOT_RUN',
               'Silent executable, zero exit, <=30 seconds', 'Enforced by E2E runner per run, which separately records time/output/exit code.')
    cfg.record('A5', 'PASS' if any(r.code.startswith('A1.') and r.status=='PASS' for r in cfg.results) else 'NOT_RUN',
               'Independent grader-flag compilation', 'Required by existing E2E runner; both sources compiled with -Wall -Wextra -Werror -Wconversion.')
