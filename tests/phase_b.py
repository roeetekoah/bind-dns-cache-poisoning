"""Phase B: class-specific lecture checks, with honest separate outcomes."""
from __future__ import annotations
import json
from pathlib import Path
from common import Config, cache, cache_row, command, docker, target
from pcap_check import read_pcap, overview


def phase_b(cfg: Config):
    try:
        name = target(cfg)
    except RuntimeError as exc:
        cfg.record('B.ENV', 'FAIL', 'Runtime target configuration', str(exc))
        return
    # B1 and B3 PRNG tests run in Phase C's offline C fixture.
    offline = (cfg.out/'offline_results.json')
    data = json.loads(offline.read_text()) if offline.exists() else {}
    if data.get('extended_prng') is True:
        cfg.record('B1', 'PASS', 'Randomized RRset reconstruction and PRNG recovery', 'Extended C unit test passed against modular functions.')
        cfg.record('B3', 'PASS', 'Synchronizer with unexpected PRNG draws (offline)', 'Extended C unit test includes 0, 1, 3, 7, and MAX_SKIPS gaps. Live load separately reported.')
    else:
        cfg.record('B1', 'NOT_RUN', 'RRset reconstruction randomized C test', 'Run Phase C, which compiles and executes fixture tests.')
        cfg.record('B3', 'NOT_RUN', 'PRNG synchronization gap test', 'Run Phase C; controlled live load is optional.')

    success = cfg.last_success
    if success and (success/'traffic.pcap').is_file():
        try:
            report = overview(read_pcap(success/'traffic.pcap'), name)
            (cfg.out/'B_capture_details.json').write_text(json.dumps(report, indent=2) + '\n')
            cfg.record('B2', 'PASS' if report['same_four_tuple'] else 'FAIL', 'RRset + trigger use same client UDP source port',
                       f"{report['leak_queries']} leak and {report['trigger_queries']} trigger queries; ports={report['client_source_ports']}", success/'traffic.pcap')
            before = (success/'cache_before_verification.txt').read_text()
            after = (success/'cache_after_verification.txt').read_text()
            verified = (success/'victim_dig.txt').read_text()
            delegation = cache_row(before, name, 'NS', 'ns.attacker.cybercourse.example.com.')
            final_a = cache_row(after, name, 'A', '192.168.1.66') and '192.168.1.66' in verified
            cfg.record('B6', 'PASS' if delegation and final_a else 'FAIL', 'Delegation cached and final victim resolution succeeds',
                       f"NS in pre-verification cache={delegation}, final A success={final_a}; final target queries visible in capture={report['final_query_to_attacker_ns']} (capture may omit verification traffic).", success/'cache_after_verification.txt')
        except Exception as exc:
            cfg.record('B2', 'WARN', 'PCAP four-tuple evidence unavailable', str(exc))
            cfg.record('B6', 'WARN', 'Referral follow-through evidence unavailable', str(exc))
    else:
        cfg.record('B2', 'NOT_RUN', 'Client UDP four-tuple check', 'Requires a successful E2E capture in this suite run.')
        cfg.record('B6', 'NOT_RUN', 'Delegation follow-through', 'Requires a successful E2E capture in this suite run.')

    # B4: deliberately resets resolver's cache. This is a standalone DNS semantics test.
    zone = '.'.join(name.split('.')[1:])
    fl = docker(cfg, 'resolver', 'rndc', 'flush')
    if fl.returncode:
        cfg.record('B4', 'FAIL', 'QNAME minimization negative NS cache', fl.stderr)
    else:
        zone_result = docker(cfg, 'attacker-client', 'dig', '@192.168.1.203', zone, 'NS', '+time=3', '+tries=1', '+noall', '+comments', '+answer')
        result = docker(cfg, 'attacker-client', 'dig', '@192.168.1.203', name, 'NS', '+time=3', '+tries=1', '+noall', '+comments', '+answer', '+authority')
        table = cache(cfg)
        (cfg.out/'B4_zone_dig.txt').write_text(zone_result.stdout + zone_result.stderr)
        (cfg.out/'B4_target_dig.txt').write_text(result.stdout + result.stderr)
        (cfg.out/'B4_cache.txt').write_text(table)
        ok = result.returncode == 0 and 'status: NOERROR' in result.stdout and cache_row(table, name, '\\-NS')
        cfg.record('B4', 'PASS' if ok else 'FAIL', 'Negative NS entry for target under QNAME minimization',
                   'NXRRSET present in resolver cache' if ok else 'Expected NOERROR/NODATA and -NS NXRRSET entry.', cfg.out/'B4_cache.txt')

    # B5: existing genuine A must remain cached; the later NS can coexist.
    # Never run when the E2E compiler/server preparation has not been exercised.
    if not success:
        cfg.record('B5', 'NOT_RUN', 'Already-cached genuine A alongside new NS', 'Requires an earlier successful Phase A run; prevents testing stale executables.')
        return
    fl = docker(cfg, 'resolver', 'rndc', 'flush')
    warm = docker(cfg, 'attacker-client', 'dig', '@192.168.1.203', name, 'A', '+time=3', '+tries=1', '+noall', '+answer', '+comments')
    (cfg.out/'B5_genuine_warm.txt').write_text(warm.stdout + warm.stderr)
    before = cache(cfg)
    import re
    genuine_match = re.search(r'\bIN\s+A\s+(\d+\.\d+\.\d+\.\d+)\b', warm.stdout)
    genuine_ip = genuine_match.group(1) if genuine_match else None
    if fl.returncode or warm.returncode or not genuine_ip or genuine_ip == '192.168.1.66' or not cache_row(before, name, 'A', genuine_ip):
        cfg.record('B5', 'FAIL', 'Cache the genuine A before the attack', 'Could not establish a cached genuine A distinct from 192.168.1.66; not proceeding.', cfg.out/'B5_genuine_warm.txt')
        return
    attack = docker(cfg, 'attacker-client', '/tmp/standalone_validation/attacker_client', timeout=35)
    table = cache(cfg)
    (cfg.out/'B5_client.log').write_text(attack.stdout + attack.stderr)
    (cfg.out/'B5_cache_after.txt').write_text(table)
    ns = cache_row(table, name, 'NS', 'ns.attacker.cybercourse.example.com.')
    genuine = cache_row(table, name, 'A', genuine_ip)
    cfg.record('B5', 'PASS' if ns and genuine and attack.returncode == 0 else 'FAIL',
               'Genuine cached A coexists with accepted attacker NS',
               f'NS present={ns}; genuine A retained={genuine}; client exit={attack.returncode}. Do not wait for A TTL expiry.', cfg.out/'B5_cache_after.txt')
