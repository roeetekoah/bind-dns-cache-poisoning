"""Read classic Ethernet PCAP without scapy/tshark; passive analysis only."""
from __future__ import annotations
import ipaddress
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

@dataclass
class Packet:
    ts: float
    mac_src: str
    ip_src: str
    ip_dst: str
    src_port: int
    dst_port: int
    dns_name: str
    dns_type: int
    txid: int
    response: bool
    udp_checksum: int
    udp_checksum_valid: bool


def wordsum(data: bytes) -> int:
    if len(data) & 1:
        data += b'\0'
    s = sum((a << 8) | b for a, b in zip(data[::2], data[1::2]))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def dns_question(data: bytes) -> tuple[str, int, int, bool]:
    if len(data) < 12:
        return '', 0, 0, False
    txid, flags = struct.unpack_from('!HH', data)
    pos = 12
    labels = []
    try:
        for _ in range(128):
            n = data[pos]; pos += 1
            if n == 0:
                break
            if n & 0xc0:
                return '', 0, txid, bool(flags & 0x8000)
            if n > 63 or pos + n > len(data):
                return '', 0, txid, bool(flags & 0x8000)
            labels.append(data[pos:pos+n].decode('ascii', errors='replace'))
            pos += n
        if pos + 4 <= len(data):
            qtype = struct.unpack_from('!H', data, pos)[0]
            return '.'.join(labels).lower(), qtype, txid, bool(flags & 0x8000)
    except (IndexError, struct.error):
        pass
    return '', 0, txid, bool(flags & 0x8000)


def read_pcap(path: Path) -> list[Packet]:
    raw = path.read_bytes()
    if len(raw) < 24:
        raise ValueError('PCAP is shorter than its global header')
    magic = raw[:4]
    fmts = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6), b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    if magic not in fmts:
        raise ValueError('Unsupported PCAP magic (only classic PCAP, not PCAPNG)')
    endian, divisor = fmts[magic]
    linktype = struct.unpack_from(endian + 'I', raw, 20)[0]
    if linktype != 1:
        raise ValueError('Only Ethernet linktype supported')
    out: list[Packet] = []
    pos = 24
    while pos + 16 <= len(raw):
        sec, subsec, incl, _ = struct.unpack_from(endian + 'IIII', raw, pos)
        pos += 16
        if incl > len(raw) - pos:
            raise ValueError('Truncated PCAP packet')
        frame = raw[pos:pos+incl]; pos += incl
        if len(frame) < 14:
            continue
        l2 = 14
        ethertype = int.from_bytes(frame[12:14], 'big')
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = int.from_bytes(frame[16:18], 'big'); l2 = 18
        if ethertype != 0x0800 or len(frame) < l2 + 20:
            continue
        ip = frame[l2:]
        ihl = (ip[0] & 15) * 4
        if (ip[0] >> 4) != 4 or ihl < 20 or len(ip) < ihl + 8 or ip[9] != 17:
            continue
        if int.from_bytes(ip[6:8], 'big') & 0x1fff:
            continue
        total = int.from_bytes(ip[2:4], 'big')
        if total < ihl + 8:
            continue
        ip = ip[:min(len(ip), total)]
        datagram = ip[ihl:]
        if len(datagram) < 8:
            continue
        source_port, dest_port, udplen, csum = struct.unpack_from('!HHHH', datagram)
        if len(datagram) < udplen or udplen < 8:
            continue
        datagram = datagram[:udplen]
        a = str(ipaddress.IPv4Address(ip[12:16])); b = str(ipaddress.IPv4Address(ip[16:20]))
        qname, qtype, txid, qr = dns_question(datagram[8:])
        pseudo = ip[12:20] + b'\0\x11' + struct.pack('!H', udplen)
        ok = csum != 0 and wordsum(pseudo + datagram) == 0xffff
        mac = ':'.join(f'{v:02x}' for v in frame[6:12])
        out.append(Packet(sec + subsec / divisor, mac, a, b, source_port, dest_port, qname, qtype, txid, qr, csum, ok))
    return out


def overview(packets: list[Packet], name: str) -> dict:
    queries = [p for p in packets if p.ip_src == '192.168.1.202' and p.ip_dst == '192.168.1.203' and not p.response]
    leakage = [p for p in queries if p.dns_name == 'leak.attacker.cybercourse.example.com' and p.dns_type == 1]
    trigger = [p for p in queries if p.dns_name.endswith('.' + name) and p.dns_type == 1]
    ports = {p.src_port for p in leakage + trigger}
    spoofed = [p for p in packets if p.ip_src == '192.168.1.205' and p.mac_src == '02:42:ac:11:00:02' and p.ip_dst == '192.168.1.203']
    final_queries = [p for p in packets if p.ip_src == '192.168.1.203' and p.ip_dst == '192.168.1.201' and p.dns_name == name and not p.response and p.dns_type == 1]
    return dict(leak_queries=len(leakage), trigger_queries=len(trigger), client_source_ports=sorted(ports), same_four_tuple=len(ports)==1 and len(leakage)>=4 and len(trigger)>=1,
                spoofed_packets=len(spoofed), spoofed_udp_checksums_valid=bool(spoofed) and all(p.udp_checksum_valid for p in spoofed),
                final_query_to_attacker_ns=len(final_queries), total_dns_packets=len(packets))
