#!/usr/bin/env python3
import argparse
import ipaddress
import os
import random
import socket
import sys

try:
    from scapy.all import IP, ICMP, UDP, TCP, Raw, sr, conf
except ImportError:
    sys.exit("Не установлен scapy: pip install scapy")

conf.verb = 0

DEFAULT_PORT = {"udp": 33434, "tcp": 80, "icmp": 0}
ICMP_TIME_EXCEEDED = 11

_asn_cache = {}


def build_probe(proto, dest, port, ttl, ident):
    ip = IP(dst=dest, ttl=ttl)
    if proto == "icmp":
        return ip / ICMP(id=ident, seq=ttl) / Raw(b"traceroute")
    sport = random.randint(20000, 60000)
    if proto == "udp":
        return ip / UDP(sport=sport, dport=port) / Raw(b"traceroute")
    return ip / TCP(sport=sport, dport=port, flags="S",
                    seq=random.randint(0, 2**32 - 1))


def is_final(reply) -> bool:
    if reply.haslayer(ICMP):
        return reply[ICMP].type != ICMP_TIME_EXCEEDED
    return True


def probe(proto, dest, port, ttl, timeout, ident):
    pkt = build_probe(proto, dest, port, ttl, ident)
    answered, _ = sr(pkt, timeout=timeout, verbose=0)
    if not answered:
        return None
    sent, received = answered[0]
    rtt = max(0.0, (received.time - sent.sent_time) * 1000)
    return received[IP].src, rtt, is_final(received)


def get_asn(ip: str) -> str:
    if ip in _asn_cache:
        return _asn_cache[ip]
    result = "-"
    try:
        if ipaddress.ip_address(ip).is_global:
            with socket.create_connection(("whois.cymru.com", 43), timeout=3) as s:
                s.sendall(f" -v {ip}\r\n".encode())
                data = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            lines = data.decode(errors="ignore").strip().splitlines()
            if len(lines) >= 2:
                asn = lines[1].split("|")[0].strip()
                if asn.isdigit():
                    result = "AS" + asn
    except (OSError, ValueError):
        pass
    _asn_cache[ip] = result
    return result


def traceroute(dest, proto, port, timeout, max_hops, verbose):
    ident = os.getpid() & 0xFFFF
    for ttl in range(1, max_hops + 1):
        res = probe(proto, dest, port, ttl, timeout, ident)
        if res is None:
            print(f"{ttl} *", flush=True)
            continue
        ip, rtt, reached = res
        line = f"{ttl} {ip} {rtt:.2f} ms"
        if verbose:
            line += f" {get_asn(ip)}"
        print(line, flush=True)
        if reached:
            break


def is_admin() -> bool:
    if os.name == "nt":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def parse_args():
    p = argparse.ArgumentParser(
        usage="traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}")
    p.add_argument("-t", type=float, default=2.0, dest="timeout",
                   help="таймаут ожидания ответа, сек (по умолчанию 2)")
    p.add_argument("-p", type=int, dest="port",
                   help="порт (для tcp и udp)")
    p.add_argument("-n", type=int, default=30, dest="max_hops",
                   help="максимальное количество запросов (по умолчанию 30)")
    p.add_argument("-v", action="store_true", dest="verbose",
                   help="выводить номер автономной системы")
    p.add_argument("ip", metavar="IP_ADDRESS")
    p.add_argument("proto", choices=["tcp", "udp", "icmp"])
    return p.parse_args()


def main():
    args = parse_args()
    if not is_admin():
        sys.exit("Нужны права администратора")
    try:
        dest = socket.gethostbyname(args.ip)
    except socket.gaierror:
        sys.exit(f"Не удалось разобрать адрес: {args.ip}")
    port = args.port if args.port else DEFAULT_PORT[args.proto]
    try:
        traceroute(dest, args.proto, port, args.timeout,
                   args.max_hops, args.verbose)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()