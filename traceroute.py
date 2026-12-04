#!/usr/bin/env python3
import argparse
import errno
import os
import select
import socket
import struct
import sys
import time

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACH = 3
ICMP_TIME_EXCEEDED = 11

PROTO_NUM = {"icmp": socket.IPPROTO_ICMP,
             "udp": socket.IPPROTO_UDP,
             "tcp": socket.IPPROTO_TCP}

DEFAULT_PORT = {"udp": 33434, "tcp": 80, "icmp": 0}

_asn_cache = {}


# ---------- вспомогательные функции для пакетов ----------

def checksum(data: bytes) -> int:
    """Контрольная сумма Internet (нужна для ICMP-заголовка)."""
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def build_icmp_echo(ident: int, seq: int) -> bytes:
    """Собирает ICMP Echo Request (аналог ping-пакета)."""
    payload = b"traceroute-probe"
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    chk = checksum(header + payload)
    header = struct.pack("!BBHHH", 8, 0, chk, ident, seq)
    return header + payload


def parse_icmp(packet: bytes):
    """Разбирает полученный ICMP-пакет (вместе с IP-заголовком).
    Возвращает словарь с type, code, proto и данными для опознания
    нашего зонда (ident/seq для ICMP или sport для TCP/UDP)."""
    if len(packet) < 20:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if len(packet) < ihl + 8:
        return None
    icmp_type, code = packet[ihl], packet[ihl + 1]

    if icmp_type == ICMP_ECHO_REPLY:
        ident, seq = struct.unpack("!HH", packet[ihl + 4:ihl + 8])
        return {"type": icmp_type, "code": code,
                "proto": socket.IPPROTO_ICMP, "ident": ident, "seq": seq}

    if icmp_type in (ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACH):
        # внутри ICMP-ошибки лежит начало нашего исходного пакета:
        # IP-заголовок + первые 8 байт транспортного заголовка
        inner = packet[ihl + 8:]
        if len(inner) < 20:
            return None
        inner_ihl = (inner[0] & 0x0F) * 4
        inner_proto = inner[9]
        transport = inner[inner_ihl:inner_ihl + 8]
        if len(transport) < 8:
            return None
        info = {"type": icmp_type, "code": code, "proto": inner_proto}
        if inner_proto == socket.IPPROTO_ICMP:
            _, _, _, ident, seq = struct.unpack("!BBHHH", transport)
            info.update(ident=ident, seq=seq)
        else:
            sport, dport = struct.unpack("!HH", transport[:4])
            info.update(sport=sport, dport=dport)
        return info
    return None


def matches(info, proto, key) -> bool:
    """Проверяет, что полученный ICMP относится именно к нашему зонду."""
    if proto == "icmp":
        return (info["proto"] == socket.IPPROTO_ICMP
                and (info.get("ident"), info.get("seq")) == key)
    return (info["type"] in (ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACH)
            and info["proto"] == PROTO_NUM[proto]
            and info.get("sport") == key)


# ---------- отправка зондов ----------

def send_icmp(icmp_sock, dest, ttl, ident):
    """Отправляет ICMP Echo Request с заданным TTL."""
    seq = ttl
    icmp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    icmp_sock.sendto(build_icmp_echo(ident, seq), (dest, 0))
    return (ident, seq), None


def send_udp(dest, port, ttl):
    """Отправляет UDP-датаграмму с заданным TTL.
    Ключ опознания - наш (случайный) исходящий порт."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    s.bind(("", 0))
    sport = s.getsockname()[1]
    s.sendto(b"traceroute", (dest, port))
    return sport, s


def send_tcp(dest, port, ttl):
    """Начинает TCP-подключение (отправляет SYN) с заданным TTL."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    s.bind(("", 0))
    sport = s.getsockname()[1]
    s.connect_ex((dest, port))   # не блокируется, вернёт EINPROGRESS
    return sport, s


# ---------- ожидание ответа ----------

def wait_reply(icmp_sock, proto, key, tcp_sock, dest, start, timeout):
    """Ждёт ответ на зонд до истечения таймаута.
    Возвращает (ip, rtt_мс, достигли_цели) или None при таймауте."""
    deadline = start + timeout
    tcp_active = tcp_sock is not None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        wlist = [tcp_sock] if tcp_active else []
        r, w, _ = select.select([icmp_sock], wlist, [], remaining)

        if w:  # TCP-соединение завершилось (успехом или отказом)
            err = tcp_sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err in (0, errno.ECONNREFUSED):
                # SYN-ACK или RST => ответила сама цель
                return dest, (time.monotonic() - start) * 1000, True
            tcp_active = False  # другая ошибка - ждём ICMP

        if r:
            packet, addr = icmp_sock.recvfrom(65535)
            rtt = (time.monotonic() - start) * 1000
            info = parse_icmp(packet)
            if info and matches(info, proto, key):
                reached = info["type"] != ICMP_TIME_EXCEEDED
                return addr[0], rtt, reached


def probe(icmp_sock, proto, dest, port, ttl, timeout, ident):
    """Один «зонд»: отправить пакет нужного протокола и дождаться ответа."""
    start = time.monotonic()
    extra = None
    try:
        if proto == "icmp":
            key, _ = send_icmp(icmp_sock, dest, ttl, ident)
            return wait_reply(icmp_sock, proto, key, None, dest, start, timeout)
        if proto == "udp":
            key, extra = send_udp(dest, port, ttl)
            return wait_reply(icmp_sock, proto, key, None, dest, start, timeout)
        key, extra = send_tcp(dest, port, ttl)
        return wait_reply(icmp_sock, proto, key, extra, dest, start, timeout)
    finally:
        if extra is not None:
            extra.close()


# ---------- whois / AS ----------

def get_asn(ip: str) -> str:
    """Узнаёт номер автономной системы по whois (сервер whois.cymru.com)."""
    if ip in _asn_cache:
        return _asn_cache[ip]
    result = "-"
    try:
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
    except OSError:
        pass
    _asn_cache[ip] = result
    return result


# ---------- основная логика ----------

def traceroute(dest, proto, port, timeout, max_hops, verbose):
    """Увеличивает TTL от 1 до max_hops, печатает строку на каждый узел."""
    icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ident = os.getpid() & 0xFFFF
    try:
        for ttl in range(1, max_hops + 1):
            res = probe(icmp_sock, proto, dest, port, ttl, timeout, ident)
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
    finally:
        icmp_sock.close()


def parse_args():
    """Разбор аргументов командной строки."""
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
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("Нужны права root (raw-сокеты): запустите через sudo")
    try:
        dest = socket.gethostbyname(args.ip)
    except socket.gaierror:
        sys.exit(f"Не удалось разобрать адрес: {args.ip}")
    port = args.port if args.port else DEFAULT_PORT[args.proto]
    traceroute(dest, args.proto, port, args.timeout, args.max_hops, args.verbose)


if __name__ == "__main__":
    main()