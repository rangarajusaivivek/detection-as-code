#!/usr/bin/env python3
"""Generate SYNTHETIC test fixtures for the INC-2026-1110-001 detection pack.

These pcaps are NOT evidence and are NOT the exercise capture. They reproduce the
*documented shape* of the traffic (Section 3 of the report: plaintext HTTP POSTs to
/fakeurl.htm on TCP 443, NetSupport UA, 2 server replies then ACKs only, ~60 s cadence)
so that rule logic can be unit-tested. Bodies are placeholders, not the real payloads.
External servers use RFC 5737 documentation addresses (203.0.113.0/24, 198.51.100.0/24).
"""
import random, sys, os
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, wrpcap

random.seed(1110)
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "fixtures")
os.makedirs(OUT, exist_ok=True)

HOST = "10.11.10.147"; DNS_SRV = "10.11.10.10"
C2 = "203.0.113.36"; DELIV = "198.51.100.200"; WEB = "198.51.100.80"
T0 = 1_700_000_000.0  # arbitrary epoch for fixtures


class TCPSession:
    """Minimal TCP session builder with correct seq/ack so Suricata reassembles it."""
    def __init__(self, pkts, cli, srv, dport, t, sport=None):
        self.p, self.cli, self.srv, self.dport = pkts, cli, srv, dport
        self.sport = sport or random.randint(49152, 65000)
        self.cseq, self.sseq = random.randint(1, 2**31), random.randint(1, 2**31)
        self._add(t, True, "S", b""); self.cseq += 1
        self._add(t + 0.02, False, "SA", b""); self.sseq += 1
        self._add(t + 0.021, True, "A", b"")

    def _add(self, t, c2s, flags, data):
        if c2s:
            pkt = Ether() / IP(src=self.cli, dst=self.srv) / TCP(sport=self.sport, dport=self.dport, flags=flags, seq=self.cseq, ack=self.sseq if "A" in flags else 0)
        else:
            pkt = Ether() / IP(src=self.srv, dst=self.cli) / TCP(sport=self.dport, dport=self.sport, flags=flags, seq=self.sseq, ack=self.cseq)
        if data:
            pkt = pkt / Raw(data)
        pkt.time = t
        self.p.append(pkt)

    def send(self, t, data):          # client -> server, then server ACK
        self._add(t, True, "PA", data); self.cseq += len(data)
        self._add(t + 0.03, False, "A", b"")

    def reply(self, t, data):         # server -> client, then client ACK
        self._add(t, False, "PA", data); self.sseq += len(data)
        self._add(t + 0.01, True, "A", b"")

    def close(self, t):
        self._add(t, True, "FA", b""); self.cseq += 1
        self._add(t + 0.02, False, "FA", b""); self.sseq += 1
        self._add(t + 0.03, True, "A", b"")


def dns(pkts, t, name, ip=None):
    qid = random.randint(1, 65535); sp = random.randint(49152, 65000)
    q = Ether() / IP(src=HOST, dst=DNS_SRV) / UDP(sport=sp, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name))
    q.time = t; pkts.append(q)
    an = DNSRR(rrname=name, ttl=60, rdata=ip) if ip else None
    r = Ether() / IP(src=DNS_SRV, dst=HOST) / UDP(sport=53, dport=sp) / DNS(id=qid, qr=1, rd=1, ra=1, rcode=0 if ip else 3, qd=DNSQR(qname=name), an=an)
    r.time = t + 0.01; pkts.append(r)


def ns_post(body, ua="NetSupport Manager/1.3", host=C2):
    hdr = (f"POST http://{host}/fakeurl.htm HTTP/1.1\r\nUser-Agent: {ua}\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n"
           f"Host: {host}\r\nConnection: Keep-Alive\r\nCache-Control: no-cache\r\n\r\n")
    return hdr.encode() + body


def ns_reply(body=b"CMD=OK\n"):
    return (b"HTTP/1.1 200 OK\r\nServer: NetSupport Gateway/1.92 (Windows NT)\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n"
            b"Connection: Keep-Alive\r\n\r\n" % len(body)) + body


def pad(prefix, n):
    return (prefix + b"X" * max(0, n - len(prefix)))[:n]


# ---------- Fixture 1: the documented incident shape (positive case) -------------
def fixture_incident():
    p = []
    ps_ua = "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.971"
    d = TCPSession(p, HOST, DELIV, 80, T0 - 20)                         # delivery (HTTP)
    d.send(T0 - 19.9, f"GET / HTTP/1.1\r\nUser-Agent: {ps_ua}\r\nHost: vericheckusgo.com\r\nConnection: Keep-Alive\r\n\r\n".encode())
    d.reply(T0 - 19.7, b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>")
    d.close(T0 - 19.0)
    dns(p, T0 - 1.8, "dasiiiitt.com", C2)                                 # C2 lookup ~2 s before
    s = TCPSession(p, HOST, C2, 443, T0)                                  # one long-lived TCP stream
    t = T0 + 0.05
    s.send(t, ns_post(pad(b"CMD=POLL\nINFO=1\nACK=1\n", 218 - 0)))        # 1x POLL
    s.reply(t + 0.15, ns_reply())
    t += 0.4
    s.send(t, ns_post(pad(b"CMD=ENCD\nES=1\nDATA=", 252)))              # burst in first second
    s.reply(t + 0.15, ns_reply())                                         # 2nd and last reply
    for i in range(123):                                                  # remaining ENCD, ~60 s cadence
        t += random.uniform(60.0, 60.3)
        body = pad(b"CMD=ENCD\nES=1\nDATA=", 252 if i not in (40, 90) else 300)
        s.send(t, ns_post(body))                                          # server only ACKs
    wrpcap(f"{OUT}/fixture_01_incident_shape.pcap", sorted(p, key=lambda x: x.time))
    return 125


# ---------- Fixture 2: negatives / lookalikes ------------------------------------
def fixture_negatives():
    p = []
    dns(p, T0, "notdasiiiitt.com", "198.51.100.9")     # lookalike: must NOT match v2 DNS rule
    dns(p, T0 + 1, "dasiiiitt.com.example.net", None)  # contains string, not the domain
    dns(p, T0 + 2, "cdn.dasiiiitt.com", C2)            # subdomain: SHOULD match (attacker-owned)
    s = TCPSession(p, HOST, WEB, 80, T0 + 3)           # browser POST to a page that happens to be fakeurl.htm
    body = b"q=hello"
    s.send(T0 + 3.1, (f"POST /fakeurl.htm HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/130\r\nHost: shop.example.net\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
    s.reply(T0 + 3.3, b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nok")
    s.close(T0 + 4)
    wrpcap(f"{OUT}/fixture_02_negatives.pcap", sorted(p, key=lambda x: x.time))


# ---------- Fixture 3: same RAT, attacker changes the User-Agent -----------------
def fixture_ua_changed():
    p = []
    s = TCPSession(p, HOST, C2, 8080, T0)
    t = T0 + 0.05
    s.send(t, ns_post(pad(b"CMD=POLL\nINFO=1\nACK=1\n", 218), ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
    s.reply(t + 0.2, ns_reply())
    for _ in range(3):
        t += 60.1
        s.send(t, ns_post(pad(b"CMD=ENCD\nES=1\nDATA=", 252), ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
    wrpcap(f"{OUT}/fixture_03_ua_changed.pcap", sorted(p, key=lambda x: x.time))


if __name__ == "__main__":
    n = fixture_incident(); fixture_negatives(); fixture_ua_changed()
    print(f"fixtures written to {OUT} (incident shape: {n} POSTs)")
