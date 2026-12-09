"""NTPAudit — NTP servers: the time source each answers with (stratum, reference, offset from this machine — Kerberos
breaks beyond five minutes), mode 6 control queries (READVAR: version string, OS, peers), mode 7 MONLIST (CVE-2013-5211:
a few bytes in, hundreds of kilobytes out, plus a list of the server's recent clients) and ntpd versions with known
CVEs. One packet per query; the MONLIST reply is read only to measure it."""
from __future__ import annotations

import functools
import os
import re
import socket
import struct
import time

from . import __version__
from . import _core as core
from . import _eol as eol

NTP_EPOCH = 2208988800
MONLIST = bytes([0x17, 0x00, 0x03, 0x2A]) + b"\x00" * 44
SKEW_LIMIT = 300  # Kerberos default maximum clock skew


def udp(host: str, port: int, payload: bytes, timeout: float, multi: bool = False, max_packets: int = 2000) -> list:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    out = []
    try:
        s.sendto(payload, (host, port))
        while len(out) < max_packets:
            try:
                data, _ = s.recvfrom(65535)
            except socket.timeout:
                break
            out.append(data)
            if not multi:
                break
            s.settimeout(min(timeout, 0.7))
    except OSError:
        pass
    finally:
        s.close()
    return out


def from_ntp(b: bytes) -> float:
    sec, frac = struct.unpack(">II", b)
    return sec - NTP_EPOCH + frac / 2 ** 32


def client_query(host, port, timeout):
    t1 = time.time()
    tx = struct.pack(">II", int(t1 + NTP_EPOCH), int((t1 % 1) * 2 ** 32))
    pkt = bytes([(0 << 6) | (4 << 3) | 3]) + b"\x00" * 39 + tx
    r = udp(host, port, pkt, timeout)
    t4 = time.time()
    if not r or len(r[0]) < 48 or r[0][0] & 7 not in (4, 5):
        return None
    d = r[0]
    stratum = d[1]
    t2, t3 = from_ntp(d[32:40]), from_ntp(d[40:48])
    offset = ((t2 - t1) + (t3 - t4)) / 2
    refid = d[12:16]
    ref = (refid.decode("ascii", "replace").strip("\x00") if stratum <= 1 else socket.inet_ntoa(refid)) if stratum else \
        "KoD " + refid.decode("ascii", "replace").strip("\x00")
    return {"stratum": stratum, "leap": d[0] >> 6, "version": (d[0] >> 3) & 7, "refid": ref, "offset": round(offset, 3),
            "reftime": from_ntp(d[16:24])}


def mode6(host, port, timeout, opcode: int, assoc: int = 0) -> bytes | None:
    """One mode 6 control request; the fragments put back together, or None."""
    seq = os.urandom(2)
    pkt = bytes([0x16, opcode]) + seq + bytes(2) + struct.pack(">H", assoc) + bytes(4)
    frags = udp(host, port, pkt, timeout, multi=True, max_packets=64)
    parts = {}
    for f in frags:
        if len(f) < 12 or f[0] & 7 != 6 or not f[1] & 0x80 or f[2:4] != seq or f[1] & 0x1F != opcode:
            continue
        off, cnt = struct.unpack(">HH", f[8:12])
        parts[off] = f[12:12 + cnt]
    if not parts:
        return None
    return b"".join(parts[k] for k in sorted(parts))


def peers(host, port, timeout, limit: int = 16) -> list:
    """READSTAT (association ids), then READVAR per association: [{'assoc', 'srcadr', 'stratum', 'refid'}]."""
    data = mode6(host, port, timeout, 1)
    if not data:
        return []
    out = []
    for i in range(0, min(len(data), 4 * limit) - 3, 4):
        assoc = struct.unpack(">H", data[i:i + 2])[0]
        raw = mode6(host, port, timeout, 2, assoc)
        if not raw:
            continue
        v = dict(re.findall(r'(\w+)=("[^"]*"|[^,]*)', raw.decode("latin-1", "replace")))
        out.append({"assoc": assoc, "srcadr": v.get("srcadr", "").strip().strip('"'), "stratum": v.get("stratum", "").strip(),
                    "refid": v.get("refid", "").strip().strip('"')})
    return out


def chrony_cmdmon(host, timeout, port: int = 323) -> dict | None:
    """chronyc protocol v6 REQ_N_SOURCES (14); chronyd answers remote hosts only when cmdallow / bindcmdaddress open it."""
    seq = os.urandom(4)
    req = struct.pack(">BBBBHH", 6, 1, 0, 0, 14, 0) + seq + bytes(8)
    req += bytes(96 - len(req))                           # chronyd drops requests shorter than the reply
    for data in udp(host, port, req, timeout):
        if len(data) >= 28 and data[0] == 6 and data[1] == 2 and data[16:20] == seq:
            command, reply, status = struct.unpack(">HHH", data[4:10])
            n = struct.unpack(">I", data[28:32])[0] if status == 0 and len(data) >= 32 else None
            return {"status": {0: "success", 1: "failed", 2: "unauthorised", 3: "invalid", 4: "no such source"}.get(status, str(status)),
                    "sources": n}
    return None


def readvar(host, port, timeout):
    seq = os.urandom(2)
    pkt = bytes([0x16, 0x02]) + seq + b"\x00" * 8
    frags = udp(host, port, pkt, timeout, multi=True, max_packets=64)
    parts = {}
    for f in frags:
        if len(f) < 12 or f[0] & 7 != 6 or not f[1] & 0x80 or f[2:4] != seq:
            continue
        off, cnt = struct.unpack(">HH", f[8:12])
        parts[off] = f[12:12 + cnt]
    if not parts:
        return None
    text = b"".join(parts[k] for k in sorted(parts)).decode("latin-1", "replace")
    return dict(re.findall(r'(\w+)=("[^"]*"|[^,]*)', text)) | {"_raw": text}


def monlist(host, port, timeout):
    frags = udp(host, port, MONLIST, timeout, multi=True)
    entries, size, packets = [], 0, 0
    for f in frags:
        if len(f) < 8 or f[0] & 7 != 7 or not f[0] & 0x80 or f[3] != 42:
            continue
        packets += 1
        size += len(f)
        n, isz = struct.unpack(">HH", f[4:8])
        n &= 0x0FFF
        for i in range(n):
            item = f[8 + i * isz:8 + (i + 1) * isz]
            if len(item) >= 20:
                entries.append(socket.inet_ntoa(item[16:20]))
    if not packets:
        return None
    return {"packets": packets, "bytes": size, "clients": entries, "amplification": round(size / len(MONLIST), 1)}


def version_of(v: dict) -> str:
    m = re.search(r"ntpd ([\d.]+(?:p\d+)?)", (v or {}).get("version", ""))
    return m.group(1) if m else ""


def audit(host, args):
    port = args.port
    F = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    cq = client_query(host, port, args.timeout)
    rv = None if args.no_mode6 else readvar(host, port, args.timeout)
    ml = None if args.no_monlist else monlist(host, port, args.timeout)
    if cq is None and rv is None and ml is None:
        return None
    ups = peers(host, port, args.timeout) if rv and not args.no_peers else []
    chrony = None if args.no_chrony else chrony_cmdmon(host, args.timeout)
    ver = version_of(rv)
    row = {"host": host, "stratum": cq["stratum"] if cq else "", "refid": cq["refid"] if cq else "",
           "offset_s": cq["offset"] if cq else "", "version": ver or ((rv or {}).get("version", "").strip('"')[:40]),
           "system": (rv or {}).get("system", "").strip('"'), "mode6": "yes" if rv else "no",
           "monlist": ("%d clients, %d B" % (len(ml["clients"]), ml["bytes"])) if ml else "no",
           "peers": ", ".join("%s (st %s)" % (p["srcadr"], p["stratum"]) for p in ups if p["srcadr"]),
           "chrony_cmdmon": (chrony or {}).get("status", "")}

    if cq:
        if cq["stratum"] == 0 or cq["stratum"] >= 16 or cq["leap"] == 3:
            add("ntp-unsynchronized", "low", "NTP server not synchronised", "%s answers with stratum %d / leap %d (%s): clients that "
                "follow it drift, and Kerberos fails once the skew passes five minutes." % (host, cq["stratum"], cq["leap"], cq["refid"]),
                cq, "Point the server at a reliable upstream (the PDC emulator for Windows domains, which syncs externally).")
        elif abs(cq["offset"]) > args.max_offset:
            add("ntp-clock-offset", "medium" if abs(cq["offset"]) > SKEW_LIMIT else "low", "NTP time differs by %.0f s" % cq["offset"],
                "%s's clock differs from this machine's by %.1f s (stratum %d, reference %s)%s." % (
                    host, cq["offset"], cq["stratum"], cq["refid"], " — beyond Kerberos' 5-minute tolerance" if abs(cq["offset"]) > SKEW_LIMIT else
                    ""), cq, "Check the server's upstream; also confirm this machine's own clock before acting on it.")
    if chrony:
        add("ntp-chrony-cmdmon", "low", "chrony command port reachable (323/udp)", "%s answers chronyc requests from this host "
            "(%s%s): monitoring data (sources, tracking) is readable, and with cmdallow a remote host may even change settings that "
            "need no key." % (host, chrony["status"], ", %d sources" % chrony["sources"] if chrony["sources"] is not None else ""), chrony,
            "Keep the command port local (bindcmdaddress 127.0.0.1, no cmdallow) or firewall 323/udp.")
    if rv:
        add("ntp-mode6", "low", "NTP mode 6 queries answered", "%s answers READVAR from anyone: %s%s. Mode 6 also offers a ~10x "
            "reflection, and older ntpd versions had memory-corruption bugs in this path." % (host, rv.get("version", "?").strip('"'),
            (", " + rv["system"].strip('"')) if rv.get("system") else ""), dict({k: v for k, v in rv.items() if k != "_raw"}, peers=ups),
            "restrict default ... noquery (ntp.conf) or restrict to monitoring hosts; chrony: no cmdport exposure.")
    if ml:
        add("ntp-monlist", "high" if ml["amplification"] >= 10 else "medium", "NTP MONLIST enabled (CVE-2013-5211)", "%s answers "
            "MONLIST: %d packets / %d bytes for a %d-byte request (x%.0f amplification, usable for reflected DDoS) and discloses "
            "%d recent client addresses." % (host, ml["packets"], ml["bytes"], len(MONLIST), ml["amplification"], len(ml["clients"])),
            dict(ml, clients=ml["clients"][:50]), "Upgrade ntpd (4.2.7p26+ drops MONLIST) or add 'disable monitor' and "
            "'restrict default noquery'.")
    if ver:
        a = eol.assess("ntpd", ver, banner=rv.get("version", "") if rv else "")
        if a:
            for v in a.vulns:
                sev = v.severity if not v.note else {"critical": "high", "high": "medium"}.get(v.severity, v.severity)
                add("ntp-" + v.cve.lower(), sev, "ntpd %s: %s (%s)" % (ver, v.title, v.cve), "%s reports ntpd %s.%s" % (
                    host, ver, " Condition (not verified remotely, severity lowered one level): " + v.note + "." if v.note else ""), {"cve": v.cve, "version": ver},
                    "Update ntpd (or replace it with chrony / NTPsec).")
            if a.status == "end-of-life":
                add("ntp-eol", "medium", "End-of-life ntpd %s" % ver, a.reason + ".", {"version": ver}, "Update to ntpd 4.2.8p18 or chrony.")
    return [row], F


async def run(args) -> int:
    targets = core.build_targets(args, services=("ntp",), ports=(123,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("ntpaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("stratum", "STRATUM"), ("refid", "REFERENCE"), ("offset_s", "OFFSET (s)"), ("version", "VERSION"),
           ("mode6", "MODE 6"), ("monlist", "MONLIST"), ("peers", "UPSTREAM PEERS")]


def parser():
    p = core.base_parser("ntpaudit", "NTP audit: time source and offset, mode 6 READVAR exposure, mode 7 MONLIST (CVE-2013-5211), "
                         "ntpd versions with known CVEs.", __version__,
                         epilog="examples:\n  ntpaudit 10.0.0.0/24\n  ntpaudit --from portprobe.json -o ntp.json\n  ntpaudit dc01 --no-monlist")
    g = p.add_argument_group("options")
    g.add_argument("--port", type=int, default=123)
    g.add_argument("--max-offset", type=float, default=60, help="report clocks further off than N seconds (default 60)")
    g.add_argument("--no-mode6", action="store_true", help="skip the READVAR query")
    g.add_argument("--no-monlist", action="store_true", help="skip the MONLIST query")
    g.add_argument("--no-peers", action="store_true", help="do not list the upstream peers over mode 6 (READSTAT / READVAR)")
    g.add_argument("--no-chrony", action="store_true", help="skip the chrony command-port probe (323/udp)")
    p.set_defaults(timeout=2.0, concurrency=64)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
