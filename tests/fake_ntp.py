"""Lab / test stub: an old ntpd on UDP 123 — answers client (mode 3) queries, mode 6 READVAR with its version string and
mode 7 MONLIST with a list of recent clients (several packets: the amplification CVE-2013-5211 is about)."""
import socket
import struct
import threading
import time

NTP_EPOCH = 2208988800
VERSION = b'version="ntpd 4.2.6p5@1.2349-o Fri Apr 13 2018 (1)", processor="x86_64", system="Linux/3.10.0-1160", leap=00, ' \
          b'stratum=3, precision=-23, rootdelay=1.234, rootdisp=20.5, refid=10.77.0.10, reftime=0xe6f2a1b2.00000000, ' \
          b'clock=0xe6f2a1c0.00000000, peer=12345, tc=10, mintc=3, offset=0.123, frequency=-12.3, sys_jitter=0.2, ' \
          b'clk_jitter=0.1, clk_wander=0.01'


PEERS = {40001: b'srcadr=10.77.0.10, srcport=123, dstadr=10.77.0.50, stratum=2, refid=GPS, reach=377',
         40002: b'srcadr=pool.corp.local, srcport=123, stratum=3, refid=10.77.0.10, reach=17'}


def ts(t):
    t += NTP_EPOCH
    return struct.pack(">II", int(t), int((t % 1) * 2 ** 32))


class FakeNTP:
    def __init__(self, bind="0.0.0.0", port=123, mode6=True, mode7=True, stratum=3, clients=30, skew=0.0):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind((bind, port))
        self.port = self.s.getsockname()[1]
        self.mode6, self.mode7, self.stratum, self.clients, self.skew = mode6, mode7, stratum, clients, skew
        self.seen = []
        threading.Thread(target=self.loop, daemon=True).start()

    def close(self):
        self.s.close()

    def loop(self):
        while True:
            try:
                data, addr = self.s.recvfrom(2048)
            except OSError:
                return
            if not data:
                continue
            mode = data[0] & 7
            self.seen.append(mode)
            if mode == 3 and len(data) >= 48:
                now = time.time() + self.skew
                pkt = bytes([(0 << 6) | (4 << 3) | 4, self.stratum, 6, 0xE9]) + struct.pack(">II", 100, 2000) + socket.inet_aton("10.77.0.10")
                pkt += ts(now - 30) + data[40:48] + ts(now) + ts(now)
                self.s.sendto(pkt, addr)
            elif mode == 6 and self.mode6 and data[1] & 0x1F == 1:          # READSTAT: association ids + status words
                body = b"".join(struct.pack(">HH", a, 0x9614) for a in PEERS)
                hdr = bytes([0x16, 0x80 | 1]) + data[2:4] + b"\x06\x15" + b"\x00\x00" + struct.pack(">HH", 0, len(body))
                self.s.sendto(hdr + body, addr)
            elif mode == 6 and self.mode6 and data[1] & 0x1F == 2:
                seq = data[2:4]
                assoc = struct.unpack(">H", data[6:8])[0]
                text = PEERS.get(assoc, VERSION)
                chunk = 468
                for i in range(0, len(text), chunk):
                    part = text[i:i + chunk]
                    more = 0x20 if i + chunk < len(text) else 0
                    hdr = bytes([0x16, 0x80 | more | 2]) + seq + b"\x06\x15" + b"\x00\x00" + struct.pack(">HH", i, len(part))
                    self.s.sendto(hdr + part + b"\x00" * (-len(part) % 4), addr)
            elif mode == 7 and self.mode7 and len(data) >= 4 and data[3] == 42:
                items = []
                for i in range(self.clients):
                    ip = socket.inet_aton("10.77.%d.%d" % (1 + i // 200, 1 + i % 200))
                    items.append(struct.pack(">IIII", 10, 1000, 0, 5 + i) + ip + socket.inet_aton("10.77.0.20") + struct.pack(">I", 0)
                                 + struct.pack(">HBB", 123, 3, 4) + b"\x00" * 40)
                per = 6
                for i in range(0, len(items), per):
                    chunk = items[i:i + per]
                    more = 0x40 if i + per < len(items) else 0
                    hdr = bytes([0x80 | more | (2 << 3) | 7, i // per, 3, 42]) + struct.pack(">HH", len(chunk), 72)
                    self.s.sendto(hdr + b"".join(chunk), addr)


if __name__ == "__main__":
    FakeNTP()
    threading.Event().wait()
