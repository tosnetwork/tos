#!/usr/bin/env python3
"""Loopback tests for tos-adnl-transport (control API version 1).

Starts real sidecars on 127.0.0.1 and drives them over their Unix control
sockets: dial, ping, hello query, RLDP2 transfer of maximal envelopes,
keepalive, reconnect after a drop, and the refusals (bad identity, a peer
that does not answer, a stranger query that gets no answer at all, malformed
control frames, bounded queues).

Usage: test-adnl-transport.py [--binary PATH] [--case NAME ...] [--list]

Each case starts its own sidecars in a private temporary directory and
exits non-zero on the first failed assertion. The red controls live in
test-adnl-transport-mutants.py, which runs single cases against mutated
builds and requires each one to fail.
"""

import argparse
import base64
import hashlib
import json
import os
import queue
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

PUB_ED25519_TL_ID = 1209251014
PK_AES_TL_ID = -1511501513
HELLO_DOMAIN = b"tos.service.agent-direct-hello.v1\x00"
DELIVER_DOMAIN = b"tos.service.agent-direct-deliver.v1\x00"
MAX_ENVELOPE = 262144
MAX_SEND_BODY = len(DELIVER_DOMAIN) + MAX_ENVELOPE
HELLO_BYTES = 402
MAX_FRAME = 360448
LOOPBACK = "7f000001"


def log(message):
    print(f"[adnl-transport] {message}", flush=True)


class Failure(AssertionError):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def b64(data):
    return base64.b64encode(data).decode()


class Sidecar:
    def __init__(self, binary, root, name, policy="test", egress=None):
        self.binary = binary
        self.name = name
        self.policy = policy
        self.egress = egress
        self.dir = os.path.join(root, name)
        os.mkdir(self.dir, 0o700)
        self.socket = os.path.join(self.dir, "control.sock")
        self.key_file = os.path.join(self.dir, "adnl.key")
        self.log_path = os.path.join(self.dir, "stderr.log")
        self.proc = None
        self.port = 0

    def args(self, port):
        args = [
            self.binary,
            "--socket",
            self.socket,
            "--key-file",
            self.key_file,
            "--port",
            str(port),
        ]
        if self.policy is not None:
            args += ["--address-policy", self.policy]
        if self.egress is not None:
            args += ["--ipv4-egress", self.egress]
        return args

    def start(self, port=None):
        if port is None:
            port = self.port
        with open(self.log_path, "ab") as err:
            self.proc = subprocess.Popen(
                self.args(port), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err
            )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise Failure(f"{self.name}: exited with {self.proc.returncode} during start-up")
            # no probe connection: it would take the single control slot
            if os.path.exists(self.socket):
                time.sleep(0.05)
                return self
            time.sleep(0.02)
        raise Failure(f"{self.name}: control socket did not appear")

    def client(self):
        return Client(self.socket, self.name)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


class Client:
    def __init__(self, path, name):
        self.name = name
        deadline = time.monotonic() + 5
        while True:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(path)
                break
            except OSError:
                sock.close()
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.sock: socket.socket = sock
        self.replies = {}
        self.events = queue.Queue()
        self.cond = threading.Condition()
        self.closed = threading.Event()
        self.unexpected = []
        self.next_id = 0
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _recv_exact(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def _read_loop(self):
        try:
            while True:
                header = self._recv_exact(4)
                if header is None:
                    break
                (length,) = struct.unpack(">I", header)
                body = self._recv_exact(length)
                if body is None:
                    break
                message = json.loads(body)
                if "event" in message:
                    self.events.put(message)
                else:
                    with self.cond:
                        self.replies[message["id"]] = message
                        self.cond.notify_all()
        except OSError:
            pass
        self.closed.set()
        with self.cond:
            self.cond.notify_all()

    def send_raw(self, data):
        self.sock.sendall(data)

    def send_json_text(self, text):
        body = text.encode()
        self.send_raw(struct.pack(">I", len(body)) + body)

    def submit(self, op, params=None, request_id=None):
        if request_id is None:
            self.next_id += 1
            request_id = self.next_id
        message = {"version": 1, "id": request_id, "op": op, "params": params or {}}
        self.send_json_text(json.dumps(message, separators=(",", ":")))
        return request_id

    def wait_reply(self, request_id, timeout=20):
        deadline = time.monotonic() + timeout
        with self.cond:
            while request_id not in self.replies:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self.closed.is_set():
                    raise Failure(f"{self.name}: no reply to request {request_id}")
                self.cond.wait(remaining)
            return self.replies.pop(request_id)

    def call(self, op, params=None, timeout=20):
        return self.wait_reply(self.submit(op, params), timeout)

    def ok(self, op, params=None, timeout=20):
        reply = self.call(op, params, timeout)
        check(
            reply.get("ok") is True and "error" not in reply, f"{self.name}: {op} failed: {reply}"
        )
        return reply["result"]

    def error(self, op, params=None, timeout=20):
        reply = self.call(op, params, timeout)
        check(
            reply.get("ok") is False and "result" not in reply,
            f"{self.name}: {op} unexpectedly ok: {reply}",
        )
        return reply["error"]

    def event(self, timeout=10):
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty:
            raise Failure(f"{self.name}: no incoming event within {timeout} s")

    def no_event(self, wait):
        try:
            event = self.events.get(timeout=wait)
        except queue.Empty:
            return
        raise Failure(f"{self.name}: unexpected event {event}")

    def wait_closed(self, timeout=3):
        return self.closed.wait(timeout)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        self.closed.wait(2)


class Env:
    def __init__(self, binary):
        self.binary = binary
        self.root = tempfile.mkdtemp(prefix="adnl-transport-")
        os.chmod(self.root, 0o700)
        self.sidecars = []
        self.clients = []

    def sidecar(self, name, **kwargs):
        car = Sidecar(self.binary, self.root, name, **kwargs)
        self.sidecars.append(car)
        return car

    def started(self, name, **kwargs):
        return self.sidecar(name, **kwargs).start()

    def client(self, car):
        c = car.client()
        self.clients.append(c)
        return c

    def close(self):
        for c in self.clients:
            try:
                c.close()
            except OSError:
                pass
        for car in self.sidecars:
            car.kill()
        shutil.rmtree(self.root, ignore_errors=True)


def short_id(key_hex):
    return hashlib.sha256(struct.pack("<i", PUB_ED25519_TL_ID) + bytes.fromhex(key_hex)).hexdigest()


def info(client):
    result = client.ok("info")
    check(
        set(result) == {"adnl_key", "adnl_id", "port", "ipv4_egress", "address_policy"},
        f"info fields: {result}",
    )
    return result


def pair(env):
    """Two sidecars with an authenticated dialed channel from A to B.

    B answers pings only from a peer its driver chose, so A's first round
    trip is the hello, which B's driver answers; the ping follows.
    """
    a = env.started("a")
    b = env.started("b")
    ca = env.client(a)
    cb = env.client(b)
    ia = info(ca)
    ib = info(cb)
    a.port = ia["port"]
    b.port = ib["port"]
    dialed = ca.ok("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": ib["port"]})
    check(dialed["local_adnl_key"] == ia["adnl_key"], f"dial local key: {dialed}")
    channel = dialed["channel"]
    exchange_hello(ca, cb, ia, ib, channel)
    pong = ca.ok("ping", {"channel": channel, "timeout_ms": 5000})
    check(
        pong == {"local_adnl_key": ia["adnl_key"], "peer_adnl_key": ib["adnl_key"]},
        f"ping identities: {pong}",
    )
    return a, b, ca, cb, ia, ib, channel


def hello_body():
    return HELLO_DOMAIN + os.urandom(HELLO_BYTES - len(HELLO_DOMAIN))


def exchange_hello(ca, cb, ia, ib, channel):
    hello = hello_body()
    request_id = ca.submit(
        "query",
        {"channel": channel, "body": b64(hello), "timeout_ms": 5000, "max_answer": HELLO_BYTES},
    )
    event = cb.event()
    check(event["event"] == "incoming" and event["transport"] == "adnl", f"hello event: {event}")
    check(
        event["peer_adnl_key"] == ia["adnl_key"] and event["local_adnl_key"] == ib["adnl_key"],
        f"hello event identities: {event}",
    )
    check(base64.b64decode(event["body"]) == hello, "hello body changed in transit")
    answer = HELLO_DOMAIN + os.urandom(HELLO_BYTES - len(HELLO_DOMAIN))
    cb.ok("answer", {"incoming_id": event["incoming_id"], "body": b64(answer)})
    reply = ca.wait_reply(request_id)
    check(reply.get("ok") is True, f"hello query: {reply}")
    result = reply["result"]
    check(
        result["local_adnl_key"] == ia["adnl_key"] and result["peer_adnl_key"] == ib["adnl_key"],
        f"hello answer identities: {result}",
    )
    check(base64.b64decode(result["body"]) == answer, "hello answer changed in transit")
    return event


# ---- positive cases ----


def case_identity(env):
    a = env.started("a")
    ca = env.client(a)
    first = info(ca)
    check(
        len(first["adnl_key"]) == 64 and first["adnl_id"] == short_id(first["adnl_key"]),
        f"adnl_id is not the short ID of adnl_key: {first}",
    )
    check(first["port"] > 0 and first["address_policy"] == "test", f"info: {first}")
    check(oct(os.stat(a.key_file).st_mode & 0o777) == oct(0o600), "key file mode is not 0600")
    check(oct(os.stat(a.socket).st_mode & 0o777) == oct(0o600), "socket mode is not 0600")
    ca.close()
    a.stop()
    check(not os.path.exists(a.socket), "socket left behind after SIGTERM")
    a.start(port=first["port"])
    again = info(env.client(a))
    check(
        again["adnl_key"] == first["adnl_key"],
        "restart with the same key file changed the identity",
    )
    d = env.started("d", policy=None, egress="off")
    di = info(env.client(d))
    check(
        di["address_policy"] == "public" and di["ipv4_egress"] is False,
        f"default policy / egress off: {di}",
    )
    check(di["adnl_key"] != first["adnl_key"], "two key files gave one identity")


def case_dial_ping(env):
    pair(env)


def case_hello(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    event = exchange_hello(ca, cb, ia, ib, channel)
    # the responder reaches the dialer back over the inbound channel
    back = cb.ok("ping", {"channel": event["channel"], "timeout_ms": 5000})
    check(
        back == {"local_adnl_key": ib["adnl_key"], "peer_adnl_key": ia["adnl_key"]},
        f"inbound ping: {back}",
    )
    second = exchange_hello(ca, cb, ia, ib, channel)
    check(
        second["channel"] == event["channel"],
        "a second query from one peer opened a second inbound channel",
    )


def send_max(sender, receiver, s_info, r_info, channel):
    body = DELIVER_DOMAIN + os.urandom(MAX_ENVELOPE)
    check(len(body) == MAX_SEND_BODY, "test body size")
    request_id = sender.submit(
        "send", {"channel": channel, "body": b64(body), "timeout_ms": 13000, "max_answer": 256}
    )
    event = receiver.event(timeout=15)
    check(event["transport"] == "rldp2", f"deliver event transport: {event['transport']}")
    check(event["peer_adnl_key"] == s_info["adnl_key"], "deliver event peer identity")
    got = base64.b64decode(event["body"])
    check(
        hashlib.sha256(got).digest() == hashlib.sha256(body).digest(),
        "maximal envelope changed in transit",
    )
    receipt = os.urandom(256)
    receiver.ok("answer", {"incoming_id": event["incoming_id"], "body": b64(receipt)})
    reply = sender.wait_reply(request_id, timeout=15)
    check(reply.get("ok") is True, f"maximal send: {reply}")
    check(base64.b64decode(reply["result"]["body"]) == receipt, "receipt changed in transit")
    check(reply["result"]["peer_adnl_key"] == r_info["adnl_key"], "send result peer identity")
    return event


def case_rldp_max(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    event = send_max(ca, cb, ia, ib, channel)
    send_max(cb, ca, ib, ia, event["channel"])
    over = DELIVER_DOMAIN + os.urandom(MAX_ENVELOPE + 1)
    check(
        ca.error(
            "send", {"channel": channel, "body": b64(over), "timeout_ms": 13000, "max_answer": 256}
        )
        == "invalid",
        "an envelope one byte over the bound was not refused",
    )
    check(
        ca.error(
            "send",
            {
                "channel": channel,
                "body": b64(DELIVER_DOMAIN),
                "timeout_ms": 13000,
                "max_answer": 257,
            },
        )
        == "invalid",
        "send max_answer 257 was not refused",
    )
    check(
        ca.error(
            "send",
            {
                "channel": channel,
                "body": b64(DELIVER_DOMAIN),
                "timeout_ms": 13001,
                "max_answer": 256,
            },
        )
        == "invalid",
        "send timeout 13001 was not refused",
    )
    check(
        ca.error(
            "query",
            {
                "channel": channel,
                "body": b64(os.urandom(8193)),
                "timeout_ms": 5000,
                "max_answer": 8192,
            },
        )
        == "invalid",
        "a query of 8193 bytes was not refused",
    )
    # an oversized receipt is refused and the incoming delivery stays live
    body = DELIVER_DOMAIN + os.urandom(100)
    request_id = ca.submit(
        "send", {"channel": channel, "body": b64(body), "timeout_ms": 13000, "max_answer": 256}
    )
    incoming = cb.event()
    check(
        cb.error("answer", {"incoming_id": incoming["incoming_id"], "body": b64(os.urandom(257))})
        == "invalid",
        "a 257-byte receipt was not refused",
    )
    cb.ok("answer", {"incoming_id": incoming["incoming_id"], "body": b64(b"r" * 256)})
    check(ca.wait_reply(request_id).get("ok") is True, "delivery after a refused oversized receipt")
    check(
        cb.error("answer", {"incoming_id": incoming["incoming_id"], "body": b64(b"x")}) == "closed",
        "a second answer was not refused",
    )


def case_keepalive(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    for _ in range(5):
        time.sleep(1)
        pong = ca.ok("ping", {"channel": channel, "timeout_ms": 5000})
        check(pong["peer_adnl_key"] == ib["adnl_key"], "keepalive identity changed")
    time.sleep(16)
    pong = ca.ok("ping", {"channel": channel, "timeout_ms": 5000})
    check(pong["peer_adnl_key"] == ib["adnl_key"], "ping after 16 s idle")
    exchange_hello(ca, cb, ia, ib, channel)


class UdpFlap:
    """A loopback UDP forwarder standing in for a path that can drop.

    The dialer sends to the forwarder, which relays to the peer; the peer
    answers the address the packets came from, so both directions cross
    it. While `dropping` is set every packet is discarded, as a firewall
    drop would.
    """

    def __init__(self, target_port):
        self.target = ("127.0.0.1", target_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.client = None
        self.dropping = False
        self.dropped = 0
        self.stopped = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stopped:
            try:
                data, source = self.sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if self.dropping:
                self.dropped += 1
                continue
            if source == self.target:
                if self.client:
                    self.sock.sendto(data, self.client)
            else:
                self.client = source
                self.sock.sendto(data, self.target)

    def close(self):
        self.stopped = True
        self.sock.close()


def ping_until_ok(client, channel, peer_key, limit):
    started = time.monotonic()
    while True:
        reply = client.call("ping", {"channel": channel, "timeout_ms": 1000})
        if reply.get("ok"):
            check(
                reply["result"]["peer_adnl_key"] == peer_key,
                "identity changed across the reconnect",
            )
            return time.monotonic() - started
        check(reply.get("error") == "timeout", f"ping failed with {reply}")
        check(time.monotonic() - started < limit, f"no ping within {limit} s")


def hello_until_ok(ca, cb, ia, ib, channel, limit):
    started = time.monotonic()
    while True:
        hello = hello_body()
        request_id = ca.submit(
            "query",
            {"channel": channel, "body": b64(hello), "timeout_ms": 2000, "max_answer": HELLO_BYTES},
        )
        try:
            event = cb.events.get(timeout=2.5)
        except queue.Empty:
            event = None
        if event is not None:
            check(base64.b64decode(event["body"]) == hello, "hello body changed in transit")
            check(event["peer_adnl_key"] == ia["adnl_key"], "hello from an unexpected peer")
            cb.ok("answer", {"incoming_id": event["incoming_id"], "body": b64(hello_body())})
        reply = ca.wait_reply(request_id, timeout=6)
        if reply.get("ok"):
            check(
                reply["result"]["peer_adnl_key"] == ib["adnl_key"],
                "identity changed across the restart",
            )
            return time.monotonic() - started
        check(reply.get("error") == "timeout", f"hello failed with {reply}")
        check(time.monotonic() - started < limit, f"no hello within {limit} s")


def case_reconnect(env):
    a = env.started("a")
    b = env.started("b")
    ca = env.client(a)
    cb = env.client(b)
    ia = info(ca)
    ib = info(cb)
    flap = UdpFlap(ib["port"])
    try:
        channel = ca.ok(
            "dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": flap.port}
        )["channel"]
        exchange_hello(ca, cb, ia, ib, channel)
        ca.ok("ping", {"channel": channel, "timeout_ms": 5000})
        # the path drops: two keepalives are missed, as the driver counts them
        flap.dropping = True
        for _ in range(2):
            check(
                ca.error("ping", {"channel": channel, "timeout_ms": 1000}) == "timeout",
                "ping across a drop",
            )
        check(flap.dropped > 0, "the drop discarded nothing")
        flap.dropping = False
        # one reset, then an authenticated ping: same identities, same address
        reset = ca.ok("reset", {"channel": channel, "timeout_ms": 5000})
        check(
            reset == {"local_adnl_key": ia["adnl_key"], "peer_adnl_key": ib["adnl_key"]},
            f"reset ids: {reset}",
        )
        seconds = ping_until_ok(ca, channel, ib["adnl_key"], 5)
        log(f"reconnect after a path drop: first ping in {seconds:.2f} s")
        exchange_hello(ca, cb, ia, ib, channel)
        send = ca.submit(
            "send",
            {
                "channel": channel,
                "body": b64(DELIVER_DOMAIN + os.urandom(4096)),
                "timeout_ms": 13000,
                "max_answer": 256,
            },
        )
        incoming = cb.event()
        cb.ok("answer", {"incoming_id": incoming["incoming_id"], "body": b64(b"stored")})
        check(ca.wait_reply(send).get("ok") is True, "RLDP2 send after the reconnect")

        # the peer process dies and comes back with the same key and port: the
        # native stack resends its full source once its idle reinit fires
        cb.close()
        b.kill()
        check(
            ca.error("ping", {"channel": channel, "timeout_ms": 1000}) == "timeout",
            "ping to a dead peer",
        )
        b.start(port=ib["port"])
        cb = env.client(b)
        check(info(cb)["adnl_key"] == ib["adnl_key"], "restarted peer changed identity")
        ca.ok("reset", {"channel": channel, "timeout_ms": 5000})
        # the restarted driver has chosen nobody yet: pings get no answer
        # until a hello it answers
        seconds = hello_until_ok(ca, cb, ia, ib, channel, 30)
        log(f"reconnect after a peer restart: first hello in {seconds:.2f} s")
        ping_until_ok(ca, channel, ib["adnl_key"], 5)

        # the control connection drops and comes back; the channel is gone,
        # a new dial to the same address works
        ca.close()
        ca = env.client(a)
        check(info(ca)["adnl_key"] == ia["adnl_key"], "identity after control reconnect")
        check(
            ca.error("ping", {"channel": channel, "timeout_ms": 1000}) == "closed",
            "a channel survived its control connection",
        )
        channel = ca.ok(
            "dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": flap.port}
        )["channel"]
        ca.ok("ping", {"channel": channel, "timeout_ms": 5000})
        exchange_hello(ca, cb, ia, ib, channel)
    finally:
        flap.close()


def case_channels(env):
    a, b, ca, cb, ia, ib, first = pair(env)
    second = ca.ok("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": ib["port"]})[
        "channel"
    ]
    check(second != first, "two dials returned one handle")
    check(ca.ok("close", {"channel": first}) == {}, "close")
    check(ca.ok("close", {"channel": first}) == {}, "close is not idempotent")
    check(
        ca.error("ping", {"channel": first, "timeout_ms": 1000}) == "closed",
        "ping on a closed channel",
    )
    ca.ok("ping", {"channel": second, "timeout_ms": 5000})
    exchange_hello(ca, cb, ia, ib, second)


# ---- refusals ----


def expect_refusal(car, label):
    try:
        car.start(port=0)
    except Failure:
        check(car.proc.returncode == 1, f"{label}: exit code {car.proc.returncode}, wanted 1")
        check(not os.path.exists(car.socket), f"{label}: a socket was created")
        return
    raise Failure(f"{label}: the sidecar started")


def case_bad_identity(env):
    good = env.started("good")
    good_key = open(good.key_file, "rb").read()
    check(len(good_key) == 36, "key file size")
    good.stop()

    short = env.sidecar("short")
    with open(short.key_file, "wb") as f:
        f.write(good_key[:35])
    os.chmod(short.key_file, 0o600)
    expect_refusal(short, "a 35-byte key file")

    long = env.sidecar("long")
    with open(long.key_file, "wb") as f:
        f.write(good_key + b"\x00")
    os.chmod(long.key_file, 0o600)
    expect_refusal(long, "a 37-byte key file")

    # a well-formed 36-byte key of another type (pk.aes)
    aes = env.sidecar("aes")
    with open(aes.key_file, "wb") as f:
        f.write(struct.pack("<i", PK_AES_TL_ID) + os.urandom(32))
    os.chmod(aes.key_file, 0o600)
    expect_refusal(aes, "a key file holding a non-Ed25519 key")

    wrong_type = env.sidecar("wrong-type")
    with open(wrong_type.key_file, "wb") as f:
        f.write(b"\x00\x00\x00\x00" + good_key[4:])
    os.chmod(wrong_type.key_file, 0o600)
    expect_refusal(wrong_type, "a key file of an unknown key type")

    readable = env.sidecar("readable")
    with open(readable.key_file, "wb") as f:
        f.write(good_key)
    os.chmod(readable.key_file, 0o640)
    expect_refusal(readable, "a group-readable key file")

    linked = env.sidecar("linked")
    os.symlink(good.key_file, linked.key_file)
    expect_refusal(linked, "a symlinked key file")

    open_dir = env.sidecar("open-dir")
    os.chmod(open_dir.dir, 0o755)
    expect_refusal(open_dir, "a socket directory others can read")

    # a private socket directory inside a directory others may write to
    # (not sticky) could be swapped by another user
    swappable = env.sidecar("swappable")
    parent = os.path.join(env.root, "open-parent")
    os.mkdir(parent)
    os.chmod(parent, 0o777)
    inner = os.path.join(parent, "inner")
    os.mkdir(inner, 0o700)
    swappable.dir = inner
    swappable.socket = os.path.join(inner, "control.sock")
    swappable.key_file = os.path.join(inner, "adnl.key")
    expect_refusal(swappable, "a socket directory under a directory others can write")
    # the same layout under a sticky directory is accepted
    os.chmod(parent, 0o1777)
    swappable.start(port=0)
    swappable.stop()

    linked_dir = env.sidecar("linked-dir")
    real = os.path.join(env.root, "real-dir")
    os.mkdir(real, 0o700)
    os.symlink(real, os.path.join(env.root, "dir-link"))
    linked_dir.socket = os.path.join(env.root, "dir-link", "control.sock")
    linked_dir.key_file = os.path.join(real, "adnl.key")
    expect_refusal(linked_dir, "a symlinked socket directory")

    # the same bytes, privately held, are accepted and give the same identity
    copy = env.sidecar("copy")
    with open(copy.key_file, "wb") as f:
        f.write(good_key)
    os.chmod(copy.key_file, 0o600)
    copy.start(port=0)
    good.start(port=0)
    check(
        info(env.client(copy))["adnl_key"] == info(env.client(good))["adnl_key"],
        "key file copy identity",
    )


def case_timeout(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    b.proc.send_signal(signal.SIGSTOP)
    try:
        started = time.monotonic()
        check(
            ca.error("ping", {"channel": channel, "timeout_ms": 1000}) == "timeout",
            "ping to a stopped peer",
        )
        elapsed = time.monotonic() - started
        # the native timeout answers, not the sidecar's backstop 1 s later
        check(0.8 <= elapsed <= 1.6, f"ping timeout took {elapsed:.2f} s for 1000 ms")
        check(
            ca.error(
                "query",
                {
                    "channel": channel,
                    "body": b64(hello_body()),
                    "timeout_ms": 1000,
                    "max_answer": HELLO_BYTES,
                },
            )
            == "timeout",
            "query to a stopped peer",
        )
        check(
            ca.error(
                "send",
                {
                    "channel": channel,
                    "body": b64(DELIVER_DOMAIN + b"e"),
                    "timeout_ms": 1500,
                    "max_answer": 256,
                },
            )
            == "timeout",
            "send to a stopped peer",
        )
    finally:
        b.proc.send_signal(signal.SIGCONT)
    deadline = time.monotonic() + 10
    while not ca.call("ping", {"channel": channel, "timeout_ms": 1000}).get("ok"):
        check(time.monotonic() < deadline, "no ping after the peer resumed")
    # an address where nothing listens never answers
    nobody = ca.ok("dial", {"peer_adnl_key": os.urandom(32).hex(), "ipv4": LOOPBACK, "port": 9})[
        "channel"
    ]
    check(ca.error("ping", {"channel": nobody, "timeout_ms": 500}) == "timeout", "ping to nobody")


def case_stranger(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    # a stranger's hello reaches the application, which discards it: the
    # stranger gets no answer at all, only its own timeout
    request_id = ca.submit(
        "query",
        {
            "channel": channel,
            "body": b64(hello_body()),
            "timeout_ms": 2000,
            "max_answer": HELLO_BYTES,
        },
    )
    event = cb.event()
    check(event["transport"] == "adnl", "stranger hello event")
    cb.ok("discard", {"incoming_id": event["incoming_id"]})
    check(
        cb.ok("discard", {"incoming_id": event["incoming_id"]}) == {}, "discard is not idempotent"
    )
    reply = ca.wait_reply(request_id, timeout=6)
    check(
        reply == {"version": 1, "id": request_id, "ok": False, "error": "timeout"},
        f"a discarded stranger hello was answered: {reply}",
    )
    check(
        cb.error("answer", {"incoming_id": event["incoming_id"], "body": b64(b"late")}) == "closed",
        "a discarded query accepted an answer",
    )
    # a query outside the forwarded domains never reaches the application
    # and is never answered
    request_id = ca.submit(
        "query",
        {
            "channel": channel,
            "body": b64(b"tos.other.v1\x00" + os.urandom(64)),
            "timeout_ms": 2000,
            "max_answer": 8192,
        },
    )
    cb.no_event(2.5)
    reply = ca.wait_reply(request_id, timeout=6)
    check(reply.get("error") == "timeout", f"an unknown-domain query was answered: {reply}")
    # an unanswered incoming query expires without an answer
    request_id = ca.submit(
        "query",
        {
            "channel": channel,
            "body": b64(hello_body()),
            "timeout_ms": 5000,
            "max_answer": HELLO_BYTES,
        },
    )
    event = cb.event()
    check(
        ca.wait_reply(request_id, timeout=8).get("error") == "timeout",
        "an ignored hello was answered",
    )
    time.sleep(13.5 - 5.0)
    check(
        cb.error("answer", {"incoming_id": event["incoming_id"], "body": b64(b"late")}) == "closed",
        "an incoming query outlived 13 s",
    )


def no_pong(client, channel, label):
    check(
        client.error("ping", {"channel": channel, "timeout_ms": 1000}) == "timeout",
        f"{label}: answered",
    )


def case_stranger_ping(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    c = env.started("c")
    cc = env.client(c)
    ic = info(cc)
    stranger = cc.ok(
        "dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": ib["port"]}
    )["channel"]
    # an authenticated peer the driver never chose gets no pong
    no_pong(cc, stranger, "a stranger's ping")
    # nor once its hello was discarded
    request_id = cc.submit(
        "query",
        {
            "channel": stranger,
            "body": b64(hello_body()),
            "timeout_ms": 2000,
            "max_answer": HELLO_BYTES,
        },
    )
    event = cb.event()
    check(event["peer_adnl_key"] == ic["adnl_key"], "stranger hello event")
    cb.ok("discard", {"incoming_id": event["incoming_id"]})
    check(
        cc.wait_reply(request_id, timeout=6).get("error") == "timeout",
        "a discarded hello was answered",
    )
    no_pong(cc, stranger, "a ping after a discarded hello")
    # the admitted peer is answered all along
    ca.ok("ping", {"channel": channel, "timeout_ms": 5000})
    # a peer the driver dialled is answered, until that channel closes
    to_c = cb.ok("dial", {"peer_adnl_key": ic["adnl_key"], "ipv4": LOOPBACK, "port": ic["port"]})[
        "channel"
    ]
    pong = cc.ok("ping", {"channel": stranger, "timeout_ms": 5000})
    check(pong["peer_adnl_key"] == ib["adnl_key"], "pong from the dialled side")
    cb.ok("close", {"channel": to_c})
    no_pong(cc, stranger, "a ping after the dialled channel closed")
    # with no control connection nobody is admitted
    cb.close()
    time.sleep(0.2)
    no_pong(ca, channel, "a ping while the driver is away")
    cb = env.client(b)
    no_pong(ca, channel, "a ping before the new driver chose the peer")
    exchange_hello(ca, cb, ia, ib, channel)
    ca.ok("ping", {"channel": channel, "timeout_ms": 5000})


def expect_stream_closed(car, raw, label):
    client = car.client()
    client.send_raw(raw)
    check(client.wait_closed(3), f"{label}: the stream stayed open")
    check(not client.replies and client.events.empty(), f"{label}: the sidecar replied")
    client.close()
    time.sleep(0.05)


def frame(text):
    body = text.encode() if isinstance(text, str) else text
    return struct.pack(">I", len(body)) + body


def case_conformance(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    ca.close()
    time.sleep(0.1)
    # a second concurrent control connection is closed at once
    first = a.client()
    first.ok("info")
    second = a.client()
    check(second.wait_closed(2), "a second concurrent control connection stayed open")
    first.ok("info")
    first.close()
    time.sleep(0.1)

    good = '{"version":1,"id":1,"op":"info","params":{}}'
    closing = [
        (struct.pack(">I", 0), "zero length"),
        (struct.pack(">I", MAX_FRAME + 1), "oversized length"),
        (frame("not json"), "not JSON"),
        (frame("[1]"), "not an object"),
        (frame('{"version":1,"id":1,"id":2,"op":"info","params":{}}'), "duplicate key"),
        (
            frame('{"version":1,"id":1,"op":"dial","params":{"port":1,"port":2}}'),
            "duplicate parameter key",
        ),
        (
            frame('{"version":1,"id":1,"op":"info","params":{},"extra":0}'),
            "unknown top-level field",
        ),
        (frame('{"version":1,"id":1,"op":"info"}'), "missing params"),
        (frame('{"version":2,"id":1,"op":"info","params":{}}'), "version 2"),
        (frame('{"version":1,"id":0,"op":"info","params":{}}'), "id 0"),
        (frame('{"version":1,"id":4294967296,"op":"info","params":{}}'), "id 2^32"),
        (frame('{"version":1,"id":01,"op":"info","params":{}}'), "noncanonical id"),
        (frame('{"version":1,"id":1,"op":"info","params":[]}'), "params not an object"),
        (frame(good + " {}"), "trailing data"),
        (frame(good)[:-3], "truncated frame"),
    ]
    for raw, label in closing:
        if label == "truncated frame":
            client = a.client()
            client.send_raw(struct.pack(">I", len(good)) + good.encode()[:-3])
            client.sock.shutdown(socket.SHUT_WR)
            check(
                client.wait_closed(3) and not client.replies,
                "truncated frame: replied or stayed open",
            )
            client.close()
            time.sleep(0.05)
            continue
        expect_stream_closed(a, raw, label)

    c = a.client()
    check(info(c)["adnl_key"] == ia["adnl_key"], "sidecar unusable after malformed frames")
    channel = c.ok("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": ib["port"]})[
        "channel"
    ]
    invalid = [
        ("nosuch", {}),
        ("info", {"x": 1}),
        ("ping", {"channel": channel.upper(), "timeout_ms": 1000}),
        ("ping", {"channel": channel[:-2], "timeout_ms": 1000}),
        ("ping", {"channel": channel, "timeout_ms": 0}),
        ("ping", {"channel": channel, "timeout_ms": 5001}),
        ("ping", {"channel": channel, "timeout_ms": "1000"}),
        ("ping", {"channel": channel, "timeout_ms": 1000.0}),
        ("ping", {"channel": channel}),
        ("query", {"channel": channel, "body": "QQ", "timeout_ms": 1000, "max_answer": 1}),
        ("query", {"channel": channel, "body": "QR==", "timeout_ms": 1000, "max_answer": 1}),
        ("query", {"channel": channel, "body": "", "timeout_ms": 1000, "max_answer": 1}),
        ("query", {"channel": channel, "body": "QQ==", "timeout_ms": 1000, "max_answer": 8193}),
        ("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": 0}),
        ("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": "e0000001", "port": 1}),
        ("dial", {"peer_adnl_key": ia["adnl_key"], "ipv4": LOOPBACK, "port": ia["port"]}),
        ("answer", {"incoming_id": 0, "body": "QQ=="}),
        ("discard", {"incoming_id": 4294967296}),
    ]
    for op, params in invalid:
        check(c.error(op, params) == "invalid", f"{op} {params} was not refused as invalid")
    check(
        c.error("ping", {"channel": "00" * 16, "timeout_ms": 1000}) == "closed", "unknown channel"
    )
    check(c.ok("close", {"channel": "00" * 16}) == {}, "close of an unknown channel")
    check(
        c.error("answer", {"incoming_id": 7, "body": "QQ=="}) == "closed",
        "answer to an unknown query",
    )
    check(c.ok("discard", {"incoming_id": 7}) == {}, "discard of an unknown query")
    # the public policy refuses loopback, test policy does not
    d = env.started("d", policy=None)
    cd = env.client(d)
    check(
        cd.error("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": LOOPBACK, "port": ib["port"]})
        == "invalid",
        "the public policy admitted loopback",
    )
    check(
        cd.error("dial", {"peer_adnl_key": ib["adnl_key"], "ipv4": "0a000001", "port": 1})
        == "invalid",
        "the public policy admitted a private address",
    )
    # a duplicate outstanding request id closes the stream
    nobody = c.ok("dial", {"peer_adnl_key": os.urandom(32).hex(), "ipv4": LOOPBACK, "port": 9})[
        "channel"
    ]
    c.submit("ping", {"channel": nobody, "timeout_ms": 3000}, request_id=900)
    c.submit("ping", {"channel": nobody, "timeout_ms": 3000}, request_id=900)
    check(c.wait_closed(3), "a duplicate outstanding id did not close the stream")
    check(900 not in c.replies, "a duplicate outstanding id was answered")


def case_bounded(env):
    a, b, ca, cb, ia, ib, channel = pair(env)
    ids = [
        ca.submit(
            "query",
            {
                "channel": channel,
                "body": b64(hello_body()),
                "timeout_ms": 3000,
                "max_answer": HELLO_BYTES,
            },
        )
        for _ in range(5)
    ]
    events = [cb.event() for _ in range(4)]
    cb.no_event(1.5)
    check(len({e["incoming_id"] for e in events}) == 4, "incoming ids are not unique")
    for e in events:
        cb.ok("discard", {"incoming_id": e["incoming_id"]})
    for request_id in ids:
        check(
            ca.wait_reply(request_id, timeout=6).get("error") == "timeout",
            "a bounded query was answered",
        )
    # 64 channels, then capacity
    for _ in range(63):
        ca.ok("dial", {"peer_adnl_key": os.urandom(32).hex(), "ipv4": LOOPBACK, "port": 9})
    check(
        ca.error("dial", {"peer_adnl_key": os.urandom(32).hex(), "ipv4": LOOPBACK, "port": 9})
        == "capacity",
        "a 65th channel was opened",
    )
    # 64 outstanding requests, then capacity
    nobody = None
    ca.ok("close", {"channel": channel})
    nobody = ca.ok("dial", {"peer_adnl_key": os.urandom(32).hex(), "ipv4": LOOPBACK, "port": 9})[
        "channel"
    ]
    pending = [ca.submit("ping", {"channel": nobody, "timeout_ms": 3000}) for _ in range(64)]
    check(
        ca.error("ping", {"channel": nobody, "timeout_ms": 3000}) == "capacity",
        "a 65th outstanding request was accepted",
    )
    for request_id in pending:
        check(ca.wait_reply(request_id, timeout=8).get("error") == "timeout", "outstanding ping")


CASES = {
    "identity": case_identity,
    "dial_ping": case_dial_ping,
    "hello": case_hello,
    "rldp_max": case_rldp_max,
    "keepalive": case_keepalive,
    "reconnect": case_reconnect,
    "channels": case_channels,
    "bad_identity": case_bad_identity,
    "timeout": case_timeout,
    "stranger": case_stranger,
    "stranger_ping": case_stranger_ping,
    "conformance": case_conformance,
    "bounded": case_bounded,
}


def default_binary():
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (os.path.join(here, "..", "build", "adnl", "tos-adnl-transport"),):
        if os.path.exists(candidate):
            return os.path.abspath(candidate)
    return "build/adnl/tos-adnl-transport"


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--binary", default=default_binary())
    parser.add_argument("--case", action="append", choices=sorted(CASES))
    parser.add_argument("--list", action="store_true")
    parser.add_argument("binary_positional", nargs="?")
    args = parser.parse_args()
    if args.list:
        print("\n".join(CASES))
        return 0
    binary = os.path.abspath(args.binary_positional or args.binary)
    if not os.access(binary, os.X_OK):
        print(f"not executable: {binary}", file=sys.stderr)
        return 2
    failed = []
    for name in args.case or list(CASES):
        env = Env(binary)
        started = time.monotonic()
        try:
            CASES[name](env)
            log(f"PASS {name} ({time.monotonic() - started:.1f} s)")
        except Failure as failure:
            log(f"FAIL {name}: {failure}")
            failed.append(name)
        finally:
            env.close()
    if failed:
        log(f"{len(failed)} failed: {', '.join(failed)}")
        return 1
    log("all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
