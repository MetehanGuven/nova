"""Pinned TLS + job HMAC. One attempt file survives worker restart; no retries."""
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import time


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def clock():
    # Linux BOOTTIME includes suspended time.
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def worker_identity():
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    stat = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    return {"guest_boot_id": boot, "pid": os.getpid(), "process_start_time": int(stat[19])}


class AuthorityUnavailable(RuntimeError):
    pass


class LiveSendDecision:
    def __init__(self, config_path, envelope):
        path = Path(config_path)
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_size > 8192:
            raise AuthorityUnavailable("Unsafe authority bootstrap")
        self.config = json.loads(path.read_text())
        self.path, self.envelope = path, envelope
        self.used = False
        self.fresh_until = 0
        self.failure_stage = "bootstrap"
        self.failure_type = None

    def is_fresh(self):
        return clock() <= self.fresh_until and not Path(self.config["cancel_marker"]).exists()

    def wait_for_activation(self):
        config = self.config
        deadline = clock() + 20
        if config.get("activation"):
            self.failure_stage = "activation"
            while not Path(config["activation"]).exists():
                if clock() > deadline or Path(config["cancel_marker"]).exists():
                    raise AuthorityUnavailable("Worker activation unavailable")
                time.sleep(0.05)
            try:
                activation = json.loads(Path(config["activation"]).read_text())
            except Exception as exc:
                self.failure_type = type(exc).__name__
                raise AuthorityUnavailable("Worker activation unreadable") from None
            signature = activation.pop("signature", "")
            expected = hmac.new(bytes.fromhex(config["key"]), canonical(activation), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature, expected):
                self.failure_type = "signature_mismatch"
                raise AuthorityUnavailable("Worker activation mismatch")
            if activation != {"job_id": config["job_id"], **worker_identity()}:
                self.failure_type = "identity_mismatch"
                raise AuthorityUnavailable("Worker activation mismatch")

    def __call__(self):
        if self.used:
            raise AuthorityUnavailable("Decision cannot be reused")
        self.used = True
        # Durable before contacting host; crash/restart must never retry.
        fd = os.open(str(self.path) + ".attempt", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("attempted; outcome may be unknown\n"); f.flush(); os.fsync(f.fileno())
        config = self.config
        if (config["request_id"] != self.envelope.request_id or config["contract_hash"] != self.envelope.contract_hash
                or config["max_age_ms"] != 500):
            raise AuthorityUnavailable("Bootstrap binding mismatch")
        if Path(config["cancel_marker"]).exists():
            raise AuthorityUnavailable("Job cancelled")
        self.wait_for_activation()
        # TLS authentication occurs before the 500ms consume-to-write window.
        context = ssl.create_default_context(cafile=config["certificate"])
        connection = http.client.HTTPSConnection(config["host"], config["port"], context=context, timeout=5)
        try:
            self.failure_stage = "tls_connect"
            connection.connect()
            connection.sock.settimeout(2)
            data = {"job_id": config["job_id"], "host_epoch": config["host_epoch"],
                    "request_id": self.envelope.request_id, "contract_hash": self.envelope.contract_hash,
                    "nonce": secrets.token_hex(32), **worker_identity()}
            data["signature"] = hmac.new(bytes.fromhex(config["key"]), canonical(data), hashlib.sha256).hexdigest()
            start = clock()
            self.failure_stage = "consume"
            connection.request("POST", "/consume", body=canonical(data), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(8193)
            if response.status != 200 or len(raw) > 8192:
                raise AuthorityUnavailable("Malformed decision")
            answer = json.loads(raw)
            self.failure_stage = "decision"
            if (not answer.get("allowed") or any(answer.get(k) != data[k] for k in ("nonce", "host_epoch", "request_id", "contract_hash"))
                    or (clock() - start) * 1000 > config["max_age_ms"] or Path(config["cancel_marker"]).exists()):
                raise AuthorityUnavailable("No fresh send decision")
            self.fresh_until = start + config["max_age_ms"] / 1000
        except Exception as exc:
            self.failure_type = type(exc).__name__
            raise AuthorityUnavailable("Live authority denied or unavailable") from None
        finally:
            connection.close()
