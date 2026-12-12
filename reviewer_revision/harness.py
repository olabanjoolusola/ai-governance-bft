"""Isolated local HTTP-process harness; never touches legacy data or keys."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import httpx

from reviewer_revision.bootstrap import init_runtime, isolated_run, write_json
from reviewer_revision.crypto import canonical
from reviewer_revision.profiles import VALIDATORS


PROJECT = Path(__file__).resolve().parent.parent


def unused_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class Server:
    def __init__(self, name, module, env, log, port=None):
        self.name, self.module, self.env, self.log = name, module, env, log
        self.port = port or unused_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.process = None

    def start(self):
        if self.process and self.process.poll() is None:
            return
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with self.log.open("ab") as stream:
            self.process = subprocess.Popen([sys.executable, "-m", "uvicorn", self.module, "--factory", "--host", "127.0.0.1", "--port", str(self.port), "--log-level", "warning", "--no-access-log"], cwd=PROJECT, env={**os.environ, **self.env, "PYTHONUNBUFFERED": "1"}, stdout=stream, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        with httpx.Client(timeout=1, trust_env=False) as client:
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    break
                try:
                    if client.get(self.url + "/health").status_code == 200:
                        return
                except httpx.RequestError:
                    pass
                time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"{self.name} startup failed; {self.log.read_text()[-6000:]}")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)


class Deployment:
    def __init__(self, runtime: Path):
        self.root = runtime
        self.base = runtime / "validator-base"
        self.trust = init_runtime(self.base)
        self.validators = {}
        self.proxy = None
        self.fault_file = runtime / "network_faults.json"
        self.servers = []

    def __enter__(self):
        try:
            for name in VALIDATORS:
                server = Server(name, "reviewer_revision.services:make_app", {
                    "REVISION_ROLE": "validator", "REVISION_VALIDATOR_ID": name,
                    "REVISION_MULTI_LEDGER_LAB": "1",
                    "REVISION_TRUST_PATH": str(self.base / "public/trust.json"),
                    "REVISION_KEY_PATH": str(self.base / "validators" / name / "private_key.pem"),
                    "REVISION_DB_PATH": str(self.base / "validators" / name / "votes.sqlite3"),
                }, self.root / "logs" / f"{name}.log")
                self.servers.append(server)
                server.start()
                self.validators[name] = server
            self.set_faults(0, 0)
            routes = {name: value.url for name, value in self.validators.items()}
            self.proxy = Server("proxy", "reviewer_revision.network:make_app", {"REVISION_PROXY_ROUTES": canonical(routes).decode(), "REVISION_FAULT_FILE": str(self.fault_file)}, self.root / "logs" / "proxy.log")
            self.servers.append(self.proxy)
            self.proxy.start()
            return self
        except BaseException:
            self.close()
            raise

    def set_faults(self, latency_ms, jitter_ms, *, blocked=(), drop_ppm=0, seed=0, overrides=None):
        settings = {name: {"latency_ms": latency_ms, "jitter_ms": jitter_ms, "blocked": name in blocked, "drop_ppm": drop_ppm} for name in VALIDATORS}
        for name, changes in (overrides or {}).items():
            settings[name].update(changes)
        temporary = self.fault_file.with_suffix(".tmp")
        write_json(temporary, {"seed": seed, "validators": settings})
        temporary.replace(self.fault_file)

    def new_run(self, label: str, profile: str, *, via_proxy=True, timeout=2.0, witness=True, attacks=None):
        path = self.root / "runs" / label
        trust, policy = isolated_run(path, self.trust, profile)
        routes = {name: self.proxy.url + "/" + name if via_proxy else server.url for name, server in self.validators.items()}
        shared = {"REVISION_TRUST_PATH": str(path / "public/trust.json"), "REVISION_POLICY_PATH": str(path / "public/policy.json")}
        malicious_servers = {}
        try:
            for identifier, mode in (attacks or {}).items():
                if identifier not in VALIDATORS or mode not in ("force-approve", "wrong-record", "wrong-key"):
                    raise ValueError("Unknown laboratory adversary")
                server = Server(label + "-attack-" + identifier, "reviewer_revision.attack_lab:make_app", {**shared, "REVISION_VALIDATOR_ID": identifier, "REVISION_ATTACK_MODE": mode, "REVISION_KEY_PATH": str(self.base / "validators" / identifier / "private_key.pem")}, path / f"attack-{identifier}.log")
                malicious_servers[identifier] = server
                server.start()
                routes[identifier] = server.url
        except BaseException:
            for server in malicious_servers.values():
                server.stop()
            raise
        coordinator = Server(label + "-coordinator", "reviewer_revision.services:make_app", {**shared, "REVISION_ROLE": "coordinator", "REVISION_KEY_PATH": str(path / "issuer/private_key.pem"), "REVISION_DB_PATH": str(path / "issuer/governance.sqlite3"), "REVISION_VALIDATOR_URLS": canonical(routes).decode(), "REVISION_TIMEOUT_SECONDS": str(timeout)}, path / "coordinator.log")
        witness_server = None
        try:
            coordinator.start()
            if witness:
                witness_server = Server(label + "-witness", "reviewer_revision.services:make_app", {**shared, "REVISION_ROLE": "witness", "REVISION_KEY_PATH": str(path / "witness/private_key.pem"), "REVISION_DB_PATH": str(path / "witness/checkpoints.sqlite3")}, path / "witness.log")
                witness_server.start()
            return Run(path, trust, policy, coordinator, witness_server, malicious_servers)
        except BaseException:
            coordinator.stop()
            if witness_server:
                witness_server.stop()
            for server in malicious_servers.values():
                server.stop()
            raise

    def close(self):
        for server in reversed(self.servers):
            server.stop()

    def __exit__(self, *args):
        self.close()


class Run:
    def __init__(self, path, trust, policy, coordinator, witness, malicious_servers=None):
        self.path, self.trust, self.policy, self.coordinator, self.witness = path, trust, policy, coordinator, witness
        self.malicious_servers = malicious_servers or {}

    @property
    def url(self):
        return self.coordinator.url

    def export(self, client):
        response = client.get(self.url + "/ledger", timeout=60)
        response.raise_for_status()
        return response.json()

    def anchor(self, client, export):
        if self.witness is None:
            raise RuntimeError("No witness service in this run")
        response = client.post(self.witness.url + "/checkpoints", json={"blocks": export["blocks"], "credentials": export["credentials"]}, timeout=120)
        response.raise_for_status()
        return response.json()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if self.witness:
            self.witness.stop()
        self.coordinator.stop()
        for server in self.malicious_servers.values():
            server.stop()
