#!/usr/bin/env python3
"""Configurable SIEM log collector: tail files, listen for syslog, accept HTTP ingest.

Normalizes every incoming record into a common ECS-inspired JSON event and writes it
to a JSON Lines file, with optional HTTP webhook or RFC 5424 syslog forwarding.
Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import glob
import hmac
import json
import logging
import os
import queue
import re
import signal
import socket
import socketserver
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable

LOG = logging.getLogger("siem-collector")
HOSTNAME = socket.gethostname()

SYSLOG_SEVERITIES = {
    0: "EMERGENCY", 1: "ALERT", 2: "CRITICAL", 3: "ERROR",
    4: "WARNING", 5: "NOTICE", 6: "INFO", 7: "DEBUG",
}

RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) "
    r"(?P<pid>\S+) (?P<msgid>\S+) (?P<rest>.*)$"
)
RFC3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<tag>[^:]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$",
    re.DOTALL,
)
KV_RE = re.compile(r'(\w[\w.-]*)=("[^"]*"|\'[^\']*\'|\S+)')
AUTH_USER_RE = re.compile(
    r"(?:invalid user\s+|for (?!invalid user\b)|for user\s+|user\s+)(?P<user>[^\s,]+)"
)
AUTH_IP_RE = re.compile(r"\b(?:from|rhost=|src_ip=)\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)")
AUTH_HINT_RE = re.compile(
    r"failed password|accepted (?:password|publickey)|invalid user|authentication failure|"
    r"session (?:opened|closed)|sudo:|su:",
    re.IGNORECASE,
)


class ConfigError(ValueError):
    """Raised when the collector configuration is invalid."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def parse_timestamp(value: Any) -> str:
    """Best-effort conversion to an ISO 8601 UTC timestamp."""
    now = utc_now()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000.0 if value > 1e11 else float(value)
        try:
            return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return now.isoformat()
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            try:
                dt = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
            except ValueError:
                try:
                    dt = datetime.fromisoformat(text)
                except ValueError:
                    return now.isoformat()
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return now.isoformat()


def level_from_severity(severity: int) -> str:
    if severity <= 3:
        return "ERROR"
    if severity == 4:
        return "WARN"
    return "INFO"


def level_from_text(text: str) -> str | None:
    upper = text.upper()
    if any(word in upper for word in ("ERROR", "FAIL", "DENIED", "CRITICAL", "FATAL", "ALERT")):
        return "ERROR"
    if any(word in upper for word in ("WARN", "NOTICE", "REJECT")):
        return "WARN"
    return None


@dataclass
class RawRecord:
    source_name: str
    source_type: str
    payload: str
    fmt: str = "text"
    path: str = ""
    received_at: str = field(default_factory=utc_now_iso)


class Checkpoint:
    """Tracks per-file byte offsets so restarts do not replay old lines."""

    def __init__(self, path: Path):
        self.path = path
        self.entries: dict[str, dict[str, int]] = {}
        self._lock = threading.Lock()
        self.load()

    def load(self) -> None:
        if self.path.is_file():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.entries = data
            except (OSError, json.JSONDecodeError) as exc:
                LOG.warning("Could not read checkpoint %s: %s", self.path, exc)

    def get(self, key: str) -> dict[str, int] | None:
        with self._lock:
            return dict(self.entries[key]) if key in self.entries else None

    def set(self, key: str, offset: int, dev: int, ino: int, size: int) -> None:
        with self._lock:
            self.entries[key] = {"offset": offset, "dev": dev, "ino": ino, "size": size}

    def save(self) -> None:
        with self._lock:
            snapshot = dict(self.entries)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(snapshot, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)


def parse_syslog_line(line: str) -> dict[str, Any] | None:
    """Parse an RFC 5424 or RFC 3164 syslog line into structured fields."""
    match = RFC5424_RE.match(line)
    if match:
        pri = int(match.group("pri"))
        severity = pri % 8
        rest = match.group("rest")
        sd_match = re.match(r"((?:\[[^\]]*\])|-)(?:\s+(.*))?$", rest, re.DOTALL)
        sd = sd_match.group(1) if sd_match else "-"
        message = (sd_match.group(2) or "") if sd_match else rest
        return {
            "timestamp": parse_timestamp(match.group("ts")),
            "facility": pri // 8,
            "severity": severity,
            "severity_name": SYSLOG_SEVERITIES.get(severity, "UNKNOWN"),
            "level": level_from_severity(severity),
            "hostname": match.group("host"),
            "app": match.group("app"),
            "pid": match.group("pid"),
            "msgid": match.group("msgid"),
            "structured_data": sd,
            "message": message.strip(),
        }

    match = RFC3164_RE.match(line)
    if match:
        pri = int(match.group("pri"))
        severity = pri % 8
        return {
            "timestamp": parse_timestamp(match.group("ts")),
            "facility": pri // 8,
            "severity": severity,
            "severity_name": SYSLOG_SEVERITIES.get(severity, "UNKNOWN"),
            "level": level_from_severity(severity),
            "hostname": match.group("host"),
            "app": match.group("tag").strip(),
            "pid": match.group("pid") or "",
            "message": match.group("msg").strip(),
        }
    return None


def normalize_record(record: RawRecord, max_raw_bytes: int = 8192) -> dict[str, Any]:
    """Convert one raw record into the common SIEM event schema."""
    event: dict[str, Any] = {
        "timestamp": record.received_at,
        "collected_at": utc_now_iso(),
        "source_type": record.source_type,
        "source_name": record.source_name,
        "source_host": HOSTNAME,
        "event_type": "generic",
        "message": "",
        "fields": {},
    }
    if record.path:
        event["source_path"] = record.path

    raw = record.payload.strip()
    if raw:
        event["raw"] = raw[:max_raw_bytes]

    parsed: dict[str, Any] | None = None
    if record.fmt == "json" or (record.source_type == "http" and raw.startswith(("{", "["))):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None

    if isinstance(parsed, dict):
        ts_keys = [k for k in ("@timestamp", "timestamp", "ts", "time", "event_time") if k in parsed]
        if ts_keys:
            event["timestamp"] = parse_timestamp(parsed[ts_keys[0]])
        msg = parsed.get("message") or parsed.get("msg") or parsed.get("event")
        if parsed.get("event_type") == "alert" and isinstance(parsed.get("alert"), dict):
            # Suricata eve.json alert format.
            event["event_type"] = "alert"
            alert = parsed["alert"]
            event["message"] = str(alert.get("signature") or msg or "Suricata alert")
            event["fields"] = {
                k: parsed[k]
                for k in ("src_ip", "dest_ip", "src_port", "dest_port", "proto",
                          "flow_id", "pcap_cnt", "event_type")
                if k in parsed
            }
            event["fields"].update({
                k: alert[k]
                for k in ("signature", "signature_id", "category", "severity", "action", "gid")
                if k in alert
            })
        else:
            event["event_type"] = str(parsed.get("event_type") or parsed.get("type") or "generic")
            event["message"] = str(msg) if msg is not None else json.dumps(parsed, sort_keys=True)[:2048]
            event["fields"] = {
                k: v for k, v in parsed.items()
                if k not in ts_keys and k not in ("message", "msg")
            }
        level = parsed.get("level") or parsed.get("severity")
        if isinstance(level, str):
            event["level"] = level.upper()
        elif isinstance(level, (int, float)):
            event["level"] = level_from_severity(int(level))
    else:
        if isinstance(parsed, list):
            event["message"] = raw[:2048]
            event["fields"] = {"item_count": len(parsed)}
        elif record.fmt == "syslog" or raw.startswith("<"):
            syslog = parse_syslog_line(raw)
            if syslog:
                event["timestamp"] = syslog.pop("timestamp")
                event["level"] = syslog.pop("level")
                event["event_type"] = "syslog"
                event["message"] = syslog.pop("message")
                event["fields"] = syslog
            else:
                event["message"] = raw[:2048]
        else:
            event["message"] = raw[:2048]
            pairs = {key: val.strip('"\'') for key, val in KV_RE.findall(raw)}
            is_auth = bool(AUTH_HINT_RE.search(raw)) or any(
                k in pairs for k in ("user", "rhost", "src_ip")
            )
            if is_auth:
                event["event_type"] = "auth"
                user_match = AUTH_USER_RE.search(raw)
                ip_match = AUTH_IP_RE.search(raw)
                if user_match and "user" not in pairs:
                    pairs["user"] = user_match.group("user")
                if ip_match and "src_ip" not in pairs:
                    pairs["src_ip"] = ip_match.group("ip")
            if pairs:
                event["fields"] = pairs
            detected = level_from_text(raw)
            if detected:
                event["level"] = detected
    return event


class JsonlSink:
    """Append normalized events as JSON Lines, with optional size-based rotation."""

    def __init__(self, cfg: dict[str, Any], base_dir: Path):
        self.path = (base_dir / cfg["path"]).resolve()
        self.max_bytes = int(cfg.get("max_bytes", 0))
        self.backup_count = int(cfg.get("backup_count", 3))
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _rotate(self) -> None:
        for index in range(self.backup_count, 0, -1):
            src = self.path.with_name(f"{self.path.name}.{index}")
            dst = self.path.with_name(f"{self.path.name}.{index + 1}")
            if src.exists():
                src.replace(dst)
        self.path.replace(self.path.with_name(f"{self.path.name}.1"))

    def write(self, event: dict[str, Any]) -> None:
        line = (json.dumps(event, sort_keys=True) + "\n").encode("utf-8")
        with self._lock:
            if self.max_bytes > 0 and self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
                self._rotate()
            with self.path.open("ab") as handle:
                handle.write(line)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


class HttpSink:
    """Batch-POST normalized events to an HTTP endpoint."""

    def __init__(self, cfg: dict[str, Any]):
        self.url = cfg["url"]
        self.batch_size = max(1, int(cfg.get("batch_size", 50)))
        self.timeout = float(cfg.get("timeout", 5.0))
        self.headers = {"Content-Type": "application/json"}
        self.headers.update(cfg.get("headers", {}))
        self.flush_interval = float(cfg.get("flush_interval", 5.0))
        self._lock = threading.Lock()
        self._buffer: list[dict[str, Any]] = []
        self._last_flush = time.monotonic()
        self.errors = 0

    def write(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._buffer.append(event)
            if len(self._buffer) >= self.batch_size:
                self._flush_locked()

    def maybe_flush(self) -> None:
        if time.monotonic() - self._last_flush >= self.flush_interval:
            self.flush()

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        if not self._buffer:
            return
        batch, self._buffer = self._buffer, []
        self._last_flush = time.monotonic()
        body = json.dumps(batch).encode("utf-8")
        try:
            req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout):
                pass
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self.errors += 1
            LOG.warning("HTTP sink %s failed (%s): %s", self.url, type(exc).__name__, exc)

    def close(self) -> None:
        self.flush()


class SyslogSink:
    """Forward normalized events as RFC 5424 syslog messages."""

    def __init__(self, cfg: dict[str, Any]):
        self.protocol = cfg.get("protocol", "udp").lower()
        self.host = cfg.get("host", "127.0.0.1")
        self.port = int(cfg.get("port", 5515))
        self.facility = int(cfg.get("facility", 16))  # local0 by default
        self.timeout = float(cfg.get("timeout", 5.0))
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self.errors = 0

    def _socket(self) -> socket.socket:
        if self._sock is None:
            if self.protocol == "udp":
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            else:
                self._sock = socket.create_connection((self.host, self.port), self.timeout)
        return self._sock

    def write(self, event: dict[str, Any]) -> None:
        level = str(event.get("level", "INFO")).upper()
        severity = {"ERROR": 3, "WARN": 4, "WARNING": 4}.get(level, 6)
        ts = event.get("timestamp", utc_now_iso())
        body = json.dumps(event, sort_keys=True)
        packet = f"<{self.facility * 8 + severity}>1 {ts} {HOSTNAME} siem-collector - - - {body}\n".encode("utf-8")
        with self._lock:
            try:
                sock = self._socket()
                if self.protocol == "udp":
                    sock.sendto(packet, (self.host, self.port))
                else:
                    sock.sendall(packet)
            except OSError as exc:
                self.errors += 1
                LOG.warning("Syslog sink %s:%s failed: %s", self.host, self.port, exc)
                if self._sock:
                    self._sock.close()
                    self._sock = None

    def flush(self) -> None:
        pass

    def close(self) -> None:
        with self._lock:
            if self._sock:
                self._sock.close()
                self._sock = None


class FileTailer:
    """Poll configured files/globs and emit new complete lines with checkpointing."""

    def __init__(self, configs: Iterable[dict[str, Any]], enqueue: Callable[[RawRecord], bool],
                 checkpoint: Checkpoint):
        self.specs = list(configs)
        self.enqueue = enqueue
        self.checkpoint = checkpoint
        self._warned: set[str] = set()

    def poll(self) -> int:
        emitted = 0
        for spec in self.specs:
            pattern = str(spec["path"])
            matches = sorted(glob.glob(pattern)) if glob.has_magic(pattern) else [pattern]
            for path_str in matches:
                emitted += self._tail_one(spec, path_str)
            if not matches and pattern not in self._warned:
                self._warned.add(pattern)
                LOG.warning("No files match source %s path %s", spec["name"], pattern)
            elif matches:
                self._warned.discard(pattern)
        return emitted

    def _tail_one(self, spec: dict[str, Any], path_str: str) -> int:
        try:
            info = os.stat(path_str)
        except OSError:
            return 0
        if not stat.S_ISREG(info.st_mode):
            return 0
        key = os.path.abspath(path_str)
        state = self.checkpoint.get(key)
        if state is None:
            offset = info.st_size if spec.get("read_from", "beginning") == "end" else 0
        elif state.get("dev") != info.st_dev or state.get("ino") != info.st_ino or info.st_size < state.get("offset", 0):
            # File was rotated or truncated: start at the beginning of the new file.
            offset = 0
        else:
            offset = state["offset"]
        if info.st_size <= offset:
            return 0

        try:
            with open(path_str, "rb") as handle:
                handle.seek(offset)
                data = handle.read(info.st_size - offset)
        except OSError as exc:
            LOG.warning("Could not read %s: %s", path_str, exc)
            return 0

        lines = data.split(b"\n")[:-1]  # exclude the last (possibly incomplete) line
        advanced = 0
        fmt = spec.get("format", "text")
        for line in lines:
            if not line:
                advanced += 1
                continue
            record = RawRecord(
                source_name=spec["name"],
                source_type="file",
                payload=line.decode("utf-8", errors="replace"),
                fmt=fmt,
                path=path_str,
            )
            if not self.enqueue(record):
                break
            advanced += len(line) + 1
        new_offset = offset + advanced
        self.checkpoint.set(key, new_offset, info.st_dev, info.st_ino, info.st_size)
        return advanced > 0


class SyslogListener:
    """Background UDP/TCP syslog listener feeding the collector queue."""

    def __init__(self, spec: dict[str, Any], enqueue: Callable[[RawRecord], bool]):
        self.spec = spec
        self.enqueue = enqueue
        self.protocol = spec.get("protocol", "udp").lower()
        self.host = spec.get("host", "127.0.0.1")
        self.port = int(spec["port"])
        self.max_bytes = int(spec.get("max_bytes", 65535))
        self.running = False
        self.server: socketserver.BaseServer | None = None
        self.thread: threading.Thread | None = None

    def _build_server(self) -> None:
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                if outer.protocol == "udp":
                    data, _sock = self.request
                    self._emit(data.decode("utf-8", errors="replace"))
                else:
                    buf = b""
                    while not outer.stopped:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            self._emit(line.decode("utf-8", errors="replace"))
                            if outer.stopped:
                                return
                        if len(buf) > outer.max_bytes:
                            LOG.warning("Dropping oversized syslog TCP line from %s", self.client_address)
                            buf = b""

            def _emit(self, line: str) -> None:
                line = line.strip()
                if line:
                    outer.enqueue(RawRecord(
                        source_name=outer.spec["name"],
                        source_type="syslog",
                        payload=line,
                        fmt="syslog",
                        path=f"{outer.protocol}://{self.client_address[0]}:{self.client_address[1]}",
                    ))

        class Server(socketserver.ThreadingUDPServer if self.protocol == "udp"
                     else socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server((self.host, self.port), Handler)

    @property
    def stopped(self) -> bool:
        return not self.running

    def start(self) -> None:
        if self.running:
            return
        self._build_server()
        self.running = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.2},
                                       name=f"syslog-{self.spec['name']}", daemon=True)
        self.thread.start()
        LOG.info("Syslog listener %s on %s:%d/%s", self.spec["name"], self.host, self.port, self.protocol)

    def stop(self) -> None:
        if not self.running or self.server is None:
            return
        self.running = False
        self.server.shutdown()
        self.server.server_close()


class HttpListener:
    """Background HTTP ingest endpoint accepting JSON objects/arrays or NDJSON/text."""

    def __init__(self, spec: dict[str, Any], enqueue: Callable[[RawRecord], bool]):
        self.spec = spec
        self.enqueue = enqueue
        self.host = spec.get("host", "127.0.0.1")
        self.port = int(spec["port"])
        self.path = spec.get("path", "/ingest")
        self.token = spec.get("token", "")
        self.max_body = int(spec.get("max_body_bytes", 1048576))
        self.running = False
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def _build_server(self) -> None:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                LOG.debug("http %s: " + fmt, self.client_address[0], *args)

            def _respond(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._respond(200, {"status": "ok"})
                else:
                    self._respond(404, {"error": "not found"})

            def do_POST(self) -> None:
                if self.path != outer.path:
                    self._respond(404, {"error": "not found"})
                    return
                if outer.token and not hmac.compare_digest(
                    self.headers.get("X-Siem-Token", ""), outer.token
                ):
                    self._respond(401, {"error": "unauthorized"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._respond(400, {"error": "invalid Content-Length"})
                    return
                if length <= 0 or length > outer.max_body:
                    self._respond(413 if length > outer.max_body else 400,
                                  {"error": "invalid body size"})
                    return
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                records = outer._split_body(body)
                accepted = 0
                for payload in records:
                    if not outer.enqueue(RawRecord(
                        source_name=outer.spec["name"],
                        source_type="http",
                        payload=payload,
                        fmt="json",
                        path=f"{outer.path}",
                    )):
                        self._respond(503, {"error": "collector queue full", "accepted": accepted})
                        return
                    accepted += 1
                self._respond(202, {"accepted": accepted})

        self.server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.server.daemon_threads = True

    @staticmethod
    def _split_body(body: str) -> list[str]:
        body = body.strip()
        if not body:
            return []
        try:
            decoded = json.loads(body)
        except json.JSONDecodeError:
            decoded = None
        if isinstance(decoded, list):
            return [json.dumps(item) if isinstance(item, (dict, list)) else str(item)
                    for item in decoded]
        if isinstance(decoded, dict):
            return [body]
        return [line.strip() for line in body.splitlines() if line.strip()]

    def start(self) -> None:
        if self.running:
            return
        self._build_server()
        self.running = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.2},
                                       name=f"http-{self.spec['name']}", daemon=True)
        self.thread.start()
        LOG.info("HTTP listener %s on http://%s:%d%s", self.spec["name"], self.host, self.port, self.path)

    def stop(self) -> None:
        if not self.running or self.server is None:
            return
        self.running = False
        self.server.shutdown()
        self.server.server_close()


class Collector:
    def __init__(self, config: dict[str, Any], base_dir: Path):
        self.config = config
        self.base_dir = base_dir
        self.queue: queue.Queue[RawRecord] = queue.Queue(int(config.get("queue_size", 10000)))
        self.stop_event = threading.Event()
        self.max_raw_bytes = int(config.get("max_raw_bytes", 8192))
        self.workers = max(1, int(config.get("workers", 2)))
        checkpoint_path = (base_dir / config.get("state_file", "state/collector.state.json")).resolve()
        self.checkpoint = Checkpoint(checkpoint_path)

        self.sinks: list[Any] = []
        for sink_cfg in config.get("sinks", []):
            if not sink_cfg.get("enabled", True):
                continue
            kind = sink_cfg["type"]
            if kind == "jsonl":
                self.sinks.append(JsonlSink(sink_cfg, base_dir))
            elif kind == "http":
                self.sinks.append(HttpSink(sink_cfg))
            elif kind == "syslog":
                self.sinks.append(SyslogSink(sink_cfg))
            else:
                raise ConfigError(f"Unknown sink type: {kind}")

        file_specs = [s for s in config.get("sources", [])
                      if s.get("enabled", True) and s["type"] == "file"]
        self.tailer = FileTailer(file_specs, self.enqueue, self.checkpoint)
        self.listeners: list[SyslogListener | HttpListener] = []
        for src in config.get("sources", []):
            if not src.get("enabled", True):
                continue
            if src["type"] == "syslog":
                self.listeners.append(SyslogListener(src, self.enqueue))
            elif src["type"] == "http":
                self.listeners.append(HttpListener(src, self.enqueue))
            elif src["type"] != "file":
                raise ConfigError(f"Unknown source type: {src['type']}")

        self._worker_threads: list[threading.Thread] = []
        self.events = 0
        self.errors = 0
        self._shutdown_done = False
        self._lock = threading.Lock()

    def enqueue(self, record: RawRecord) -> bool:
        try:
            self.queue.put(record, block=True, timeout=1.0)
            return True
        except queue.Full:
            LOG.warning("Collector queue full; dropping/leaving record from %s", record.source_name)
            return False

    def _worker(self) -> None:
        while True:
            record = self.queue.get()
            try:
                if record is None:
                    return
                event = normalize_record(record, self.max_raw_bytes)
                for sink in self.sinks:
                    try:
                        sink.write(event)
                    except Exception as exc:  # noqa: BLE001 - keep other sinks alive
                        with self._lock:
                            self.errors += 1
                        LOG.warning("Sink %s failed: %s", type(sink).__name__, exc)
                with self._lock:
                    self.events += 1
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self.errors += 1
                LOG.warning("Failed to normalize record from %s: %s", record.source_name, exc)
            finally:
                self.queue.task_done()

    def _start_workers(self) -> None:
        for i in range(self.workers):
            t = threading.Thread(target=self._worker, name=f"worker-{i}", daemon=True)
            t.start()
            self._worker_threads.append(t)

    def _drain(self, timeout: float = 10.0) -> None:
        done = threading.Event()
        t = threading.Thread(target=lambda: (self.queue.join(), done.set()), daemon=True)
        t.start()
        done.wait(timeout)

    def _shutdown(self) -> None:
        if self._shutdown_done:
            return
        self._shutdown_done = True
        for listener in self.listeners:
            listener.stop()
        self._drain()
        for _ in self._worker_threads:
            self.queue.put(None)
        for t in self._worker_threads:
            t.join(timeout=2.0)
        for sink in self.sinks:
            sink.close()
        self.checkpoint.save()

    def run_once(self) -> int:
        """Read all currently available file data, drain, and exit."""
        self._start_workers()
        try:
            self.tailer.poll()
            self._drain()
        finally:
            self._shutdown()
            self._log_stats(final=True)
        return self.events

    def run_forever(self, stats_interval: float = 60.0) -> None:
        self._start_workers()
        for listener in self.listeners:
            listener.start()
        poll_interval = float(self.config.get("poll_interval", 1.0))
        last_stats = time.monotonic()
        try:
            while not self.stop_event.is_set():
                self.tailer.poll()
                for sink in self.sinks:
                    if hasattr(sink, "maybe_flush"):
                        sink.maybe_flush()
                self.checkpoint.save()
                if time.monotonic() - last_stats >= stats_interval:
                    self._log_stats()
                    last_stats = time.monotonic()
                self.stop_event.wait(poll_interval)
        except KeyboardInterrupt:
            self.stop_event.set()
        finally:
            self._shutdown()
            self._log_stats(final=True)

    def _log_stats(self, final: bool = False) -> None:
        prefix = "Final" if final else "Stats"
        LOG.info("%s: events=%d errors=%d queued=%d", prefix, self.events, self.errors, self.queue.qsize())


def load_config(path: Path) -> dict[str, Any]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Cannot load config {path}: {exc}") from exc
    if not isinstance(config, dict):
        raise ConfigError("Config root must be a JSON object")
    sources = config.get("sources", [])
    sinks = config.get("sinks", [])
    if not isinstance(sources, list) or not isinstance(sinks, list):
        raise ConfigError("'sources' and 'sinks' must be lists")
    for src in sources:
        if not isinstance(src, dict) or "name" not in src or "type" not in src:
            raise ConfigError("Each source requires 'name' and 'type'")
        if src["type"] == "file" and "path" not in src:
            raise ConfigError(f"File source {src['name']} requires 'path'")
        if src["type"] == "syslog" and "port" not in src:
            raise ConfigError(f"Syslog source {src['name']} requires 'port'")
        if src["type"] == "http" and "port" not in src:
            raise ConfigError(f"HTTP source {src['name']} requires 'port'")
    for sink in sinks:
        if not isinstance(sink, dict) or "type" not in sink:
            raise ConfigError("Each sink requires 'type'")
        if sink["type"] == "jsonl" and "path" not in sink:
            raise ConfigError("JSONL sink requires 'path'")
        if sink["type"] == "http" and "url" not in sink:
            raise ConfigError("HTTP sink requires 'url'")
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect and normalize logs from multiple sources for a SIEM")
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("config.json"),
                        help="Path to JSON config (default: config.json next to this script)")
    parser.add_argument("--once", action="store_true",
                        help="Read available file data once and exit (no network listeners)")
    parser.add_argument("--validate", action="store_true", help="Validate config and exit")
    parser.add_argument("--stats-interval", type=float, default=60.0)
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    args = parser.parse_args(argv)

    logging.basicConfig(level=getattr(logging, args.log_level),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    def _stop_on_term(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _stop_on_term)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        LOG.error("%s", exc)
        return 2

    if args.validate:
        srcs = [f"{s['name']}({s['type']})" for s in config.get("sources", []) if s.get("enabled", True)]
        snks = [f"{s['type']}" for s in config.get("sinks", []) if s.get("enabled", True)]
        print(f"Config OK: sources={', '.join(srcs) or 'none'}; sinks={', '.join(snks) or 'none'}")
        return 0

    collector = Collector(config, args.config.resolve().parent)
    if args.once:
        collector.run_once()
    else:
        collector.run_forever(stats_interval=args.stats_interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
