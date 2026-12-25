#!/usr/bin/env python3
"""Standard-library unit and integration tests for siem_collector."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import siem_collector as sc


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_events(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class NormalizationTests(unittest.TestCase):
    def test_suricata_eve_alert(self):
        fixture = Path(__file__).resolve().parent.parent / "suricata-practice-lab" / "output" / "eve.json"
        if fixture.is_file():
            lines = [line for line in fixture.read_text(encoding="utf-8").splitlines() if '"alert"' in line]
            payload = lines[0] if lines else '{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert","src_ip":"10.10.0.10","dest_ip":"10.10.0.20","alert":{"signature":"LAB TEST"}}'
        else:
            payload = '{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert","src_ip":"10.10.0.10","dest_ip":"10.10.0.20","alert":{"signature":"LAB TEST","signature_id":1000001}}'
        event = sc.normalize_record(sc.RawRecord("eve", "file", payload, fmt="json", path=str(fixture)))
        self.assertEqual(event["event_type"], "alert")
        self.assertEqual(event["fields"]["src_ip"], "10.10.0.10")
        self.assertIn("signature", event["fields"])
        self.assertTrue(event["timestamp"].startswith("20"))
        self.assertEqual(event["source_name"], "eve")

    def test_syslog_rfc5424(self):
        line = '<34>1 2026-03-01T12:30:00.123Z web01 sshd 4121 ID47 [meta@1 key="val"] Accepted publickey for alice'
        event = sc.normalize_record(sc.RawRecord("sys", "syslog", line, fmt="syslog"))
        self.assertEqual(event["event_type"], "syslog")
        self.assertEqual(event["level"], "ERROR")
        self.assertEqual(event["fields"]["severity_name"], "CRITICAL")
        self.assertEqual(event["fields"]["hostname"], "web01")
        self.assertEqual(event["fields"]["app"], "sshd")
        self.assertEqual(event["fields"]["pid"], "4121")
        self.assertIn("Accepted publickey", event["message"])
        self.assertEqual(event["timestamp"], "2026-03-01T12:30:00.123000+00:00")

    def test_syslog_rfc3164(self):
        line = "<13>Mar  1 12:30:00 host01 CRON[900]: (root) CMD (run)"
        event = sc.normalize_record(sc.RawRecord("sys", "syslog", line, fmt="syslog"))
        self.assertEqual(event["level"], "INFO")
        self.assertEqual(event["fields"]["severity_name"], "NOTICE")
        self.assertEqual(event["fields"]["app"], "CRON")
        self.assertEqual(event["fields"]["pid"], "900")
        self.assertIn("(root) CMD", event["message"])

    def test_text_key_value_auth(self):
        line = "Failed password for invalid user admin from 192.0.2.5 port 54321 ssh2"
        event = sc.normalize_record(sc.RawRecord("auth", "file", line, fmt="text"))
        self.assertEqual(event["event_type"], "auth")
        self.assertEqual(event["level"], "ERROR")
        self.assertEqual(event["fields"]["user"], "admin")
        self.assertEqual(event["fields"]["src_ip"], "192.0.2.5")

    def test_epoch_and_raw_truncation(self):
        line = json.dumps({"@timestamp": 1700000000, "message": "x" * 100})
        event = sc.normalize_record(sc.RawRecord("app", "http", line, fmt="json"), max_raw_bytes=32)
        self.assertEqual(event["timestamp"], "2023-11-14T22:13:20+00:00")
        self.assertEqual(len(event["raw"]), 32)


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.log = self.root / "app.log"
        self.out = self.root / "output" / "events.jsonl"
        self.config = {
            "state_file": "state/collector.state.json",
            "poll_interval": 0.05,
            "max_raw_bytes": 4096,
            "sources": [
                {"name": "app", "type": "file", "path": str(self.log),
                 "format": "text", "read_from": "beginning"}
            ],
            "sinks": [{"name": "out", "type": "jsonl", "path": str(self.out)}],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_checkpoint_no_duplicates_and_rotation(self):
        self.log.write_text("first event\nsecond event\n", encoding="utf-8")
        sc.Collector(self.config, self.root).run_once()
        self.assertEqual([e["message"] for e in read_events(self.out)], ["first event", "second event"])

        # Re-running without new data must not duplicate.
        sc.Collector(self.config, self.root).run_once()
        self.assertEqual(len(read_events(self.out)), 2)

        with self.log.open("a", encoding="utf-8") as fh:
            fh.write("third event\npartial")
        sc.Collector(self.config, self.root).run_once()
        self.assertEqual([e["message"] for e in read_events(self.out)],
                         ["first event", "second event", "third event"])

        # Finish the partial line.
        with self.log.open("a", encoding="utf-8") as fh:
            fh.write(" continued\n")
        sc.Collector(self.config, self.root).run_once()
        self.assertEqual(read_events(self.out)[-1]["message"], "partial continued")

        # Truncation / rotation restarts at the beginning of the new file.
        self.log.write_text("after rotation\n", encoding="utf-8")
        sc.Collector(self.config, self.root).run_once()
        self.assertEqual(read_events(self.out)[-1]["message"], "after rotation")
        self.assertEqual(len(read_events(self.out)), 5)

    def test_jsonl_sink_rotation(self):
        out = self.root / "rotating.jsonl"
        sink = sc.JsonlSink({"path": str(out), "max_bytes": 120, "backup_count": 2}, self.root)
        for i in range(12):
            sink.write({"n": i, "message": "payload-" + str(i)})
        self.assertTrue(out.is_file())
        self.assertTrue(out.with_name(out.name + ".1").exists())
        self.assertTrue(out.with_name(out.name + ".2").exists())

    def test_http_and_syslog_listeners_end_to_end(self):
        http_port, syslog_port = free_port(), free_port()
        token = "test-token"
        self.config["sources"].extend([
            {"name": "sys", "type": "syslog", "protocol": "udp",
             "host": "127.0.0.1", "port": syslog_port},
            {"name": "ingest", "type": "http", "host": "127.0.0.1",
             "port": http_port, "path": "/ingest", "token": token},
        ])
        collector = sc.Collector(self.config, self.root)
        thread = threading.Thread(target=collector.run_forever, kwargs={"stats_interval": 999},
                                  daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{http_port}"
            for _ in range(50):
                try:
                    with urllib.request.urlopen(base + "/health", timeout=0.2) as resp:
                        if resp.status == 200:
                            break
                except (urllib.error.URLError, OSError):
                    time.sleep(0.05)
            else:
                self.fail("HTTP listener did not start")

            # Unauthorized request is rejected.
            req = urllib.request.Request(base + "/ingest", data=b'{"message":"nope"}', method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=2)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # Authorized NDJSON and JSON array ingestion.
            body = b'{"message":"from ndjson","level":"WARN"}\n{"message":"second"}\n'
            req = urllib.request.Request(base + "/ingest", data=body, method="POST",
                                         headers={"X-Siem-Token": token})
            with urllib.request.urlopen(req, timeout=2) as resp:
                self.assertEqual(resp.status, 202)
                self.assertEqual(json.loads(resp.read())["accepted"], 2)

            body = json.dumps([{"message": "from array"}]).encode()
            req = urllib.request.Request(base + "/ingest", data=body, method="POST",
                                         headers={"X-Siem-Token": token})
            with urllib.request.urlopen(req, timeout=2) as resp:
                self.assertEqual(resp.status, 202)

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(b"<13>Mar  1 12:30:00 host01 app[42]: syslog alert\n",
                            ("127.0.0.1", syslog_port))

            deadline = time.monotonic() + 5
            while len(read_events(self.out)) < 4 and time.monotonic() < deadline:
                time.sleep(0.05)
            messages = [e["message"] for e in read_events(self.out)]
            self.assertEqual(len(messages), 4)
            self.assertIn("from ndjson", messages)
            self.assertIn("from array", messages)
            self.assertTrue(any("syslog alert" in m for m in messages))
            self.assertTrue(any(e.get("level") == "WARN" for e in read_events(self.out)))
        finally:
            collector.stop_event.set()
            thread.join(timeout=5)

    def test_http_and_syslog_sinks(self):
        received: list[dict] = []
        http_port, syslog_port = free_port(), free_port()

        class SinkHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                received.extend(json.loads(body))
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        webhook = ThreadingHTTPServer(("127.0.0.1", http_port), SinkHandler)
        webhook_thread = threading.Thread(target=webhook.serve_forever, daemon=True)
        webhook_thread.start()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", syslog_port))
        udp.settimeout(3)
        self.log.write_text("ERROR: forward me\n", encoding="utf-8")
        cfg = {
            **self.config,
            "sinks": [
                {"type": "http", "url": f"http://127.0.0.1:{http_port}/ingest",
                 "batch_size": 10, "flush_interval": 1},
                {"type": "syslog", "protocol": "udp", "host": "127.0.0.1", "port": syslog_port},
            ],
        }
        try:
            sc.Collector(cfg, self.root).run_once()
            packet, _ = udp.recvfrom(65535)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["message"], "ERROR: forward me")
            self.assertEqual(received[0]["level"], "ERROR")
            self.assertIn('"ERROR: forward me"', packet.decode("utf-8"))
            self.assertTrue(packet.decode("utf-8").startswith("<131>1 "))
        finally:
            udp.close()
            webhook.shutdown()
            webhook.server_close()


class ConfigTests(unittest.TestCase):
    def test_validate_example_config(self):
        path = Path(__file__).with_name("config.example.json")
        cfg = sc.load_config(path)
        self.assertEqual(sc.main(["--validate", "--config", str(path)]), 0)
        self.assertTrue(any(s["type"] == "syslog" for s in cfg["sources"]))
        self.assertTrue(any(s["type"] == "http" for s in cfg["sources"]))

    def test_invalid_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"sources": [{"name": "x", "type": "file"}]}', encoding="utf-8")
            with self.assertRaises(sc.ConfigError):
                sc.load_config(bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
