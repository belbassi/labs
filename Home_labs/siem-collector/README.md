# SIEM Log Collector

A lightweight, standard-library-only Python automation that collects logs from multiple sources, normalizes them into a common ECS-inspired JSON event, and forwards them for SIEM ingestion.

## Sources

| Type | Description |
| --- | --- |
| `file` | Tails log files or globs (JSON Lines such as Suricata `eve.json`, syslog lines, or plain text/key=value). Tracks byte offsets and file inode/device in a checkpoint file so restarts do not replay old lines and rotation/truncation is handled. |
| `syslog` | UDP or TCP RFC 5424 / RFC 3164 listener. |
| `http` | HTTP ingest endpoint (`POST /ingest`) accepting a JSON object, a JSON array, NDJSON, or plain text, with optional `X-Siem-Token` authentication and `GET /health`. |

## Normalized event

Every event is a single JSON object with:

```json
{
  "timestamp": "2026-01-01T12:00:00+00:00",
  "collected_at": "2026-01-01T12:00:00.123456+00:00",
  "source_type": "file",
  "source_name": "suricata-eve",
  "source_host": "lab-host",
  "source_path": "/path/to/eve.json",
  "event_type": "alert",
  "level": "ERROR",
  "message": "LAB HTTP request to /admin",
  "fields": {"src_ip": "10.10.0.10", "dest_ip": "10.10.0.20", "signature_id": 1000002},
  "raw": "original line (truncated)"
}
```

Timestamps are parsed from ISO 8601, epoch seconds/milliseconds, or syslog formats and normalized to UTC ISO 8601. Suricata `eve.json` alerts, RFC 5424/3164 syslog messages, and OpenSSH-style `auth.log` lines get dedicated field extraction; other lines fall back to `key=value` parsing.

## Sinks

| Type | Description |
| --- | --- |
| `jsonl` | Appends newline-delimited JSON with optional size-based rotation (`max_bytes`, `backup_count`). Import directly into Splunk, Elastic, Wazuh, or any SIEM that accepts JSONL. |
| `http` | Batches events (`batch_size`, `flush_interval`) and POSTs a JSON array to a webhook URL with optional custom headers. |
| `syslog` | Forwards each event as an RFC 5424 message over UDP or TCP (default facility `local0`; severity derived from `level`). |

All paths in the config that are relative are resolved relative to the config file's directory.

## Quick start

```sh
cp config.example.json config.json
python3 siem_collector.py --validate
python3 siem_collector.py --once          # ingest currently available file data, then exit
python3 siem_collector.py                 # continuous tailing + syslog/HTTP listeners
```

Test with the adjacent Suricata offline lab:

```sh
python3 siem_collector.py --config config.example.json --once
head -n 3 output/events.jsonl
```

Send events over the network while running in continuous mode:

```sh
logger -n 127.0.0.1 -P 5514 "test syslog event"
curl -X POST http://127.0.0.1:8080/ingest \
  -H 'X-Siem-Token: change-me' \
  -H 'Content-Type: application/json' \
  -d '{"timestamp":"2026-01-01T12:00:00Z","message":"test http event","level":"WARN"}'
```

To forward to a SIEM, enable the `siem-webhook` or `wazuh-syslog` sink in `config.json` and set the target URL/host/port. Add more file sources with `path` (supports globs), `format` (`json`, `syslog`, `text`), and `read_from` (`beginning` or `end`).

## Run tests

```sh
python3 -m unittest -v test_collector.py
```

## Notes

- Bind listeners to `127.0.0.1` and set a real token before exposing the HTTP endpoint on a network.
- `config.json`, `output/`, and `state/` are gitignored so local tokens and collected log data are not committed.
- This is an authorized lab utility for collecting telemetry, not an exploitation tool. Review your organization's logging and privacy policies before collecting real logs.
