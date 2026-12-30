# Containerized Traffic Lab (`labs/traffic-lab`)

Reproducible local Docker Compose network telemetry lab comparing **Sigma-style detection rules** against an **unsupervised `IsolationForest` anomaly detector** over real **Zeek 9.0.2** logs.

## Architecture (local-only, isolated container namespace)

- `victim-web` (`127.0.0.10`): local synthetic HTTP (`:8080`) and UDP DNS (`:53`) responder.
- `pcap-capture`: Alpine + `tcpdump` sidecar capturing live packets to `data/capture.pcap`.
- `benign-1..4` (`127.0.0.21..24`): four concurrent deterministic benign clients (seed 42).
- `attacker` (`127.0.0.30`): deterministic 4-phase generator (`port_scan`, `brute_force`, `dns_exfil`, `c2_beacon`, seed 42) emitting exact timestamps to `data/ground_truth.json`.
- `zeek` (`zeek/zeek:latest`, Zeek 9.0.2): offline pcap-to-JSON log parser producing `conn.log`, `dns.log`, and `http.log`.

## Quick start

```bash
cd labs/traffic-lab
make evaluate   # re-run Sigma vs IsolationForest evaluation on persisted Zeek logs
make test       # run pytest validation suite
make all        # regenerate pcap + Zeek logs + evaluation via Docker Compose
```

Full writeup with per-class precision/recall/F1/FP tables and synthetic-traffic limitations: [`docs/reports/traffic-lab-report.md`](../../docs/reports/traffic-lab-report.md).
