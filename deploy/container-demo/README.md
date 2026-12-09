# Honeypot AI Container Demo

This demo starts a small lab with a SIEM enrichment loop, ML scoring loop,
dashboard renderer, Cowrie SSH honeypot, reverse proxy, and an attacker
container.

The lab uses Podman and a Compose-compatible file. Use `podman compose` when
your Podman install has a Compose provider; otherwise substitute
`podman-compose` with the same `-f compose.yaml` argument.

## Five-Minute Demo

```bash
cd deploy/container-demo
./run-demo.sh
```

Open the dashboard through the reverse proxy before the attacker phase begins:

```text
http://localhost:8888
```

The script resets the demo volumes, starts the SIEM loop, ML loop, dashboard
renderer, dashboard, Cowrie honeypot, and reverse proxy, waits for the dashboard
to respond, launches the attacker container, then keeps a five-minute observation
window open. It leaves the stack running at the end for inspection.

For a timed presentation, run this once before the audience arrives so Podman can
pull images and build the local demo image:

```bash
./run-demo.sh --no-attack --duration 0
podman compose --env-file .env -f compose.yaml down -v
```

Then use the live single-command path:

```bash
./run-demo.sh --no-build
```

Use `./run-demo.sh --teardown` when you want the script to remove the demo
volumes automatically after the observation window.

The attacker container performs a TCP scan against the reverse proxy, probes the
dashboard, attempts SSH logins through the proxy into Cowrie, and appends
deterministic normalized telemetry into the SIEM ingest volume. The deterministic
events make the dashboard update even when an interactive probe times out during
a presentation.

## Manual Start

The wrapper is the recommended path. For manual control:

```bash
cd deploy/container-demo
cp demo.env.example .env
podman compose --env-file .env -f compose.yaml up --build -d siem ml dashboard-renderer dashboard cowrie reverse-proxy
podman compose --env-file .env -f compose.yaml run --rm attacker
```

## Inspect

```bash
podman compose --env-file .env -f compose.yaml logs -f siem ml dashboard-renderer
podman compose --env-file .env -f compose.yaml exec siem tail -n 20 /data/alerts/wazuh-alerts.ndjson
podman compose --env-file .env -f compose.yaml exec ml tail -n 20 /data/alerts/ml-alerts.ndjson
```

## Reset

```bash
podman compose --env-file .env -f compose.yaml down -v
```
