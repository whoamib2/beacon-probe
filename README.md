# beacon-probe

Tiny stateless remote check location for Beacon. Zero dependencies (`server.js` is a prebuilt bundle).

- `GET /health` – public liveness
- `POST /probe` – `Authorization: Bearer $PROBE_SECRET`, body `{ type: 'http'|'tcp'|'ping', target, timeoutMs, config }`
- `GET /egress` – authenticated; returns this location's outbound IPv4

Env: `PROBE_SECRET` (required), `PROBE_ID`, `PROBE_NAME`, `PROBE_REGION`, `PROBE_PING=1` (enable ICMP ping where the host allows it), `PORT` (default 4080).
