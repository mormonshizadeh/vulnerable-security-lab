# Vulnerable Security Lab

A local-only benchmark for checking whether a web security scanner can recognize simulated findings and common HTTP error responses. The lab returns predefined results; it does not execute attacks or make requests to other systems.

## Run locally

Requirements: Node.js 20 or newer.

```sh
npm install
npm run dev
```

Open the Vite URL printed in the terminal (usually `http://127.0.0.1:5173`). The API is available at `http://127.0.0.1:3000/api`. The server binds to loopback by default.

To run the production build locally:

```sh
npm run build
npm start
```

## Run with Docker Compose

```sh
docker compose up --build
```

Open `http://127.0.0.1:4173`. The published port is bound to loopback; do not change it to a public interface unless you understand the risk.

## What it simulates

The UI contains a catalog of frontend, backend, authentication, API, infrastructure, and business-logic checks. Selecting **Simulate finding** returns a fixed, harmless benchmark record with a CWE, severity, and remediation. **Secure baseline** returns the corresponding pass result. Neither mode performs payload execution, file access, database queries, outbound requests, or state changes.

The error-response catalog returns canned 400, 401, 403, 404, 429, and 500 responses so a scanner can verify its handling of common status codes. The 500 response is generic and does not expose a stack trace. These responses are simulated records, not working vulnerable endpoints.

## API

- `GET /api/health` — health check
- `GET /api/scenarios` — benchmark scenario catalog
- `POST /api/run` — run one simulation

Example request:

```sh
curl -s http://127.0.0.1:3000/api/run \
  -H 'content-type: application/json' \
  -d '{"id":"missing-security-headers","mode":"simulate"}'
```

`mode` must be `simulate` or `secure`. The API returns JSON for both successful simulations and expected error cases. Unknown scenarios return 404; malformed input returns a JSON 400 response.

## Safety

This project is a benchmark simulator, not a penetration-testing tool. It intentionally does not implement exploitable SQL/NoSQL queries, command execution, XSS, SSRF, unsafe uploads, authentication bypasses, or other real attack paths. Keep it on loopback and use only the canned scenarios when validating scanners.
