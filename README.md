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

### Optional external vulnerable labs (Docker profile `labs`)

To also run established, intentionally vulnerable training apps locally on loopback (`127.0.0.1`) for scanner testing:

```sh
docker compose --profile labs up -d
# or: npm run labs:up
```

Available local targets when the `labs` profile is started:

- `http://127.0.0.1:3001` — OWASP Juice Shop (`bkimminich/juice-shop`)
- `http://127.0.0.1:8081` — bWAPP (`raesene/bwapp`)
- `http://127.0.0.1:8082` — DVWA (`vulnerables/web-dvwa`)
- `http://127.0.0.1:8083` — OWASP WebGoat (`webgoat/webgoat`)

To stop them:

```sh
docker compose --profile labs down
# or: npm run labs:down
```

All ports are bound to `127.0.0.1` only. Keep them isolated on loopback and never expose them to a public network.

## Scanner target and benchmark catalog

Scan the local target at `http://127.0.0.1:5173/target/` while running `npm run dev`, or `http://127.0.0.1:4173/target/` with Docker Compose. It exposes harmless, low-risk fixtures for checks such as missing browser security headers, wildcard CORS, a non-authentication cookie without security attributes, a public source map, and generic HTTP error responses. Fixture data contains no secrets, accounts, or private records.

The UI also contains a catalog of 105 frontend, backend, authentication, API, infrastructure, business-logic, and advanced checks. Selecting **Simulate finding** returns a fixed benchmark record with a CWE, severity, and remediation; **Secure baseline** returns a pass result. These catalog records are simulated and are not exploitable endpoints. They let you test scanner reporting and expected-result matching, while the `/target/` routes let you scan a small set of real, intentionally low-risk configuration issues.

The error-response catalog and `/target/errors/{400,401,403,404,405,408,409,410,413,415,422,429,500,501,502,503,504}` routes return generic error responses so a scanner can verify its handling of common status codes. Additional fault fixtures (`/target/errors/malformed-json`, `/target/errors/empty-500`, `/target/errors/html-500`) test parser and non-JSON error handling. The 500 responses do not expose stack traces.

## API

- `GET /api/health` — health check
- `GET /api/scenarios` — benchmark scenario catalog
- `GET /api/vulnerabilities.json` — structured manifest of all 105 scenarios (also saved as `vulnerabilities.json` in the project root)
- `POST /api/run` — run one simulation

Example request:

```sh
curl -s http://127.0.0.1:3000/api/run \
  -H 'content-type: application/json' \
  -d '{"id":"missing-security-headers","mode":"simulate"}'
```

`mode` must be `simulate` or `secure`. The API returns JSON for both successful simulations and expected error cases. Unknown scenarios return 404; malformed input returns a JSON 400 response.

## Safety

This project is a local scanner benchmark, not a general penetration-testing tool. It does not implement exploitable SQL/NoSQL queries, command execution, XSS, SSRF, unsafe uploads, authentication bypasses, or other real attack paths. Keep it on loopback. Only scan the lab target or systems you own and are authorized to test.
