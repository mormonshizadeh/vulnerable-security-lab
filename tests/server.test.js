import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { app } from "../server/index.js";
import { errorScenarios, scenarios } from "../server/scenarios.js";

let server;
let baseUrl;

before(async () => {
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

test("catalog contains safe finding and error simulations", async () => {
  const response = await fetch(`${baseUrl}/api/scenarios`);
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(scenarios.length, 105);
  assert.equal(new Set(scenarios.map((scenario) => scenario.id)).size, scenarios.length);
  assert.ok(scenarios.every((scenario) => scenario.cwe && scenario.expectedDetection && scenario.remediation));
  assert.ok(data.scenarios.some((scenario) => scenario.cwe === "CWE-79"));
  assert.ok(data.scenarios.some((scenario) => scenario.status === 500));
});

test("local target exposes only harmless scanner fixtures", async () => {
  const page = await fetch(`${baseUrl}/target/`);
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.match(html, /Harmless fixtures/);
  assert.equal(page.headers.get("content-security-policy"), null);

  const cors = await fetch(`${baseUrl}/target/cors`);
  assert.equal(cors.headers.get("access-control-allow-origin"), "*");
  assert.deepEqual(await cors.json(), { fixture: true, data: "public sample only" });

  const cookie = await fetch(`${baseUrl}/target/cookie`);
  assert.match(cookie.headers.get("set-cookie"), /^lab_demo=fixture; Path=\/$/);

  const map = await fetch(`${baseUrl}/target/source-map.js.map`);
  assert.equal(map.status, 200);
  assert.match((await map.text()), /local demo fixture/);
});

test("finding simulation returns a structured record without executing payloads", async () => {
  const response = await fetch(`${baseUrl}/api/run`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: "dom-based-xss", mode: "simulate" })
  });
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(data.outcome, "finding");
  assert.equal(data.finding.cwe, "CWE-79");
});

test("secure baseline returns a pass result", async () => {
  const response = await fetch(`${baseUrl}/api/run`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: "error-500", mode: "secure" })
  });
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(data.outcome, "pass");
});

test("simulated 500 response is generic and does not disclose a stack", async () => {
  const response = await fetch(`${baseUrl}/api/run`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: "error-500", mode: "simulate" })
  });
  const data = await response.json();
  assert.equal(response.status, 500);
  assert.equal(data.outcome, "simulated-error");
  assert.equal(data.error, "A simulated internal error occurred.");
  assert.equal("stack" in data, false);
});

test("invalid scenario and malformed JSON return safe JSON errors", async () => {
  const missing = await fetch(`${baseUrl}/api/run`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: "unknown", mode: "simulate" })
  });
  assert.equal(missing.status, 404);
  assert.equal((await missing.json()).error, "Scenario not found.");

  const malformed = await fetch(`${baseUrl}/api/run`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{"
  });
  assert.equal(malformed.status, 400);
  assert.equal((await malformed.json()).error, "Malformed JSON request body.");
});

test("expanded error fixtures return expected HTTP statuses, headers, and fault formats", async () => {
  assert.equal(errorScenarios.length, 17);

  const methodNotAllowed = await fetch(`${baseUrl}/target/errors/405`);
  assert.equal(methodNotAllowed.status, 405);
  assert.equal(methodNotAllowed.headers.get("allow"), "GET, HEAD");

  const unavailable = await fetch(`${baseUrl}/target/errors/503`);
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.headers.get("retry-after"), "60");

  const malformedJson = await fetch(`${baseUrl}/target/errors/malformed-json`);
  assert.equal(malformedJson.status, 500);
  assert.match(malformedJson.headers.get("content-type"), /application\/json/);
  await assert.rejects(async () => malformedJson.json());

  const empty500 = await fetch(`${baseUrl}/target/errors/empty-500`);
  assert.equal(empty500.status, 500);
  assert.equal(await empty500.text(), "");

  const html500 = await fetch(`${baseUrl}/target/errors/html-500`);
  assert.equal(html500.status, 500);
  assert.match(html500.headers.get("content-type"), /text\/html/);
  assert.match(await html500.text(), /500 Internal Server Error/);
});

test("vulnerabilities.json endpoint and file match the 105-scenario manifest", async () => {
  const response = await fetch(`${baseUrl}/api/vulnerabilities.json`);
  assert.equal(response.status, 200);
  const apiManifest = await response.json();
  assert.equal(apiManifest.count, 105);
  assert.equal(apiManifest.vulnerabilities.length, 105);

  const filePath = path.resolve(process.cwd(), "vulnerabilities.json");
  const fileManifest = JSON.parse(fs.readFileSync(filePath, "utf8"));
  assert.deepEqual(fileManifest, apiManifest);
  assert.ok(apiManifest.vulnerabilities.every((item) => (
    item.id && item.name && item.category && item.endpoint && item.method &&
    item.cwe && item.severity && item.expected_detection && item.remediation
  )));
});
