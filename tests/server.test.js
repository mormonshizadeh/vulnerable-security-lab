import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { app } from "../server/index.js";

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
  assert.ok(data.scenarios.some((scenario) => scenario.cwe === "CWE-79"));
  assert.ok(data.scenarios.some((scenario) => scenario.status === 500));
});

test("finding simulation returns a structured record without executing payloads", async () => {
  const response = await fetch(`${baseUrl}/api/run`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: "unsafe-input-rendering", mode: "simulate" })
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
