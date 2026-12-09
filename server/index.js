import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { allScenarios, errorFixturesByStatus, errorScenarios, vulnerabilityManifest } from "./scenarios.js";

export const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

app.disable("x-powered-by");
app.use(express.json({ limit: "4kb", strict: true }));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, simulator: true });
});

app.get("/api/scenarios", (_req, res) => {
  res.json({ scenarios: allScenarios });
});

app.get("/api/vulnerabilities.json", (_req, res) => {
  res.json({
    count: vulnerabilityManifest.length,
    vulnerabilities: vulnerabilityManifest
  });
});

app.get("/target/", (_req, res) => {
  res.type("html").send(`<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Local Scanner Target</title></head>
  <body>
    <h1>Local Scanner Target</h1>
    <p>Harmless fixtures for local scanner checks. No account or sensitive data is used.</p>
    <ul>
      <li><a href="/target/cors">Wildcard CORS fixture</a></li>
      <li><a href="/target/cookie">Demo cookie fixture</a></li>
      <li><a href="/target/cache">Public cache fixture</a></li>
      <li><a href="/target/source-map.js">Source map fixture</a></li>
      <li><a href="/target/errors/405">405 Method Not Allowed fixture</a></li>
      <li><a href="/target/errors/429">429 Rate Limited fixture</a></li>
      <li><a href="/target/errors/500">500 Generic Server Error fixture</a></li>
      <li><a href="/target/errors/503">503 Service Unavailable fixture</a></li>
      <li><a href="/target/errors/malformed-json">Malformed JSON error fixture</a></li>
      <li><a href="/target/errors/empty-500">Empty 500 error fixture</a></li>
      <li><a href="/target/errors/html-500">HTML 500 error fixture</a></li>
    </ul>
    <script src="/target/source-map.js"></script>
  </body>
</html>`);
});

app.get("/target/cors", (_req, res) => {
  res.set("Access-Control-Allow-Origin", "*").json({ fixture: true, data: "public sample only" });
});

app.get("/target/cookie", (_req, res) => {
  res.set("Set-Cookie", "lab_demo=fixture; Path=/").type("text").send("Harmless, non-authentication cookie fixture.");
});

app.get("/target/cache", (_req, res) => {
  res.set("Cache-Control", "public, max-age=3600").type("text").send("Harmless public cache-control fixture.");
});

app.get("/target/source-map.js", (_req, res) => {
  res.type("application/javascript").send('console.log("local demo fixture");\n//# sourceMappingURL=/target/source-map.js.map');
});

app.get("/target/source-map.js.map", (_req, res) => {
  res.json({
    version: 3,
    file: "source-map.js",
    sources: ["src/demo.js"],
    sourcesContent: ['console.log("local demo fixture");'],
    names: [],
    mappings: "AAAA"
  });
});

app.get("/target/errors/malformed-json", (_req, res) => {
  res.status(500).type("application/json").send('{"fixture": true, "error": "truncated');
});

app.get("/target/errors/empty-500", (_req, res) => {
  res.status(500).end();
});

app.get("/target/errors/html-500", (_req, res) => {
  res.status(500).type("html").send("<!doctype html><html><body><h1>500 Internal Server Error</h1><p>Generic HTML error fixture.</p></body></html>");
});

app.get("/target/errors/:status", (req, res) => {
  const status = Number(req.params.status);
  const fixture = errorFixturesByStatus.get(status);
  if (!fixture) return res.status(404).json({ fixture: true, error: "Unknown error fixture." });
  if (fixture.headers) {
    for (const [key, value] of Object.entries(fixture.headers)) {
      res.set(key, value);
    }
  }
  return res.status(status).json({ fixture: true, status, error: fixture.fixtureMessage });
});

app.post("/api/run", (req, res) => {
  const { id, mode } = req.body ?? {};
  if (typeof id !== "string" || !["simulate", "secure"].includes(mode)) {
    return res.status(400).json({
      simulation: true,
      error: "Expected a scenario id and mode 'simulate' or 'secure'."
    });
  }

  const scenario = allScenarios.find((item) => item.id === id);
  if (!scenario) {
    return res.status(404).json({ simulation: true, error: "Scenario not found." });
  }

  if (mode === "secure") {
    return res.json({
      simulation: true,
      scenarioId: scenario.id,
      scenarioName: scenario.name,
      mode,
      status: 200,
      outcome: "pass",
      message: "Secure baseline: no simulated finding."
    });
  }

  if (errorScenarios.includes(scenario)) {
    if (scenario.headers) {
      for (const [key, value] of Object.entries(scenario.headers)) {
        res.set(key, value);
      }
    }
    return res.status(scenario.status).json({
      simulation: true,
      scenarioId: scenario.id,
      scenarioName: scenario.name,
      mode,
      status: scenario.status,
      outcome: "simulated-error",
      error: scenario.message
    });
  }

  return res.json({
    simulation: true,
    scenarioId: scenario.id,
    scenarioName: scenario.name,
    mode,
    status: 200,
    outcome: "finding",
    finding: {
      category: scenario.category,
      cwe: scenario.cwe,
      severity: scenario.severity,
      description: scenario.finding,
      endpoint: scenario.endpoint,
      method: scenario.method,
      expectedDetection: scenario.expectedDetection,
      remediation: scenario.remediation
    }
  });
});

const distPath = path.resolve(__dirname, "../dist");
app.use(express.static(distPath));
app.get("/{*path}", (req, res, next) => {
  if (req.path.startsWith("/api/")) return next();
  res.sendFile(path.join(distPath, "index.html"), (error) => {
    if (error) next();
  });
});

app.use((error, _req, res, _next) => {
  if (error instanceof SyntaxError && "body" in error) {
    return res.status(400).json({ simulation: true, error: "Malformed JSON request body." });
  }
  if (error?.type === "entity.too.large") {
    return res.status(413).json({ simulation: true, error: "Request body is too large." });
  }
  return res.status(500).json({ simulation: true, error: "An unexpected server error occurred." });
});

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  const host = process.env.LAB_HOST ?? "127.0.0.1";
  app.listen(port, host, () => {
    console.log(`Security Lab API listening on http://${host}:${port}`);
  });
}
