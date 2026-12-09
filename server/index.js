import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { allScenarios, errorScenarios, scenarios } from "./scenarios.js";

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
