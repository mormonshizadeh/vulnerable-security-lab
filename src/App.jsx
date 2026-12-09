import { useEffect, useMemo, useState } from "react";

const categories = ["All", "Frontend", "Backend", "Authentication", "API", "Infrastructure", "Business Logic", "Advanced", "Error Responses"];

export default function App() {
  const [scenarios, setScenarios] = useState([]);
  const [selectedCategory, setSelectedCategory] = useState("All");
  const [mode, setMode] = useState("simulate");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    fetch("/api/scenarios")
      .then(async (response) => {
        if (!response.ok) throw new Error(`Catalog request failed (${response.status}).`);
        return response.json();
      })
      .then((data) => setScenarios(data.scenarios))
      .catch((cause) => setError(cause.message));
  }, []);

  const visibleScenarios = useMemo(
    () => selectedCategory === "All"
      ? scenarios
      : scenarios.filter((scenario) => scenario.category === selectedCategory),
    [scenarios, selectedCategory]
  );

  async function runScenario(id) {
    setBusy(id);
    setError("");
    setResult(null);
    try {
      const response = await fetch("/api/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id, mode })
      });
      const data = await response.json();
      setResult({ ...data, httpStatus: response.status });
    } catch (cause) {
      setError(cause.message || "Could not reach the local lab API.");
    } finally {
      setBusy("");
    }
  }

  return (
    <main className="shell">
      <header className="hero">
        <div className="brand"><span className="brand-mark">SL</span><span>SECURITY LAB <b>/ SIMULATOR</b></span></div>
        <div className="hero-copy">
          <p className="eyebrow">LOCAL SCANNER BENCHMARK</p>
          <h1>Test detection.<br /><span>Not real targets.</span></h1>
          <p className="intro">Run safe, deterministic scenarios to check how your scanner reports common web security findings and HTTP errors.</p>
          <div className="local-badge"><span /> Local simulator · no external requests</div>
        </div>
        <div className="hero-art" aria-hidden="true"><div className="orb"><span>SAFE<br />MODE</span></div><i className="orbit orbit-one" /><i className="orbit orbit-two" /></div>
      </header>

      <section className="target-box">
        <div>
          <p className="section-label">REAL LOCAL SCAN TARGET</p>
          <h2>Run your scanner against the lab</h2>
          <p>These routes have a few genuine, low-risk configuration findings. They use public fixture data only and include no login, secrets, or attack payloads.</p>
        </div>
        <div className="target-links">
          <a href="/target/" target="_blank" rel="noreferrer">Open target index <span>↗</span></a>
          <a href="/api/vulnerabilities.json" target="_blank" rel="noreferrer">Open vulnerabilities.json <span>↗</span></a>
          <code>http://127.0.0.1:5173/target/</code>
          <small>When running with Docker, use http://127.0.0.1:4173/target/</small>
        </div>
      </section>

      <section className="controls" aria-label="Scenario filters">
        <div>
          <p className="section-label">01 / CHOOSE A BASELINE</p>
          <div className="mode-toggle" role="group" aria-label="Simulation mode">
            <button className={mode === "simulate" ? "active" : ""} onClick={() => setMode("simulate")}>Simulate finding</button>
            <button className={mode === "secure" ? "active" : ""} onClick={() => setMode("secure")}>Secure baseline</button>
          </div>
        </div>
        <p className="mode-note">{mode === "simulate" ? "Returns a canned finding or HTTP error; no attack is performed." : "Returns a canned pass result for comparison."}</p>
      </section>

      <section className="catalog">
        <div className="catalog-heading">
          <div><p className="section-label">02 / SCENARIO CATALOG</p><h2>Pick a test case</h2></div>
          <span className="count">{visibleScenarios.length.toString().padStart(2, "0")} SCENARIOS</span>
        </div>
        <nav className="filters" aria-label="Filter by category">
          {categories.map((category) => (
            <button key={category} className={selectedCategory === category ? "filter active" : "filter"} onClick={() => setSelectedCategory(category)}>
              {category}
            </button>
          ))}
        </nav>
        {error && <div className="notice error" role="alert">{error}</div>}
        <div className="scenario-grid">
          {visibleScenarios.map((scenario) => (
            <article className="scenario-card" key={scenario.id}>
              <div className="card-top"><span className="category">{scenario.category}</span>{scenario.severity && <span className={`severity ${scenario.severity.toLowerCase()}`}>{scenario.severity}</span>}</div>
              <h3>{scenario.name}</h3>
              <p>{scenario.finding || `Returns a simulated HTTP ${scenario.status} error response.`}</p>
              <div className="card-foot">
                <span>{scenario.cwe || `HTTP ${scenario.status}`}</span>
                <button className="run-button" disabled={busy !== ""} onClick={() => runScenario(scenario.id)}>
                  {busy === scenario.id ? "Running..." : "Run scenario"} <span aria-hidden="true">↗</span>
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>

      {(result || error) && result && (
        <section className="result-panel" aria-live="polite">
          <div className="result-heading">
            <div><p className="section-label">03 / SIMULATION RESULT</p><h2>{result.scenarioName}</h2></div>
            <span className={result.outcome === "finding" || result.outcome === "simulated-error" ? "result-state finding" : "result-state pass"}>
              HTTP {result.httpStatus} · {result.outcome}
            </span>
          </div>
          {result.finding ? (
            <div className="finding-details">
              <div><span>SEVERITY</span><strong>{result.finding.severity}</strong></div>
              <div><span>CWE</span><strong>{result.finding.cwe}</strong></div>
              <p>{result.finding.description}</p>
              <p><b>Remediation:</b> {result.finding.remediation}</p>
            </div>
          ) : <p className="result-message">{result.error || result.message}</p>}
          <details><summary>View JSON response</summary><pre>{JSON.stringify(result, null, 2)}</pre></details>
        </section>
      )}
      <footer><span>SECURITY LAB / 001</span><span>SIMULATED RESPONSES ONLY</span></footer>
    </main>
  );
}
