export const scenarios = [
  {
    id: "missing-security-headers",
    name: "Security header configuration",
    category: "Infrastructure",
    cwe: "CWE-693",
    severity: "Medium",
    finding: "The simulated response is missing recommended browser security headers.",
    remediation: "Configure an appropriate Content-Security-Policy, frame-ancestors, and other security headers."
  },
  {
    id: "verbose-error-response",
    name: "Verbose error response",
    category: "Backend",
    cwe: "CWE-209",
    severity: "Low",
    finding: "The simulated error response includes implementation details.",
    remediation: "Return generic client-facing errors and keep diagnostic details in access-controlled logs."
  },
  {
    id: "weak-password-policy",
    name: "Weak password policy",
    category: "Authentication",
    cwe: "CWE-521",
    severity: "Medium",
    finding: "The simulated account policy accepts weak passwords.",
    remediation: "Use a risk-based password policy, screen compromised passwords, and support MFA."
  },
  {
    id: "object-authorization",
    name: "Object-level authorization",
    category: "API",
    cwe: "CWE-862",
    severity: "High",
    finding: "The simulated API does not verify access to a requested object.",
    remediation: "Authorize every object operation against the authenticated principal."
  },
  {
    id: "excessive-data-exposure",
    name: "Excessive API data",
    category: "API",
    cwe: "CWE-200",
    severity: "Medium",
    finding: "The simulated API response contains fields beyond the UI's stated needs.",
    remediation: "Return an explicit response schema containing only necessary fields."
  },
  {
    id: "missing-rate-limit",
    name: "Missing rate limit",
    category: "API",
    cwe: "CWE-770",
    severity: "Medium",
    finding: "The simulated endpoint has no configured request quota.",
    remediation: "Apply per-user and per-route quotas with clear retry behavior."
  },
  {
    id: "permissive-cors",
    name: "Permissive CORS policy",
    category: "Frontend",
    cwe: "CWE-942",
    severity: "Medium",
    finding: "The simulated CORS policy allows an overly broad set of origins.",
    remediation: "Allow only trusted origins and avoid combining credentialed requests with wildcard origins."
  },
  {
    id: "unsafe-input-rendering",
    name: "Unsafe input rendering",
    category: "Frontend",
    cwe: "CWE-79",
    severity: "High",
    finding: "The simulated page renders untrusted input without encoding.",
    remediation: "Use framework text rendering and context-appropriate output encoding."
  },
  {
    id: "upload-validation",
    name: "Insufficient upload validation",
    category: "Backend",
    cwe: "CWE-434",
    severity: "High",
    finding: "The simulated upload flow relies on a client-provided file type.",
    remediation: "Validate content and size server-side, store outside the web root, and use generated filenames."
  },
  {
    id: "csrf-protection",
    name: "Missing CSRF protection",
    category: "Authentication",
    cwe: "CWE-352",
    severity: "Medium",
    finding: "The simulated state-changing form does not verify a CSRF token.",
    remediation: "Use framework CSRF defenses and appropriate SameSite cookie settings."
  },
  {
    id: "price-validation",
    name: "Client-side price trust",
    category: "Business Logic",
    cwe: "CWE-472",
    severity: "High",
    finding: "The simulated checkout trusts a price supplied by the browser.",
    remediation: "Calculate prices and discounts from trusted server-side product data."
  },
  {
    id: "sensitive-storage",
    name: "Sensitive browser storage",
    category: "Frontend",
    cwe: "CWE-922",
    severity: "Medium",
    finding: "The simulated application stores a sensitive value in browser storage.",
    remediation: "Avoid storing secrets in browser storage; use appropriately protected, short-lived sessions."
  }
];

export const errorScenarios = [
  { id: "error-400", name: "Bad request", category: "Error Responses", status: 400, message: "The simulated request could not be processed." },
  { id: "error-401", name: "Unauthorized", category: "Error Responses", status: 401, message: "Authentication is required in this simulated case." },
  { id: "error-403", name: "Forbidden", category: "Error Responses", status: 403, message: "The simulated principal does not have permission." },
  { id: "error-404", name: "Not found", category: "Error Responses", status: 404, message: "The simulated resource was not found." },
  { id: "error-429", name: "Rate limited", category: "Error Responses", status: 429, message: "The simulated request quota has been reached." },
  { id: "error-500", name: "Internal server error", category: "Error Responses", status: 500, message: "A simulated internal error occurred." }
];

export const allScenarios = [...scenarios, ...errorScenarios];
