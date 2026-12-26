"""Generates a synthetic, labeled training dataset for SentinelForge ML.

The data is synthetic and for model training only. It does not describe real systems.
Run: python scripts/generate_dataset.py
"""
import csv
import random
from pathlib import Path

random.seed(42)

CATEGORIES = {
    "Injection": {
        "titles": ["SQL injection in login form", "Command injection in ping tool", "NoSQL injection in search",
                   "LDAP injection in user lookup", "Template injection in profile page"],
        "desc": ["User input is concatenated into a database query.", "The parameter is passed to a shell command.",
                 "Query operators are accepted from request JSON.", "Input is inserted into a filter expression.",
                 "Input is rendered by a template engine."],
        "remediation": ["Use parameterized queries.", "Avoid shell calls; use an allowlist.",
                        "Validate and cast input types.", "Escape filter metacharacters.",
                        "Do not build templates from user input."],
        "base_cvss": 8.5,
    },
    "Broken Access Control": {
        "titles": ["IDOR on invoice endpoint", "Missing role check on admin route", "Horizontal privilege escalation",
                   "Forced browsing to private report", "Mass assignment changes role"],
        "desc": ["The object id is taken from the request without an ownership check.",
                 "The endpoint does not verify the caller role.",
                 "A user can read another user's records by changing an id.",
                 "A hidden page is reachable without authorization.",
                 "Extra JSON fields update protected attributes."],
        "remediation": ["Check ownership on the server.", "Enforce role checks on each endpoint.",
                        "Use server-side session identity.", "Deny by default in the route table.",
                        "Bind only allowlisted fields."],
        "base_cvss": 8.0,
    },
    "Security Misconfiguration": {
        "titles": ["Missing Content-Security-Policy header", "Missing X-Frame-Options header",
                   "Server technology disclosure in response headers", "Directory listing enabled",
                   "Default credentials on admin panel", "CORS allows any origin with credentials"],
        "desc": ["The response has no CSP header.", "Clickjacking protection is missing.",
                 "Server header reveals software name and version.", "Web server lists files in a folder.",
                 "The admin panel accepts default login values.", "Access-Control-Allow-Origin reflects any origin."],
        "remediation": ["Set a strict CSP.", "Set X-Frame-Options DENY or frame-ancestors.",
                        "Remove version headers.", "Disable directory listing.",
                        "Force a password change on first login.", "Use an origin allowlist."],
        "base_cvss": 5.0,
    },
    "Cryptographic Failures": {
        "titles": ["Cookie set without Secure flag", "Weak TLS protocol enabled", "Password stored with MD5",
                   "Sensitive data sent over plain HTTP", "JWT uses alg=none"],
        "desc": ["The session cookie is sent over HTTP.", "TLS 1.0 is accepted by the server.",
                 "Users table stores unsalted MD5 hashes.", "The login form posts to an HTTP URL.",
                 "The token header declares no signature algorithm."],
        "remediation": ["Set the Secure flag.", "Disable old TLS versions.",
                        "Use a slow password hash such as bcrypt or argon2.", "Redirect to HTTPS and enable HSTS.",
                        "Reject unsigned tokens."],
        "base_cvss": 7.0,
    },
    "Authentication Failure": {
        "titles": ["No rate limit on login", "Weak password policy", "Session fixation after login",
                   "JWT has no expiration", "Account lockout bypass"],
        "desc": ["Many login attempts are accepted per minute.", "One character passwords are accepted.",
                 "The session id does not change after login.", "The token remains valid forever.",
                 "Lockout is reset by a new session."],
        "remediation": ["Add rate limiting and lockout.", "Require minimum length and complexity.",
                        "Rotate the session id on login.", "Add a short exp claim.",
                        "Track lockout by account, not session."],
        "base_cvss": 7.0,
    },
    "Cross-Site Scripting": {
        "titles": ["Reflected XSS in search", "Stored XSS in profile name", "DOM XSS via location.hash",
                   "XSS in error message", "Missing output encoding in comment list"],
        "desc": ["The q parameter is reflected without encoding.", "The display name is stored without encoding.",
                 "Client script writes location.hash into the page.", "The error text includes raw input.",
                 "Comments are rendered as HTML."],
        "remediation": ["Encode output for the HTML context.", "Encode on render and validate input.",
                        "Use textContent instead of innerHTML.", "Do not include raw input in errors.",
                        "Apply context-aware output encoding."],
        "base_cvss": 6.5,
    },
    "Information Disclosure": {
        "titles": ["Stack trace leaked in error response", "Debug endpoint exposes environment variables",
                   "API returns full user objects", "Verbose server error page"],
        "desc": ["The error response includes a Java stack trace.", "The debug route returns configuration values.",
                 "The user API returns password hashes.", "The server shows framework and version details."],
        "remediation": ["Return generic error messages.", "Disable debug endpoints in production.",
                        "Return only required fields.", "Use a custom error page."],
        "base_cvss": 4.0,
    },
    "Vulnerable Component": {
        "titles": ["Outdated jQuery version", "Known CVE in log4j library", "Old Spring Boot version",
                   "Vulnerable npm dependency"],
        "desc": ["The page loads jQuery 1.12.", "The classpath includes log4j 2.14.",
                 "The framework version has known issues.", "A dependency has a published advisory."],
        "remediation": ["Upgrade to a current version.", "Upgrade or remove the component.",
                        "Apply security patches.", "Update or replace the dependency."],
        "base_cvss": 6.0,
    },
    "Insecure Design": {
        "titles": ["No approval for security scan", "Recallable security decision without audit",
                   "API operation declared without authentication", "Client-side only validation"],
        "desc": ["A scan can start without human approval.", "Critical actions are not logged.",
                 "The OpenAPI spec marks an operation as public.", "Checks run only in the browser."],
        "remediation": ["Add an approval step.", "Record audit events.",
                        "Add a security scheme.", "Repeat validation on the server."],
        "base_cvss": 5.5,
    },
}

PRIORITY_BY_CVSS = [(7.5, "HIGH"), (4.5, "MEDIUM"), (0.0, "LOW")]

SOURCES = ["ZAP", "BURP", "WEB_SCAN", "API_SCAN", "MANUAL", "JWT_ANALYSIS"]


def priority_for(cvss: float) -> str:
    for threshold, label in PRIORITY_BY_CVSS:
        if cvss >= threshold:
            return label
    return "LOW"


def main() -> None:
    rows = []
    for category, info in CATEGORIES.items():
        for _ in range(30):
            i = random.randrange(len(info["titles"]))
            cvss = max(0.0, min(10.0, round(info["base_cvss"] + random.uniform(-2.0, 1.0), 1)))
            has_evidence = random.random() < 0.6
            title = info["titles"][i]
            desc = info["desc"][i]
            rows.append({
                "title": title,
                "description": desc,
                "category": category,
                "cvss_score": cvss,
                "has_evidence": int(has_evidence),
                "source": random.choice(SOURCES),
                "label_category": category,
                "label_priority": priority_for(cvss),
            })
    random.shuffle(rows)
    out = Path(__file__).resolve().parent.parent / "data" / "training_findings.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {out}")


if __name__ == "__main__":
    main()
