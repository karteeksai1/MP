"""Passive checks of explicitly configured demonstration pages and imported metadata."""
from dataclasses import dataclass
from http.cookies import SimpleCookie, CookieError
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

SEVERITIES = ("critical", "high", "medium", "low", "informational")
DEMO_PATHS = ("/demo/before", "/demo/after")
DEMO_ASSET = "demo-portal"
SESSION_NAMES = {"demo_session", "session", "sessionid"}
VISIBLE_HEADERS = {
    "content-security-policy", "content-security-policy-report-only",
    "strict-transport-security", "x-frame-options", "x-content-type-options",
    "referrer-policy", "set-cookie",
}
OWASP_HEADERS = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet"
OWASP_COOKIES = "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet"


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=500)
    status: int = Field(ge=100, le=599)
    headers: list[tuple[str, str]] = Field(max_length=100)

    @field_validator("url")
    @classmethod
    def clean_url(cls, value):
        try:
            parts = urlsplit(value)
            if (parts.scheme not in {"http", "https"} or not parts.hostname
                    or parts.username or parts.password or any(ord(c) < 33 for c in value)):
                raise ValueError()
            _ = parts.port
            return parts._replace(query="", fragment="").geturl()
        except ValueError as error:
            raise ValueError("Provide an HTTP or HTTPS URL without credentials.") from error

    @field_validator("headers")
    @classmethod
    def limit_headers(cls, headers):
        if any(len(name) > 100 or len(value) > 8000 for name, value in headers):
            raise ValueError("A response header is too long.")
        return headers


def demo_headers(hardened):
    headers = [("content-type", "text/html; charset=utf-8")]
    if hardened:
        headers += [
            ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
            ("set-cookie", "demo_session=demo-only; Path=/demo; HttpOnly; SameSite=Lax"),
        ]
    else:
        headers.append(("set-cookie", "demo_session=demo-only; Path=/demo"))
    return headers


def read_demo_page(path, port):
    """Tool 1. The caller selects a fixed path. No external URL is fetched."""
    if path not in DEMO_PATHS:
        raise ValueError("Select one of the two registered demo pages.")
    url = f"http://127.0.0.1:{port}{path}"
    with httpx.Client(timeout=4, follow_redirects=False, trust_env=False) as client:
        with client.stream("GET", url) as response:
            return Snapshot(url=url, status=response.status_code, headers=response.headers.multi_items())


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    severity: str
    fix: str
    reference: str = OWASP_HEADERS


RULES = (
    Rule("https", "Page served over HTTP", "medium", "Serve the application over HTTPS."),
    Rule("hsts", "HSTS policy missing or disabled", "medium", "Configure HSTS on the HTTPS response."),
    Rule("csp", "Enforced Content Security Policy missing", "medium", "Deploy an enforced CSP for the site's resources."),
    Rule("frame", "Framing policy missing", "medium", "Set an appropriate CSP frame-ancestors policy."),
    Rule("nosniff", "Content type sniffing protection missing", "low", "Set X-Content-Type-Options to nosniff."),
    Rule("referrer", "Referrer policy missing or permissive", "low", "Use an explicit restrictive Referrer-Policy."),
    Rule("cookie-secure", "Session cookie missing Secure", "medium", "Set Secure for the HTTPS session cookie.", OWASP_COOKIES),
    Rule("cookie-http", "Session cookie missing HttpOnly", "medium", "Set HttpOnly on the session cookie.", OWASP_COOKIES),
    Rule("cookie-site", "Session cookie SameSite needs review", "low", "Choose a SameSite policy appropriate for the session.", OWASP_COOKIES),
)


def _active_hsts(values):
    if len(values) != 1:
        return False
    ages = []
    for token in values[0].split(";"):
        name, _, value = token.strip().partition("=")
        if name.lower() == "max-age":
            ages.append(value.strip().strip('"'))
    return len(ages) == 1 and ages[0].isascii() and ages[0].isdigit() and bool(ages[0].strip("0"))


def _session_attributes(values):
    sessions = []
    for value in values:
        cookie = SimpleCookie()
        try:
            cookie.load(value)
        except CookieError:
            continue
        sessions.extend(morsel for name, morsel in cookie.items() if name.lower() in SESSION_NAMES)
    return sessions


def assess(snapshot, *, demo=False):
    headers = {name: [] for name in VISIBLE_HEADERS}
    for name, value in snapshot.headers:
        name = name.lower()
        if name in headers:
            headers[name].append(value.strip())

    https = urlsplit(snapshot.url).scheme == "https"
    policies = [p for p in headers["content-security-policy"] if p]
    framing = any(
        len(words := directive.lower().split()) > 1 and words[0] == "frame-ancestors"
        for policy in policies for directive in policy.split(";")
    ) or any(value.upper() in {"DENY", "SAMEORIGIN"} for value in headers["x-frame-options"])
    referrers = ",".join(headers["referrer-policy"]).lower().split(",")
    known_policies = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
                      "unsafe-url", "origin", "origin-when-cross-origin", "no-referrer-when-downgrade"}
    effective = next((v.strip() for v in reversed(referrers) if v.strip() in known_policies), "")
    cookies = _session_attributes(headers["set-cookie"])
    successful = 200 <= snapshot.status < 300
    coverage = "The loopback demo runs over HTTP." if demo else "This check applies to HTTPS responses."
    cookie_none = "No designated session cookie was observed."
    observations = {
        "https": (None if demo else https, coverage if demo else f"Observed URL scheme: {urlsplit(snapshot.url).scheme.upper()}."),
        "hsts": (_active_hsts(headers["strict-transport-security"]) if https else None,
                 "Checked for one HSTS policy with a positive max-age." if https else coverage),
        "csp": (bool(policies), "Checked for an enforced Content-Security-Policy header."
                if not headers["content-security-policy-report-only"] else "A report-only header was observed."),
        "frame": (framing, "Checked for frame-ancestors or a supported X-Frame-Options value."),
        "nosniff": (headers["x-content-type-options"] == ["nosniff"] or
                    [v.lower() for v in headers["x-content-type-options"]] == ["nosniff"],
                    "Checked whether X-Content-Type-Options is set to nosniff."),
        "referrer": (effective in {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"},
                     f"Effective recognized policy: {effective or 'none'}." ),
        "cookie-secure": (all(c["secure"] for c in cookies) if https and cookies else None,
                          ("Checked Secure on designated session cookies." if cookies else cookie_none) if https else coverage),
        "cookie-http": (all(c["httponly"] for c in cookies) if cookies else None,
                        "Checked HttpOnly on designated session cookies." if cookies else cookie_none),
        "cookie-site": (all(c["samesite"].lower() in {"lax", "strict"} or
                            (c["samesite"].lower() == "none" and c["secure"] and https) for c in cookies) if cookies else None,
                         "Checked the declared SameSite policy on designated session cookies." if cookies else cookie_none),
    }
    findings, checks = [], []
    for rule in RULES:
        passed, note = observations[rule.code]
        state = {True: "passed", False: "finding", None: "not applicable"}[passed]
        if not successful:
            state, note = "not run", f"Expected a successful response, received HTTP {snapshot.status}."
        checks.append({"id": rule.code, "title": rule.title, "status": state, "evidence": note})
        if state == "finding":
            findings.append({"id": rule.code, "title": rule.title, "severity": rule.severity,
                             "severity_source": "Project configuration rubric", "confidence": "High (direct observation)",
                             "evidence": note, "fix": rule.fix, "reference": rule.reference})
    counts = {severity: sum(f["severity"] == severity for f in findings) for severity in SEVERITIES}
    return {"url": snapshot.url, "http_status": snapshot.status, "source": "Loopback demo" if demo else "Imported HTTP snapshot",
            "counts": counts, "findings": findings, "checks": checks}
