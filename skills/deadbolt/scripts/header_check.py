#!/usr/bin/env python3
"""Fetch a URL and check CSP quality, HSTS, cookies, and credentialed CORS."""

import argparse
import json
import re
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_csp(value):
    directives = {}
    for section in value.split(";"):
        parts = section.strip().split()
        if parts:
            directives[parts[0].lower()] = [part.lower() for part in parts[1:]]
    return directives


def evaluate_csp(value):
    if not value:
        return ["Content-Security-Policy is missing"]
    directives = parse_csp(value)
    issues = []
    scripts = directives.get("script-src", directives.get("default-src", []))
    if not scripts:
        issues.append("script-src and default-src are both missing")
    if "'unsafe-inline'" in scripts:
        issues.append("script-src permits unsafe-inline")
    if "'unsafe-eval'" in scripts:
        issues.append("script-src permits unsafe-eval")
    if "*" in scripts or any(source in {"http:", "https:", "data:"} for source in scripts):
        issues.append("script-src permits a wildcard or broad scheme source")
    if "frame-ancestors" not in directives:
        issues.append("frame-ancestors is missing")
    if directives.get("object-src") != ["'none'"]:
        issues.append("object-src is not set to none")
    if "base-uri" not in directives:
        issues.append("base-uri is missing")
    return issues


def fetch(opener, url, origin, timeout):
    request = urllib.request.Request(url, headers={"Origin": origin, "User-Agent": "deadbolt/1"}, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers, None
    except urllib.error.HTTPError as error:
        return error.code, error.headers, None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        return None, None, str(error)


def header_values(headers, name):
    return headers.get_all(name) or []


def main():
    assert "script-src permits unsafe-inline" in evaluate_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--origin", default="https://evil.example")
    args = parser.parse_args()

    opener = urllib.request.build_opener(NoRedirect)
    status, headers, error = fetch(opener, args.url, args.origin, args.timeout)
    if error or status is None or not 200 <= status < 300:
        print(json.dumps({"status": "INCOMPLETE", "url": args.url, "http_status": status,
                          "error": error or "did not receive a successful response"}, indent=2))
        raise SystemExit(2)

    findings = []
    csp = headers.get("Content-Security-Policy", "")
    for issue in evaluate_csp(csp):
        findings.append({"check": "CSP", "evidence": issue})

    if args.url.lower().startswith("https://"):
        hsts = headers.get("Strict-Transport-Security", "")
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if not match or int(match.group(1)) <= 0:
            findings.append({"check": "HSTS", "evidence": "missing or non-positive max-age"})

    for raw_cookie in header_values(headers, "Set-Cookie"):
        name = raw_cookie.split("=", 1)[0].strip()
        attributes = [part.strip() for part in raw_cookie.split(";")[1:]]
        keys = {part.split("=", 1)[0].lower() for part in attributes}
        same_site = next((part.split("=", 1)[1].lower() for part in attributes if part.lower().startswith("samesite=")), "")
        missing = []
        if "secure" not in keys:
            missing.append("Secure")
        if "httponly" not in keys:
            missing.append("HttpOnly")
        if same_site not in {"lax", "strict"}:
            missing.append("SameSite=Lax or Strict")
        if missing:
            findings.append({"check": "Cookie", "where": name, "evidence": "missing " + ", ".join(missing)})

    allow_origin = headers.get("Access-Control-Allow-Origin", "")
    credentials = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if credentials and allow_origin in {"*", args.origin}:
        findings.append({
            "check": "CORS",
            "evidence": f"credentialed response allows origin {allow_origin}",
        })

    safe_headers = {
        name: headers.get(name, "")
        for name in (
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Credentials",
        )
    }
    result = {
        "status": "FINDING" if findings else "PASS",
        "url": args.url,
        "http_status": status,
        "headers": safe_headers,
        "set_cookie_names": [value.split("=", 1)[0].strip() for value in header_values(headers, "Set-Cookie")],
        "findings": findings,
    }
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if findings else 0)


if __name__ == "__main__":
    main()
