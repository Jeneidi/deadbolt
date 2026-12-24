#!/usr/bin/env python3
"""Probe classified protected routes anonymously and with two test identities."""

import argparse
import base64
import json
import re
import urllib.error
import urllib.request
from pathlib import Path

DENIAL = {401, 403}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def denied(status):
    return status in DENIAL


def credential_headers(token, cookie):
    if token:
        return {"Authorization": f"Bearer {token}"}
    if cookie:
        return {"Cookie": cookie}
    return {}


def tamper(token):
    try:
        header, payload, signature = token.split(".", 2)
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["sub"] = "definitely-not-user-a"
        encoded = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=").decode()
        return f"{header}.{encoded}.{signature}"
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def request_status(opener, url, method, headers, timeout):
    request = urllib.request.Request(url, method=method, headers=headers)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, None
    except urllib.error.HTTPError as error:
        return error.code, None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        return None, str(error)


def object_paths(route, own_id, other_id):
    own = route.get("own_path")
    other = route.get("other_path")
    template = route.get("probe_path") or route.get("route", "")
    if own and other:
        return own, other
    if not own_id or not other_id:
        return None, None
    if "%s" in template:
        return template % own_id, template % other_id
    if re.search(r":[A-Za-z_][A-Za-z0-9_]*[?*]?", template):
        return (
            re.sub(r":[A-Za-z_][A-Za-z0-9_]*[?*]?", own_id, template, count=1),
            re.sub(r":[A-Za-z_][A-Za-z0-9_]*[?*]?", other_id, template, count=1),
        )
    return None, None


def joined(base, path):
    return base.rstrip("/") + "/" + path.lstrip("/")


def main():
    assert denied(403) and not denied(302) and not denied(200)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--routes", required=True, help="route_inventory JSON, manually classified")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--a-token")
    parser.add_argument("--b-token")
    parser.add_argument("--a-cookie")
    parser.add_argument("--b-cookie")
    parser.add_argument("--own-id")
    parser.add_argument("--other-id")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--aggressive", action="store_true", help="allow non-GET probes against disposable data")
    args = parser.parse_args()

    try:
        data = json.loads(Path(args.routes).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        parser.error(f"cannot read route JSON: {error}")
    routes = data.get("routes", data) if isinstance(data, dict) else data
    if not isinstance(routes, list):
        parser.error("route JSON must be a list or contain a routes list")

    opener = urllib.request.build_opener(NoRedirect)
    results = []
    vulnerabilities = []
    incomplete = []
    a_headers = credential_headers(args.a_token, args.a_cookie)
    b_headers = credential_headers(args.b_token, args.b_cookie)

    if not routes:
        incomplete.append("empty route inventory")
    for route in routes:
        if not isinstance(route, dict):
            incomplete.append("invalid route entry")
            continue
        protection = route.get("intended_protection") or route.get("protection")
        if protection not in ("protected", "public"):
            incomplete.append(f"unclassified: {route.get('route')} ({route.get('file', 'unknown')})")
            continue
        if protection != "protected":
            continue
        path = route.get("probe_path") or route.get("route", "")
        if not isinstance(path, str) or not path.startswith("/"):
            incomplete.append(f"not directly probeable: {path}")
            continue
        method = route.get("method", "GET").upper()
        if method == "ANY":
            method = "GET"
        if method not in SAFE_METHODS and not args.aggressive:
            incomplete.append(f"mutating method skipped without --aggressive: {method} {path}")
            continue

        own_path, other_path = object_paths(route, args.own_id, args.other_id)
        if own_path and other_path:
            paths = (own_path, other_path)
        elif re.search(r":\w+|%s|\{[^}]+\}", path) or route.get("own_path") or route.get("other_path"):
            incomplete.append(f"concrete object paths missing: {path}")
            continue
        else:
            paths = (path,)
        if any(not isinstance(p, str) or not p.startswith("/") or p.startswith("//") for p in paths):
            incomplete.append(f"expected local paths: {path}")
            continue

        probes = [("anonymous", paths[0], {}, "deny")]
        if own_path and other_path:
            if not a_headers or not b_headers or a_headers == b_headers or own_path == other_path:
                incomplete.append(f"two distinct test identities and objects required: {path}")
            else:
                probes.extend([
                    ("A owns A", own_path, a_headers, "allow"),
                    ("A requests B", other_path, a_headers, "deny"),
                    ("B requests A", own_path, b_headers, "deny"),
                ])
                tampered = tamper(args.a_token) if args.a_token else None
                if tampered:
                    probes.append(("tampered A token", own_path, {"Authorization": f"Bearer {tampered}"}, "deny"))
                elif args.a_token:
                    incomplete.append(f"A token could not be tampered as JWT: {path}")

        for name, probe_path, headers, expected in probes:
            status, error = request_status(opener, joined(args.base_url, probe_path), method, headers, args.timeout)
            item = {"route": probe_path, "method": method, "probe": name, "status": status, "expected": expected}
            if error is not None or status is None:
                item["outcome"] = "INCOMPLETE"
                item["error"] = error
                incomplete.append(f"request failed: {name} {probe_path}: {error}")
            elif expected == "deny" and 200 <= status < 300:
                item["outcome"] = "VULNERABLE"
                vulnerabilities.append(item.copy())
            elif (expected == "allow" and status == 200) or (expected == "deny" and denied(status)):
                item["outcome"] = "SAFE"
            else:
                item["outcome"] = "INCOMPLETE"
                incomplete.append(f"verify {name} manually: {probe_path} got {status}")
            results.append(item)

    output = {
        "status": "VULNERABLE" if vulnerabilities else ("INCOMPLETE" if incomplete else "PASS"),
        "vulnerabilities": vulnerabilities,
        "results": results,
        "incomplete": incomplete,
    }
    print(json.dumps(output, indent=2))
    raise SystemExit(1 if vulnerabilities else (2 if incomplete else 0))


if __name__ == "__main__":
    main()
