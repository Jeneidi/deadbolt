#!/usr/bin/env python3
"""Inventory web pages, API routes, server actions, and edge functions as JSON."""

import argparse
import json
import re
from pathlib import Path

EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".py"}
SKIP = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv"}


def clean_segments(parts):
    output = []
    for part in parts:
        if part.startswith("(") and part.endswith(")") or part.startswith("@") or part.startswith("_"):
            continue
        part = re.sub(r"^\[\[\.\.\.(.+)\]\]$", r":\1?", part)
        part = re.sub(r"^\[\.\.\.(.+)\]$", r":\1*", part)
        part = re.sub(r"^\[(.+)\]$", r":\1", part)
        output.append(part)
    return "/" + "/".join(output) if output else "/"


def add(routes, route, method, kind, path, root):
    routes.append({
        "route": route,
        "method": method,
        "kind": kind,
        "file": str(path.relative_to(root)),
        "intended_protection": "unclassified",
    })


def next_routes(root, path, text, routes):
    rel = path.relative_to(root)
    parts = rel.parts
    name = path.name

    if "app" in parts:
        index = parts.index("app")
        tail = list(parts[index + 1:-1])
        if name in {"page.js", "page.jsx", "page.ts", "page.tsx"}:
            add(routes, clean_segments(tail), "GET", "page", path, root)
        if name in {"route.js", "route.ts"}:
            methods = sorted(set(re.findall(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b", text)))
            methods += re.findall(r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s*=", text)
            for method in methods or ["ANY"]:
                add(routes, clean_segments(tail), method, "api", path, root)

    if "pages" in parts:
        index = parts.index("pages")
        tail = list(parts[index + 1:])
        stem = path.stem
        if stem.startswith("_"):
            return
        tail[-1] = stem
        if tail[-1] == "index":
            tail.pop()
        kind = "api" if tail and tail[0] == "api" else "page"
        add(routes, clean_segments(tail), "ANY" if kind == "api" else "GET", kind, path, root)

    action_names = []
    if re.search(r"^[\s;]*['\"]use server['\"]", text):
        names = re.findall(r"export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)", text)
        names += re.findall(r"export\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*async\b", text)
        action_names.extend(names)
    action_names += re.findall(r"(?:export\s+)?async\s+function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{\s*['\"]use server['\"]", text)
    action_names += re.findall(r"(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*async\s*\([^)]*\)\s*=>\s*\{\s*['\"]use server['\"]", text)
    for action_name in sorted(set(action_names)):
        add(routes, f"server-action:{action_name}", "POST", "server-action", path, root)


def framework_routes(root, path, text, routes):
    patterns = [
        (r"\b(?:app|router)\.(get|post|put|patch|delete|options|head)\(\s*['\"]([^'\"]+)", "express-api"),
        (r"@(?:app|router)\.(get|post|put|patch|delete|options|head)\(\s*['\"]([^'\"]+)", "fastapi-api"),
    ]
    for pattern, kind in patterns:
        for method, route in re.findall(pattern, text, re.IGNORECASE):
            add(routes, route, method.upper(), kind, path, root)
    for route in re.findall(r"<Route\b[^>]*\bpath\s*=\s*['\"]([^'\"]+)", text):
        add(routes, route, "GET", "client-page", path, root)
    if "createBrowserRouter" in text or "useRoutes" in text:
        for route in re.findall(r"\bpath\s*:\s*['\"]([^'\"]+)", text):
            add(routes, route, "GET", "client-page", path, root)


def edge_routes(root, path, routes):
    rel = path.relative_to(root)
    parts = rel.parts
    if len(parts) >= 4 and parts[0:2] == ("supabase", "functions") and path.stem == "index":
        add(routes, f"/functions/v1/{parts[2]}", "ANY", "edge-function", path, root)
    if len(parts) >= 3 and parts[0:2] == ("netlify", "functions"):
        add(routes, f"/.netlify/functions/{path.stem}", "ANY", "edge-function", path, root)


def inventory(root):
    routes = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in EXTENSIONS:
            continue
        if any(part in SKIP for part in path.relative_to(root).parts):
            continue
        text = path.read_text(encoding="utf-8")
        next_routes(root, path, text, routes)
        framework_routes(root, path, text, routes)
        edge_routes(root, path, routes)
    unique = {(item["route"], item["method"], item["kind"], item["file"]): item for item in routes}
    return sorted(unique.values(), key=lambda item: (item["route"], item["method"], item["file"]))


def demo():
    assert clean_segments(("(account)", "users", "[id]")) == "/users/:id"


def main():
    demo()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", default=".", help="repository root")
    parser.add_argument("--output", help="write JSON here instead of stdout")
    args = parser.parse_args()
    root = Path(args.path).resolve()
    if not root.is_dir():
        parser.error("--path must be a directory")
    try:
        data = {"root": str(root), "routes": inventory(root)}
    except (OSError, UnicodeError) as error:
        parser.error(f"INCOMPLETE: cannot read route source: {error}")
    output = json.dumps(data, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
