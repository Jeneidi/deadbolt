#!/usr/bin/env python3
"""Detect the web stack from manifests, config files, and source hints."""

import argparse
import json
from pathlib import Path

SKIP = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv"}


def package_names(root):
    path = root / "package.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return set()
    if not isinstance(data, dict):
        raise ValueError("package.json must contain an object")
    names = set()
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        value = data.get(key, {})
        if isinstance(value, dict):
            names.update(value)
    return names


def python_names(root):
    manifests = []
    for name in ("requirements.txt", "pyproject.toml", "Pipfile"):
        try:
            manifests.append((root / name).read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
    return "\n".join(manifests).lower()


def source_hint(root, needles, limit=400):
    checked = 0
    for path in root.rglob("*"):
        if checked >= limit:
            break
        if not path.is_file() or any(part in SKIP for part in path.parts):
            continue
        if path.suffix.lower() not in {".js", ".jsx", ".ts", ".tsx", ".py", ".json", ".toml"}:
            continue
        checked += 1
        text = path.read_text(encoding="utf-8").lower()
        if any(needle.lower() in text for needle in needles):
            return True
    return False


def detect(root):
    packages = package_names(root)
    py = python_names(root)
    files = {p.name for p in root.iterdir()} if root.is_dir() else set()

    framework = []
    if "next" in packages or any(name.startswith("next.config.") for name in files):
        framework.append("Next.js")
    if "vite" in packages or any(name.startswith("vite.config.") for name in files):
        framework.append("Vite")
    if "react" in packages:
        framework.append("React")

    backend = []
    if "express" in packages:
        backend.append("Express")
    for name, label in (("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django")):
        if name in py:
            backend.append(label)
    if "next" in packages:
        backend.append("Next.js route handlers or server actions")

    database = []
    if any("supabase" in p for p in packages) or (root / "supabase").exists():
        database.append("Supabase")
    if any("firebase" in p for p in packages) or "firebase.json" in files:
        database.append("Firebase")
    if any(p in packages for p in {"pg", "postgres", "@prisma/client", "prisma"}) or any(x in py for x in ("psycopg", "asyncpg", "sqlalchemy")):
        database.append("Postgres")

    deploy = []
    if "vercel.json" in files or (root / ".vercel").exists():
        deploy.append("Vercel")
    if "netlify.toml" in files or (root / ".netlify").exists():
        deploy.append("Netlify")

    llm_packages = {"openai", "anthropic", "@anthropic-ai/sdk", "@google/generative-ai", "ai"}
    llm = bool(packages & llm_packages) or any(x in py for x in ("openai", "anthropic", "google-generativeai"))
    if not llm:
        llm = source_hint(root, ("chat.completions", "responses.create", "generatetext", "streamtext", "googlegenerativeai"))

    return {
        "path": str(root.resolve()),
        "framework": framework or ["not detected"],
        "backend": backend or ["not detected"],
        "database": database or ["not detected"],
        "deploy_target": deploy or ["not detected"],
        "llm_surface": llm,
    }


def demo():
    assert isinstance(detect(Path("."))["llm_surface"], bool)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", default=".", help="repository root")
    parser.add_argument("--output", help="write JSON to this file")
    args = parser.parse_args()
    root = Path(args.path)
    if not root.is_dir():
        parser.error("--path must be a directory")
    try:
        output = json.dumps(detect(root), indent=2) + "\n"
    except (OSError, ValueError) as error:
        parser.error(f"INCOMPLETE: cannot inspect stack: {error}")
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
