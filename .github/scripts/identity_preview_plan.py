"""Conservative change planning for the identity preview workflow."""
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys


FULL = dict(go_mode="full", web=True, windows=True, image=True)
DOCS = {"README.md", "README_EN.md", "clients/README.md",
        "deploy/identity-preview/README.md", "deploy/identity-preview/compose.yml",
        ".github/workflows/ci.yml", ".github/workflows/identity-preview.yml"}


def classify(paths, full=False):
    if full:
        return FULL.copy()
    plan = dict(go_mode="none", web=False, windows=False, image=False)
    for path in paths:
        if (path in DOCS or (path.startswith("docs/") and path.endswith(".md"))
                or path in {".github/scripts/identity_preview_plan.py", ".github/scripts/test_identity_preview_plan.py"}):
            continue
        if path == ".github/workflows/identity-windows-client.yml" or path.startswith("clients/windows/"):
            plan["windows"] = True
        elif path.startswith("internal/i18n/locales/") and path.endswith((".json", ".json.gz")):
            if plan["go_mode"] == "none":
                plan["go_mode"] = "locale"
            plan["image"] = True
        elif path.endswith(".go"):
            plan.update(go_mode="affected", windows=True, image=True)
            if path.startswith("web/"):
                plan["web"] = True
        elif path.startswith("web/"):
            plan.update(web=True, image=True)
        else:
            # Shared inputs, resources, build configuration, unknown files:
            # never silently exclude tests or the image.
            return FULL.copy()
    return plan


def changed_paths():
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        return None
    try:
        runs = json.loads(subprocess.check_output([
            "gh", "api", "--method", "GET",
            f'repos/{os.environ["GITHUB_REPOSITORY"]}/actions/workflows/identity-preview.yml/runs',
            "-f", f'branch={os.environ["GITHUB_REF_NAME"]}',
            "-f", "status=success", "-f", "per_page=30",
        ], text=True))["workflow_runs"]
        head = os.environ["GITHUB_SHA"]
        for run in runs:
            base = run["head_sha"]
            if base == head or str(run["id"]) == os.environ["GITHUB_RUN_ID"]:
                continue
            if subprocess.run(["git", "merge-base", "--is-ancestor", base, head]).returncode == 0:
                raw = subprocess.check_output(["git", "diff", "--name-only", "-z", "--no-renames", base, head])
                paths = [p.decode("utf-8") for p in raw.split(b"\0") if p]
                if len(raw) > 30000 or len(paths) > 300:
                    return None
                print(f"Baseline: {base}; changes: {paths!r}")
                return paths
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"Cannot determine trustworthy baseline: {exc}")
    return None


def write_plan():
    paths = changed_paths()
    plan = classify(paths or [], full=paths is None)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for key, value in plan.items():
            print(f"{key}={str(value).lower() if isinstance(value, bool) else value}", file=output)
        print("changed=" + json.dumps(paths or [], ensure_ascii=True), file=output)
    print(f"Test plan: {plan}")


def parse_packages(raw):
    decoder = json.JSONDecoder()
    packages = []
    while raw.strip():
        value, end = decoder.raw_decode(raw.lstrip())
        packages.append(value)
        raw = raw.lstrip()[end:]
    return packages


def affected_packages(packages, paths, root):
    by_dir = {Path(p["Dir"]).resolve(): p["ImportPath"] for p in packages}
    affected = set()
    for path in paths:
        if not path.endswith(".go") or path.startswith("clients/windows/"):
            continue
        package = by_dir.get((root / PurePosixPath(path).parent).resolve())
        if package is None:
            # Deleted or platform-only package: do not guess.
            return ["./..."]
        affected.add(package)
    locale = by_dir.get((root / "internal/i18n").resolve())
    if not affected or locale is None:
        return ["./..."]
    # Include i18n contract tests because Go code may add translated strings.
    # Add after dependency expansion to avoid selecting every i18n consumer.
    reverse = {}
    for p in packages:
        for key in ("Imports", "TestImports", "XTestImports"):
            for dep in p.get(key, []):
                reverse.setdefault(dep, set()).add(p["ImportPath"])
    pending = list(affected)
    while pending:
        for dependent in reverse.get(pending.pop(), set()) - affected:
            affected.add(dependent)
            pending.append(dependent)
    affected.add(locale)
    return sorted(affected)


def run_go():
    mode = os.environ["GO_MODE"]
    targets = ["./..."]
    if mode == "locale":
        targets = ["./internal/i18n/..."]
    elif mode == "affected":
        try:
            packages = parse_packages(subprocess.check_output(["go", "list", "-json", "./..."], text=True))
            targets = affected_packages(packages, json.loads(os.environ["CHANGED_JSON"]), Path.cwd())
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            print(f"Dependency analysis failed; using full suite: {exc}")
    elif mode != "full":
        raise ValueError(f"Unexpected Go test mode: {mode}")
    print(f"Go targets ({len(targets)}): {' '.join(targets)}", flush=True)
    subprocess.run(["go", "vet", *targets], check=True)
    subprocess.run(["go", "test", "-race", *targets], check=True)


if __name__ == "__main__":
    {"plan": write_plan, "test": run_go}[sys.argv[1]]()
