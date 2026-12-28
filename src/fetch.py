"""Stage 1 (has network, runs no package code).

Compares lockfiles between the base commit and the pull request, downloads the
old and new version of every package that changed, and hands them to stage 2.
"""
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

BASE = os.environ.get("CHAINGUARD_BASE_REVISION", "")
WORK = Path(os.environ.get("DETONATE_WORK", "/var/tmp/detonate-fetch"))
OUT = Path(os.environ.get("DETONATE_OUT", "detonate-out"))
MAX_PACKAGES = int(os.environ.get("DETONATE_MAX_PACKAGES", "200"))
PARTS, PART_BYTES = 4, 60 * 1024 * 1024
SAFE_NAME = re.compile(r"^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$")
SAFE_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]+$")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=False)


def show(rev, path):
    result = git("show", f"{rev}:{path}")
    return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else None


def runs_here(entry):
    """Whether npm would install this lockfile entry on this machine."""
    cpu = {"aarch64": "arm64", "x86_64": "x64"}.get(platform.machine(), platform.machine())
    for key, mine in (("os", "linux"), ("cpu", cpu), ("libc", "glibc")):
        allowed = entry.get(key) or []
        allowed = [allowed] if isinstance(allowed, str) else allowed
        if f"!{mine}" in allowed:
            return False
        wanted = [a for a in allowed if not a.startswith("!")]
        if wanted and mine not in wanted:
            return False
    return True


def npm_packages(text):
    """{install path: (name, version, integrity)} from a package-lock.json."""
    found = {}
    for path, entry in (json.loads(text).get("packages") or {}).items():
        if "node_modules/" not in path or entry.get("link") or not entry.get("version"):
            continue
        name = entry.get("name") or path.split("node_modules/")[-1]
        found[path] = (name, entry["version"], entry.get("integrity", ""))
    return found


def python_packages(path, text):
    """{name: version} from uv.lock, poetry.lock or pinned requirements."""
    if path.endswith(".lock"):
        return {p["name"].lower(): p["version"]
                for p in tomllib.loads(text).get("package", []) if p.get("version")}
    pins = {}
    for line in text.splitlines():
        match = re.match(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
        if match:
            pins[re.sub(r"[-_.]+", "-", match[1]).lower()] = match[2]
    return pins


def line_of(text, pattern):
    for number, line in enumerate(text.splitlines(), 1):
        if re.search(pattern, line, re.IGNORECASE):
            return number
    return 1


def changed_npm(path, base_text, head_text):
    base = npm_packages(base_text) if base_text else {}
    known = set(base.values())
    entries = json.loads(head_text)["packages"]
    jobs = {}
    for where, (name, version, integrity) in npm_packages(head_text).items():
        if (name, version, integrity) in known or (name, version) in jobs:
            continue
        previous = next(((p, v) for p, v in base.items() if p == where), None) or \
            next(((p, v) for p, v in base.items() if v[0] == name), None)
        jobs[(name, version)] = {
            "eco": "npm", "name": name, "new": version, "file": path,
            "line": line_of(head_text, r'^\s*"' + re.escape(where) + r'"\s*:'),
            "new_path": where, "runs_here": runs_here(entries[where]),
            "old": previous[1][1] if previous else None,
            "old_path": previous[0] if previous else None,
        }
    return list(jobs.values())


def changed_python(path, base_text, head_text):
    base = python_packages(path, base_text) if base_text else {}
    jobs = []
    for name, version in python_packages(path, head_text).items():
        if base.get(name) == version:
            continue
        loose = re.sub(r"-", "[-_.]", re.escape(name).replace(r"\-", "-"))
        pattern = rf'^name = "{loose}"' if path.endswith(".lock") else rf"^\s*{loose}\b"
        jobs.append({"eco": "pypi", "name": name, "new": version, "old": base.get(name),
                     "file": path, "line": line_of(head_text, pattern), "runs_here": True})
    return jobs


def closure(tree, starts):
    """Installed folders that the given packages can load, following Node's lookup."""
    seen, queue = set(), [s for s in starts if (tree / s).is_dir()]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            meta = json.loads((tree / current / "package.json").read_text())
        except (OSError, ValueError):
            continue
        for key in ("dependencies", "optionalDependencies", "peerDependencies"):
            for dep in meta.get(key) or {}:
                folder = Path(current)
                while True:
                    candidate = folder / "node_modules" / dep
                    if (tree / candidate).is_dir():
                        queue.append(str(candidate))
                        break
                    if folder == Path("."):
                        break
                    folder = folder.parent
    return seen


def fetch_npm(rev, lockfile, wanted, dest):
    """Install the lockfile with scripts off, then keep only what the packages need."""
    side = WORK / "npm" / dest.name / re.sub(r"\W", "_", lockfile)
    side.mkdir(parents=True)
    archive = subprocess.run(["git", "archive", rev], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(side)], input=archive.stdout, check=True)
    project = side / Path(lockfile).parent
    result = subprocess.run(
        ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"],
        cwd=project, capture_output=True, text=True, check=False)
    if result.returncode:
        return "npm ci failed: " + (result.stderr.strip().splitlines() or ["no output"])[0][:200]
    target = dest / re.sub(r"\W", "_", lockfile)
    for folder in sorted(closure(project, wanted)):
        shutil.copytree(project / folder, target / folder, symlinks=True, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("node_modules"))
    return None


def fetch_python(name, version, dest):
    """Unpack wheels only. Installing a wheel runs no code from the package."""
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
         "--no-compile", "--only-binary=:all:", "--target", str(dest), f"{name}=={version}"],
        capture_output=True, text=True, check=False,
        env={**os.environ, "PIP_CONFIG_FILE": os.devnull})
    if result.returncode:
        return "no wheel could be downloaded for this Python version"
    return None


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    bundle = WORK / "bundle"
    bundle.mkdir(parents=True)
    for part in range(PARTS):
        (OUT / f"part{part}").mkdir(parents=True, exist_ok=True)

    jobs = []
    tracked = git("ls-files", "-z").stdout.decode().split("\0")
    for path in tracked:
        leaf = Path(path).name
        is_npm = leaf in ("package-lock.json", "npm-shrinkwrap.json")
        is_python = leaf in ("uv.lock", "poetry.lock") or re.match(r"requirements.*\.txt$", leaf)
        if not (is_npm or is_python):
            continue
        head_text = show("HEAD", path)
        base_text = show(BASE, path) if BASE else None
        if head_text is None or head_text == base_text:
            continue
        try:
            jobs += (changed_npm if is_npm else changed_python)(path, base_text, head_text)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            print(f"::error file={path}::Could not read this lockfile ({type(error).__name__})")
            return 1

    def label(job):
        return f"{job['name']}@{job['new']}"
    elsewhere = [label(j) for j in jobs if not j["runs_here"]]
    jobs = [j for j in jobs if j["runs_here"]]
    odd = [j for j in jobs if not (SAFE_NAME.match(j["name"]) and SAFE_VERSION.match(j["new"]))]
    jobs = [j for j in jobs if j not in odd]
    skipped = [{"label": label(j), "file": j["file"], "line": j["line"]} for j in odd + jobs[MAX_PACKAGES:]]
    jobs = jobs[:MAX_PACKAGES]
    print(f"{len(jobs)} changed package(s) to detonate, {len(skipped)} skipped, "
          f"{len(elsewhere)} for other platforms")

    for lockfile in sorted({j["file"] for j in jobs if j["eco"] == "npm"}):
        group = [j for j in jobs if j["file"] == lockfile]
        slug = re.sub(r"\W", "_", lockfile)
        for side, rev in (("new", "HEAD"), ("old", BASE)):
            wanted = [j[f"{side}_path"] for j in group if j.get(f"{side}_path")]
            if not wanted:
                continue
            problem = fetch_npm(rev, lockfile, wanted, bundle / side)
            for job in group:
                if job.get(f"{side}_path"):
                    job[f"{side}_tree"] = f"{side}/{slug}"
                    if problem:
                        job[f"{side}_problem"] = problem
    for number, job in enumerate(j for j in jobs if j["eco"] == "pypi"):
        for side in ("new", "old"):
            if job[side]:
                job[f"{side}_tree"] = f"{side}/py{number}"
                problem = fetch_python(job["name"], job[side], bundle / side / f"py{number}")
                if problem:
                    job[f"{side}_problem"] = problem

    (bundle / "plan.json").write_text(json.dumps({"jobs": jobs, "skipped": skipped, "elsewhere": elsewhere}))
    packed = WORK / "bundle.tgz"
    subprocess.run(["tar", "-czf", str(packed), "-C", str(bundle), "."], check=True)
    if packed.stat().st_size > PARTS * PART_BYTES:
        print("::error::The changed packages are too large to pass to the sealed VM")
        return 1
    with packed.open("rb") as source:
        for part in range(PARTS):
            (OUT / f"part{part}" / "data").write_bytes(source.read(PART_BYTES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
