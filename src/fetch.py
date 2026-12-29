"""Stage 1 (has network, runs no package code).

Compares lockfiles between the base commit and the pull request, downloads the
old and new version of every package that changed, and hands them to stage 2.
"""
import base64
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

BASE = os.environ.get("CHAINGUARD_BASE_REVISION", "")
WORK = Path(os.environ.get("DETONATE_WORK", "/var/tmp/detonate-fetch"))
OUT = Path(os.environ.get("DETONATE_OUT", "detonate-out"))
MAX_PACKAGES = int(os.environ.get("DETONATE_MAX_PACKAGES", "200"))
PARTS, PART_BYTES = 4, 60 * 1024 * 1024
REGISTRY = "https://registry.npmjs.org/"
REGISTRY_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"}
NODE_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
SAFE_NAME = re.compile(r"^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$")
SAFE_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]+$")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=False)


def show(rev, path):
    result = git("show", f"{rev}:{path}")
    return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else None


class Unsupported(Exception):
    """A lockfile or package this Check cannot test. Reported, never ignored."""


class DownloadFailed(Exception):
    """Something that should have been downloadable was not. Fails the Check."""


# --- Lockfiles -------------------------------------------------------------
# Each reader returns {id: package}. A package holds its name, version, checksum,
# where to download it, which other ids it loads, and its line in the lockfile.

def package(key, name, version, source, integrity="", deps=(), limits=None):
    return {"key": key, "name": name, "version": str(version), "source": source,
            "integrity": integrity or "", "deps": list(deps), "limits": limits}


def plain(text):
    """Lockfile text is untrusted: keep it from forging log commands."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text)).replace("%", "%25").replace("::", ": :")[:120]


def source_of(resolved, name="", version=""):
    """("registry", ""), ("file", path), ("wrong", address) or ("other", address)."""
    resolved = resolved or ""
    if resolved.startswith("file:"):
        return "file", resolved[5:].split("#")[0].split("::")[0]
    address = urllib.parse.urlparse(resolved)
    if not resolved:
        return "registry", ""
    if address.hostname in REGISTRY_HOSTS:
        expected = f"/{name}/-/{name.split('/')[-1]}-{version.split('+')[0]}.tgz"
        return ("registry", "") if urllib.parse.unquote(address.path) == expected else ("wrong", resolved)
    return "other", re.sub(r"//[^/@]*@", "//", resolved)


def split_spec(spec):
    """"@scope/name@range" -> ("@scope/name", "range")"""
    at = spec.find("@", 1)
    return (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")


def read_npm(text):
    data = json.loads(text)
    entries = data.get("packages")
    if entries is None:
        if data.get("dependencies"):
            raise Unsupported("this lockfile is from npm 6 or older. Run npm install with a newer npm")
        return {}

    def lookup(folder, name):
        while True:
            found = f"{folder}/node_modules/{name}" if folder else f"node_modules/{name}"
            if found in entries:
                return None if entries[found].get("link") else found
            if not folder:
                return None
            at = folder.rfind("node_modules/")
            folder = folder[:at].rstrip("/") if at >= 0 else folder.rpartition("/")[0]

    packages = {}
    for path, entry in entries.items():
        if "node_modules/" not in path or entry.get("link") or entry.get("inBundle") or not entry.get("version"):
            continue
        wanted = {**(entry.get("peerDependencies") or {}), **(entry.get("dependencies") or {}),
                  **(entry.get("optionalDependencies") or {})}
        name = entry.get("name") or path.split("node_modules/")[-1]
        packages[path] = package(
            path, name, entry["version"], source_of(entry.get("resolved"), name, entry["version"]),
            entry.get("integrity"),
            [(name, lookup(path, name)) for name in wanted],
            {key: entry.get(key) for key in ("os", "cpu", "libc")})
    return packages


def read_pnpm(text):
    packages = {}
    for document in yaml.load_all(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
        if not isinstance(document, dict):
            continue
        if float(str(document.get("lockfileVersion", "0")).split("-")[0]) < 6:
            raise Unsupported("this lockfile is from pnpm 7 or older. Run pnpm install with pnpm 8 or newer")
        entries = {str(k).lstrip("/"): (k, v or {}) for k, v in (document.get("packages") or {}).items()}
        links = {}
        for key, entry in (document.get("snapshots") or document.get("packages") or {}).items():
            links.setdefault(str(key).lstrip("/").split("(")[0], entry or {})
        for full, (key, entry) in entries.items():
            ident = full.split("(")[0]
            resolution = entry.get("resolution") or {}
            if ident in packages or resolution.get("type") == "directory":
                continue
            name, version = split_spec(ident)
            name, version = entry.get("name") or name, entry.get("version") or version
            source = source_of(resolution.get("tarball"), name, str(version))
            if resolution.get("type") == "git" or resolution.get("repo"):
                source = "other", str(resolution.get("repo"))
            deps = []
            snapshot = links.get(ident, {})
            for alias, target in {**(snapshot.get("dependencies") or {}),
                                  **(snapshot.get("optionalDependencies") or {})}.items():
                target = str(target).lstrip("/").split("(")[0]
                if not target.startswith("link:"):
                    deps.append((alias, [target, f"{alias}@{target}"]))
            packages[ident] = package(str(key), name, version, source, resolution.get("integrity"), deps,
                                      {k: entry.get(k) for k in ("os", "cpu", "libc")})
    for entry in packages.values():
        entry["deps"] = [(a, next((t for t in options if t in packages), None)) for a, options in entry["deps"]]
    return packages


def read_yarn(text):
    if re.search(r"^__metadata:", text, re.MULTILINE):
        return read_yarn_berry(text)
    packages, specs, entry, section = {}, {}, None, None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        words = [a or b for a, b in re.findall(r'"([^"]*)"|([^\s"]+)', line)]
        if not line.startswith(" "):
            keys = [k.strip().strip('"') for k in line.rstrip(":").split(", ")]
            name, wanted = split_spec(keys[0])
            if wanted.startswith("npm:"):
                name = split_spec(wanted[4:])[0]
            entry = packages[keys[0]] = package(keys[0], name, "", ("registry", ""))
            specs.update(dict.fromkeys(keys, keys[0]))
        elif not line.startswith("    "):
            section = words[0].rstrip(":")
            if section == "version":
                entry["version"] = words[1]
            elif section == "resolved":
                entry["source"] = source_of(words[1], entry["name"], entry["version"])
                digest = words[1].rpartition("#")[2]
                if re.fullmatch(r"[0-9a-f]{40}", digest):
                    entry["integrity"] = "sha1-" + base64.b64encode(bytes.fromhex(digest)).decode()
            elif section == "integrity":
                entry["integrity"] = " ".join(words[1:])
        elif section in ("dependencies", "optionalDependencies") and len(words) > 1:
            entry["deps"].append((words[0], f"{words[0]}@{' '.join(words[1:])}"))
    for entry in packages.values():
        entry["deps"] = [(a, specs.get(t)) for a, t in entry["deps"]]
    return packages


def read_yarn_berry(text):
    packages, specs = {}, {}
    for key, entry in yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)).items():
        if key == "__metadata" or entry.get("linkType") == "soft":
            continue
        resolution = str(entry["resolution"])
        name, target = split_spec(resolution)
        if target.startswith("npm:") and "__archiveUrl" not in target or target.startswith("patch:"):
            source = "registry", ""
        else:
            source = source_of(target)
        limits = {}
        for field, value in re.findall(r"\b(os|cpu|libc)=([\w-]+)", str(entry.get("conditions") or "")):
            limits.setdefault(field, []).append(value)
        # Yarn's checksum covers its own zip file, so it can only show that something changed.
        checksum = "yarn:" + str(entry.get("checksum") or "").rpartition("/")[2]
        packages[resolution] = package(key, name, entry["version"], source, checksum,
                                       (entry.get("dependencies") or {}).items(), limits)
        specs.update(dict.fromkeys(str(key).split(", "), resolution))
    for entry in packages.values():
        entry["deps"] = [(a, specs.get(f"{a}@{r}") or specs.get(f"{a}@npm:{r}")) for a, r in entry["deps"]]
    return packages


def read_lock(path, text):
    leaf = Path(path).name
    return (read_pnpm if leaf == "pnpm-lock.yaml" else read_yarn if leaf == "yarn.lock" else read_npm)(text)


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


def runs_here(limits):
    """Whether a package manager would install this package on this machine."""
    cpu = {"aarch64": "arm64", "x86_64": "x64"}.get(platform.machine(), platform.machine())
    for key, mine in (("os", "linux"), ("cpu", cpu), ("libc", "glibc")):
        allowed = (limits or {}).get(key) or []
        allowed = [allowed] if isinstance(allowed, str) else allowed
        if f"!{mine}" in allowed:
            return False
        wanted = [a for a in allowed if not a.startswith("!")]
        if wanted and mine not in wanted:
            return False
    return True


def fits(entry):
    """runs_here, asking the registry when the lockfile does not say (Yarn 1)."""
    if entry["limits"] is None:
        entry["limits"] = {}
        if entry["source"][0] == "registry":
            entry["limits"] = json.loads(download(f"{REGISTRY}{entry['name']}/{entry['version']}"))
    return runs_here(entry["limits"])


def changed_node(path, base_text, head_text):
    """One job per package that the pull request adds or alters, also when only the
    checksum or the download address of the same version changed."""
    base = read_lock(path, base_text) if base_text else {}
    head = read_lock(path, head_text)
    def identity(entry):
        return entry["name"], entry["version"], entry["integrity"], entry["source"]
    known = {identity(e) for e in base.values()}
    kept = {(e["name"], e["version"]) for e in head.values()}
    lines = {}
    for number, line in enumerate(head_text.splitlines(), 1):
        lines.setdefault(re.sub(r"""["']|:?\s*[{]?$""", "", line.strip()), number)
    jobs = {}
    for ident, entry in head.items():
        this = identity(entry)
        if this in known or this in jobs:
            continue
        # Compare with the version this one replaces: same place first, then one that went away.
        older = sorted((i for i, e in base.items() if e["name"] == entry["name"]),
                       key=lambda i: (i != ident, (base[i]["name"], base[i]["version"]) in kept))
        jobs[this] = {"eco": "npm", "name": entry["name"], "new": entry["version"], "file": path,
                      "line": lines.get(entry["key"].replace('"', "").replace("'", ""), 1), "new_id": ident,
                      "old": base[older[0]]["version"] if older else None,
                      "old_id": older[0] if older else None}
    with ThreadPoolExecutor(8) as pool:
        for job, here in zip(jobs.values(), pool.map(lambda j: fits(head[j["new_id"]]), jobs.values())):
            job["runs_here"] = here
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


# --- Downloads -------------------------------------------------------------

def download(url):
    for attempt in range(6):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code in (401, 403, 404, 410):
                raise DownloadFailed(f"the registry answered {error.code}") from None
        except OSError:
            pass
        time.sleep(min(2 ** attempt, 10) / 2)
    raise DownloadFailed("the registry could not be reached. Run the check again")


def matches(data, integrity):
    """Check a download against the lockfile, using the strongest checksum it gives."""
    for kind in ("sha512", "sha384", "sha256", "sha1"):
        sums = [s.split("-", 1)[1].split("?")[0] for s in integrity.split() if s.startswith(kind + "-")]
        if sums:
            return base64.b64encode(hashlib.new(kind, data).digest()).decode() in sums
    return True


def tarball(entry, rev, lockfile):
    kind, where = entry["source"]
    if kind == "other":
        raise Unsupported(f"it does not come from the npm registry ({plain(where)})")
    if kind == "wrong":
        raise DownloadFailed(f"the lockfile gives it the address of something else, {plain(where)}")
    if not (SAFE_NAME.match(entry["name"]) and SAFE_VERSION.match(entry["version"])):
        raise Unsupported("it has an unusual name or version")
    if kind == "file":
        path = os.path.normpath(os.path.join(os.path.dirname(lockfile), where))
        found = git("show", f"{rev}:{path}")
        if found.returncode:
            raise Unsupported(f"{path} is not a file in this repository")
        data = found.stdout
    else:
        leaf = entry["name"].split("/")[-1]
        url = f"{REGISTRY}{entry['name']}/-/{leaf}-{entry['version'].split('+')[0]}.tgz"
        for _ in range(3):
            data = download(url)
            if matches(data, entry["integrity"]):
                break
    if not matches(data, entry["integrity"]):
        raise DownloadFailed("the download does not match the checksum in the lockfile")
    return data


def unpack(data, folder):
    """Extract a package. The "data" filter refuses links and paths that leave the folder."""
    folder.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            inner = member.name.removeprefix("./").partition("/")[2]
            if inner and (member.isfile() or member.isdir()):
                archive.extract(member.replace(name=inner, deep=False), folder, filter="data")


def link(target, place):
    if not place.is_symlink() and not place.exists():
        place.parent.mkdir(parents=True, exist_ok=True)
        place.symlink_to(os.path.relpath(target, place.parent))


def install(packages, wanted, rev, lockfile, root):
    """Lay out the wanted packages and all they load, without running any code.

    Every package gets its own node_modules folder with links to exactly the
    versions the lockfile gives it. Returns ({id: folder}, {id: exception}).
    """
    folders, problems, queue = {}, {}, list(dict.fromkeys(wanted))
    by_name = {}
    for ident, entry in packages.items():
        by_name.setdefault(entry["name"], ident)

    def place(ident):
        entry = packages[ident]
        try:
            if ident not in wanted and not fits(entry):
                return None
            data = tarball(entry, rev, lockfile)
            folder = root / slots[ident] / "node_modules" / entry["name"]
            unpack(data, folder)
            return folder
        except (Unsupported, DownloadFailed) as error:
            return error
        except (tarfile.TarError, OSError, EOFError) as error:
            return Unsupported(f"its archive could not be unpacked ({type(error).__name__})")

    slots, metas = {}, {}
    with ThreadPoolExecutor(12) as pool:
        while queue:
            for ident in queue:
                slots[ident] = f"p{len(slots)}"
            following = []
            for ident, result in zip(queue, list(pool.map(place, queue))):
                if isinstance(result, Exception):
                    problems[ident] = result
                    continue
                if result is None:
                    continue
                folders[ident] = result
                try:
                    meta = json.loads((result / "package.json").read_text("utf-8"))
                except (OSError, ValueError):
                    meta = {}
                metas[ident] = meta = meta if isinstance(meta, dict) else {}
                known = {alias for alias, _ in packages[ident]["deps"]}
                peers = meta.get("peerDependencies")
                for peer in peers if isinstance(peers, dict) else ():
                    if peer not in known and peer in by_name:
                        packages[ident]["deps"].append((peer, by_name[peer]))
                following += [target for _, target in packages[ident]["deps"] if target]
            queue = [i for i in dict.fromkeys(following) if i not in slots]
    for ident, folder in folders.items():
        modules = root / slots[ident] / "node_modules"
        for alias, target in packages[ident]["deps"]:
            if target not in folders or not SAFE_NAME.match(alias):
                continue
            link(folders[target], modules / alias)
            commands = metas[target].get("bin") or {}
            if isinstance(commands, str):
                commands = {packages[target]["name"].split("/")[-1]: commands}
            for command, script in commands.items() if isinstance(commands, dict) else ():
                script = os.path.normpath(os.path.join("/", str(script))).lstrip("/")
                if SAFE_NAME.match(command) and (folders[target] / script).is_file():
                    (folders[target] / script).chmod(0o755)
                    link(folders[target] / script, modules / ".bin" / command)
    return folders, problems


def fetch_python(name, version, dest):
    """Unpack wheels only. Installing a wheel runs no code from the package."""
    command = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--retries", "5",
               "--no-compile", "--only-binary=:all:", "--target", str(dest), f"{name}=={version}"]
    for _ in range(3):
        result = subprocess.run(command, capture_output=True, text=True, check=False,
                                env={**os.environ, "PIP_CONFIG_FILE": os.devnull})
        if result.returncode == 0:
            return None
        if "No matching distribution" in result.stderr:
            return "there is no ready-built wheel for this Python version"
        shutil.rmtree(dest, ignore_errors=True)
    return "pip could not download it"


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    bundle = WORK / "bundle"
    bundle.mkdir(parents=True)
    for part in range(PARTS):
        (OUT / f"part{part}").mkdir(parents=True, exist_ok=True)

    jobs, texts, skipped, failed = [], {}, [], 0
    for path in git("ls-files", "-z").stdout.decode().split("\0"):
        leaf = Path(path).name
        is_node = leaf in NODE_LOCKS
        if not (is_node or leaf in ("uv.lock", "poetry.lock") or re.match(r"requirements.*\.txt$", leaf)):
            continue
        head_text, base_text = show("HEAD", path), show(BASE, path) if BASE else None
        if head_text is None or head_text == base_text:
            continue
        texts[path] = {"new": head_text, "old": base_text}
        try:
            jobs += (changed_node if is_node else changed_python)(path, base_text, head_text)
        except Unsupported as error:
            skipped.append({"label": f"{path}, because {error}", "file": path, "line": 1})
        except Exception as error:  # a lockfile we cannot read must never look like a pass
            print(f"::error file={plain(path)}::Could not read this lockfile ({type(error).__name__})")
            return 1

    def label(job):
        return f"{job['name']}@{job['new']}"
    elsewhere = [label(j) for j in jobs if not j["runs_here"]]
    jobs = [j for j in jobs if j["runs_here"]]
    skipped += [{"label": label(j), "file": j["file"], "line": j["line"]} for j in jobs[MAX_PACKAGES:]]
    jobs = jobs[:MAX_PACKAGES]
    print(f"{len(jobs)} changed package(s) to detonate, {len(skipped)} skipped, "
          f"{len(elsewhere)} for other platforms")

    for lockfile in sorted({j["file"] for j in jobs if j["eco"] == "npm"}):
        group = [j for j in jobs if j["file"] == lockfile]
        for side, rev in (("new", "HEAD"), ("old", BASE)):
            wanted = [j[f"{side}_id"] for j in group if j[f"{side}_id"]]
            if not wanted:
                continue
            root = bundle / side / re.sub(r"\W", "_", lockfile)
            folders, problems = install(read_lock(lockfile, texts[lockfile][side]), wanted, rev, lockfile, root)
            for job in group:
                ident = job.pop(f"{side}_id")
                if ident in folders:
                    job[f"{side}_path"] = str(folders[ident].relative_to(bundle))
                elif ident:
                    job[f"{side}_problem"] = str(problems.get(ident, "it was not downloaded"))
                    if side == "new" and isinstance(problems.get(ident), DownloadFailed):
                        job["failed"] = True
    for number, job in enumerate(j for j in jobs if j["eco"] == "pypi"):
        for side in ("new", "old"):
            if job[side]:
                job[f"{side}_path"] = f"{side}/py{number}"
                problem = fetch_python(job["name"], job[side], bundle / side / f"py{number}")
                if problem:
                    job[f"{side}_problem"] = problem

    for job in jobs:
        if job.pop("failed", False):
            failed += 1
            print(f"::error file={plain(job['file'])},line={job['line']}::Could not test {plain(label(job))}: "
                  f"{job['new_problem']}.")
    if failed:
        return 1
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
