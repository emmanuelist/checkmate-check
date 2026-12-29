"""Stage 1 (has network, runs no package code).

Compares lockfiles between the base commit and the pull request, downloads the
old and new version of every package that changed, and hands them to stage 2.
"""
import base64
import hashlib
import http.client
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from pip._vendor.packaging.markers import InvalidMarker, Marker, UndefinedComparison, UndefinedEnvironmentName
from pip._vendor.packaging.requirements import InvalidRequirement, Requirement
from pip._vendor.packaging.tags import sys_tags
from pip._vendor.packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename

BASE = os.environ.get("CHAINGUARD_BASE_REVISION", "")
WORK = Path(os.environ.get("FORETASTER_WORK", "/var/tmp/foretaster-fetch"))
OUT = Path(os.environ.get("FORETASTER_OUT", "foretaster-out"))
MAX_PACKAGES = int(os.environ.get("FORETASTER_MAX_PACKAGES", "200"))
CACHE = WORK / "downloads"
# Chainguard Checks allows 64 MiB per output and 1 GiB for everything a check reads.
PARTS, PART_BYTES = 16, 60 * 1024 * 1024
REGISTRY = "https://registry.npmjs.org/"
REGISTRY_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"}
NODE_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
PYPI_SIMPLE = "https://pypi.org/simple"
PYPI_FILES = "files.pythonhosted.org"
PYTHON_LOCKS = {"uv.lock", "poetry.lock"}
# requirements-dev.txt, dev-requirements.txt, requirements/base.txt
REQUIREMENTS = re.compile(r"requirements[^/]*(/.*)?\.txt$")
INCLUDE = re.compile(r"(?:-[rc]\s*|--(?:requirement|constraint)[\s=]\s*)(.+)")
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
    readers = {"pnpm-lock.yaml": read_pnpm, "yarn.lock": read_yarn, "uv.lock": read_uv, "poetry.lock": read_poetry}
    return readers.get(leaf, read_npm)(text)


def applies(marker):
    """Whether a Python dependency marker holds here. When in doubt, include it."""
    try:
        return not marker or Marker(str(marker)).evaluate()
    except (InvalidMarker, UndefinedComparison, UndefinedEnvironmentName):
        return True


def python_lock(text, describe):
    """Shared by uv.lock and poetry.lock: both are lists of [[package]] tables."""
    entries = tomllib.loads(text).get("package", [])
    starts = [n for n, line in enumerate(text.splitlines(), 1) if line.strip() == "[[package]]"]
    packages, names = {}, {}
    for number, entry in enumerate(entries):
        name = canonicalize_name(entry["name"])
        source, files, deps = describe(entry)
        if source is None:
            continue
        ident = f"{name}#{number}"
        names.setdefault(name, []).append(ident)
        sums = " ".join(sorted(f"{f['file']}:{f.get('hash', '')}" for f in files))
        packages[ident] = package("", name, entry.get("version", "0"), source, sums, deps, {})
        # Point at the version, normally two lines below the start of the table.
        packages[ident].update(files=files, line=starts[number] + 2 if number < len(starts) else 1)
    for entry in packages.values():
        found = []
        for name, version in entry["deps"]:
            options = names.get(canonicalize_name(name), [])
            exact = [i for i in options if packages[i]["version"] == version]
            found += [(name, ident) for ident in (exact or options)[:1]]
        entry["deps"] = found
    return packages


def read_uv(text):
    extras = {}
    data = tomllib.loads(text).get("package", [])
    for entry in data:
        extras[entry["name"]] = entry.get("optional-dependencies") or {}

    def describe(entry):
        source = entry.get("source") or {}
        if {"virtual", "editable", "directory"} & set(source):
            return None, [], []
        files = [{"file": f.get("filename") or urllib.parse.unquote(f.get("url", "").rpartition("/")[2]),
                  "url": f.get("url"), "hash": f.get("hash", "")} for f in entry.get("wheels") or []]
        if source.get("registry", "").rstrip("/") == PYPI_SIMPLE:
            wrong = next((f["url"] for f in files if urllib.parse.urlparse(f["url"] or "").hostname != PYPI_FILES), None)
            where = ("wrong", wrong or "no address") if files and wrong is not None else ("registry", "")
        elif "path" in source:
            where = "file", source["path"]
        else:
            where = "other", next(iter(source.values()), "an unknown place")
        deps = [d for d in entry.get("dependencies") or [] if applies(d.get("marker"))]
        for dep in list(deps):
            for extra in dep.get("extra") or []:
                deps += [d for d in extras.get(dep["name"], {}).get(extra, []) if applies(d.get("marker"))]
        return where, files, [(d["name"], d.get("version")) for d in deps]
    return python_lock(text, describe)


def read_poetry(text):
    old_files = tomllib.loads(text).get("metadata", {}).get("files", {})

    def describe(entry):
        source = entry.get("source") or {}
        files = [{"file": f["file"], "url": None, "hash": f.get("hash", "")}
                 for f in entry.get("files") or old_files.get(entry["name"]) or []]
        kind = source.get("type")
        if kind == "directory":
            return None, [], []
        if not source or source.get("url", "").rstrip("/") == PYPI_SIMPLE:
            where = "registry", ""
        else:
            where = ("file" if kind == "file" else "other"), str(source.get("url"))
        deps = []
        for name, wanted in (entry.get("dependencies") or {}).items():
            choices = wanted if isinstance(wanted, list) else [wanted]
            if any(not isinstance(c, dict) or c.get("optional") or applies(c.get("markers")) for c in choices):
                deps.append((name, None))
        return where, files, deps
    return python_lock(text, describe)


def requirement_lines(text):
    """(line number, content) of a requirements file, without comments and with
    lines that end in a backslash joined to the next one."""
    content, start = "", 0
    for number, line in enumerate(text.splitlines(), 1):
        start = start or number
        line = re.sub(r"(^|\s)#.*", "", line).rstrip()
        content += " " + line.removesuffix("\\")
        if not line.endswith("\\"):
            if content.strip():
                yield start, " ".join(content.split())
            content, start = "", 0
    if content.strip():
        yield start, " ".join(content.split())


PINNED = re.compile(r"([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)(?=$|[\s,;])")


def read_requirements(text):
    """{name: version} for the pinned lines of a requirements file."""
    found = (PINNED.match(line) for _, line in requirement_lines(text))
    return {canonicalize_name(match[1]): match[2] for match in found if match}


def requirement_files(rev):
    """{path: content} of the requirements files in a commit, and of the files they include."""
    tracked = git("ls-tree", "-r", "--name-only", "-z", rev).stdout.decode("utf-8", "replace").split("\0")
    queue, found = [path for path in tracked if REQUIREMENTS.search(path)], {}
    while queue:
        path = queue.pop(0)
        if path in found or path not in tracked or (text := show(rev, path)) is None:
            continue
        found[path] = text
        queue += [included(line, path) for _, line in requirement_lines(text) if INCLUDE.match(line)]
    return found


def included(line, path):
    """The file that a line such as "-r base.txt" names, seen from the file it is in."""
    return os.path.normpath(os.path.join(os.path.dirname(path), INCLUDE.match(line)[1]))


def untested_requirement(line, path, read):
    """(label, reason) for a line that brings in something this Check does not test, or None."""
    if PINNED.match(line):
        return None
    option, _, value = re.sub(r"^(--[\w-]+)=", r"\1 ", line).partition(" ")
    label = re.sub(r"//[^/@\s]*@", "//", line.split(" --hash")[0])  # an address can hold a password
    if INCLUDE.match(line):
        return None if included(line, path) in read else (label, "It is not a file in this repository.")
    if option in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
        return label, "Packages are tested as they are on PyPI, which can differ from what this address gives you."
    if option in ("-e", "--editable"):
        line = value
    elif option.startswith("-"):
        return None
    if "://" in line or line.endswith((".whl", ".tar.gz", ".zip")):
        return label, "Only packages from PyPI are tested."
    if re.match(r"[./]|[\w.-]+/", line):
        return None  # a folder in this repository: the project's own code
    try:
        Requirement(label)
    except InvalidRequirement:
        return None  # pip could not install this either, so it is probably not a requirements file
    return label, 'The version is not fixed, so it can change at any time. Pin it with "==" to have it tested.'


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
    if entry.get("files"):
        # Only wheels for other systems, such as pywin32. Wheels for other Pythons still count as ours.
        machine = platform.machine()
        kinds = [f["file"][:-4].rpartition("-")[2] for f in entry["files"] if f["file"].endswith(".whl")]
        return not kinds or any(k == "any" or "linux" in k and machine in k for k in kinds)
    return runs_here(entry["limits"])


def changed_lock(path, base_text, head_text):
    """One job per package that the pull request adds or alters, also when only the
    checksum or the download address of the same version changed."""
    base = read_lock(path, base_text) if base_text else {}
    head = read_lock(path, head_text)
    def identity(entry):
        return entry["name"], entry["version"], entry["integrity"], entry["source"]
    known = {identity(e) for e in base.values()}
    kept = {(e["name"], e["version"]) for e in head.values()}
    genuine = {(e["name"], e["version"]): e["integrity"] for e in base.values() if e["source"][0] == "registry"}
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
        was = genuine.get((entry["name"], entry["version"]))
        if entry["source"][0] == "other" and was is not None:
            if was and was == entry["integrity"]:
                continue  # a mirror of the same bytes: the checksum still holds the old content
            entry["source"] = "moved", entry["source"][1]
        jobs[this] = {"eco": "pypi" if Path(path).name in PYTHON_LOCKS else "npm", "name": entry["name"], "new": entry["version"], "file": path,
                      "line": entry.get("line") or lines.get(re.sub("[\"']", "", entry["key"]), 1),
                      "new_id": ident, "source": entry["source"],
                      "old": base[older[0]]["version"] if older else None,
                      "old_id": older[0] if older else None}
    with ThreadPoolExecutor(8) as pool:
        for job, here in zip(jobs.values(), pool.map(lambda j: fits(head[j["new_id"]]), jobs.values())):
            job["runs_here"] = here
    trace_arrivals(jobs.values(), head)
    return list(jobs.values())


def trace_arrivals(jobs, head):
    """Note which update brought in each new package, also through other new packages."""
    arrived = {j["new_id"]: j for j in jobs if not j["old"]}
    queue = [(j["new_id"], j) for j in jobs if j["old"]]
    while queue:
        ident, update = queue.pop(0)
        for _, target in head[ident]["deps"]:
            if target in arrived:
                arrived.pop(target)["via"] = {k: update[k] for k in ("name", "old", "new")}
                queue.append((target, update))


def changed_requirements(path, base_text, head_text):
    base = read_requirements(base_text) if base_text else {}
    jobs = []
    for name, version in read_requirements(head_text).items():
        if base.get(name) == version:
            continue
        loose = re.sub(r"-", "[-_.]", re.escape(name).replace(r"\-", "-"))
        jobs.append({"eco": "pypi", "name": name, "new": version, "old": base.get(name),
                     "file": path, "line": line_of(head_text, rf"^\s*{loose}\b"), "runs_here": True})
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
        except (OSError, http.client.HTTPException):  # unreachable, or cut off partway
            pass
        time.sleep(min(2 ** attempt, 10) / 2)
    raise DownloadFailed("the registry could not be reached. Run the check again")


def download_checked(url, good):
    """Download a file once per run and make sure it is the one the lockfile means."""
    saved = CACHE / hashlib.sha256(url.encode()).hexdigest()
    if saved.exists() and good(data := saved.read_bytes()):
        return data
    for _ in range(3):
        data = download(url)
        if good(data):
            CACHE.mkdir(parents=True, exist_ok=True)
            partial = saved.with_suffix(f".{threading.get_ident()}")
            partial.write_bytes(data)
            partial.replace(saved)
            return data
    raise DownloadFailed("the download does not match the checksum in the lockfile")


def matches(data, integrity):
    """Check a download against the lockfile, using the strongest checksum it gives."""
    for kind in ("sha512", "sha384", "sha256", "sha1"):
        sums = [s.split("-", 1)[1].split("?")[0] for s in integrity.split() if s.startswith(kind + "-")]
        if sums:
            return base64.b64encode(hashlib.new(kind, data).digest()).decode() in sums
    return True


def check_source(entry):
    kind, where = entry["source"]
    if kind == "other":
        raise Unsupported(f"it does not come from the public registry ({plain(where)})")
    if kind == "moved":
        raise DownloadFailed(f"this same version came from the public registry before, and now comes from {plain(where)}")
    if kind == "wrong":
        raise DownloadFailed(f"the lockfile gives it the address of something else, {plain(where)}")
    if not (SAFE_NAME.match(entry["name"]) and SAFE_VERSION.match(entry["version"])):
        raise Unsupported("it has an unusual name or version")


def repo_file(rev, lockfile, where):
    path = os.path.normpath(os.path.join(os.path.dirname(lockfile), where))
    found = git("show", f"{rev}:{path}")
    if found.returncode:
        raise Unsupported(f"{plain(path)} is not a file in this repository")
    return found.stdout


def tarball(entry, rev, lockfile):
    check_source(entry)
    if entry["source"][0] == "file":
        data = repo_file(rev, lockfile, entry["source"][1])
        if not matches(data, entry["integrity"]):
            raise DownloadFailed("the file does not match the checksum in the lockfile")
        return data
    leaf = entry["name"].split("/")[-1]
    return download_checked(f"{REGISTRY}{entry['name']}/-/{leaf}-{entry['version'].split('+')[0]}.tgz",
                            lambda data: matches(data, entry["integrity"]))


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


RANK = {tag: number for number, tag in enumerate(sys_tags())}


def wheel(entry, rev, lockfile):
    """Download the locked wheel that fits this Python. Returns (file name, content)."""
    check_source(entry)
    fitting = []
    for item in entry["files"]:
        if not item["file"].endswith(".whl"):
            continue
        try:
            name, version, _, tags = parse_wheel_filename(item["file"])
        except InvalidWheelFilename:
            raise Unsupported("it has a wheel with an unusual name") from None
        if name != entry["name"] or str(version) != str(parse_wheel_filename(
                f"x-{entry['version'].replace('-', '_')}-py3-none-any.whl")[1]):
            raise DownloadFailed(f"the lockfile gives it the file of something else, {plain(item['file'])}")
        ranks = [RANK[tag] for tag in tags if tag in RANK]
        if ranks:
            fitting.append((min(ranks), item["file"], item))
    if not fitting:
        raise Unsupported("there is no ready-built wheel for this Python version")
    item = min(fitting, key=lambda f: f[:2])[2]

    def good(data):
        return hashlib.sha256(data).hexdigest() == item["hash"].removeprefix("sha256:")
    if entry["source"][0] == "file":
        data = repo_file(rev, lockfile, entry["source"][1])
        if not good(data):
            raise DownloadFailed("the file does not match the checksum in the lockfile")
        return item["file"], data
    url = item["url"]
    if not url:  # poetry.lock names the file, PyPI knows its address
        listing = json.loads(download(f"https://pypi.org/pypi/{entry['name']}/{entry['version']}/json"))
        url = next((u["url"] for u in listing["urls"] if u["filename"] == item["file"]), None)
        if not url:
            raise DownloadFailed(f"PyPI has no file called {plain(item['file'])}")
    return item["file"], download_checked(url, good)


PIP = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
       "--no-compile", "--only-binary=:all:"]


def pip(*args):
    return subprocess.run([*PIP, *args], capture_output=True, text=True, check=False,
                          env={**os.environ, "PIP_CONFIG_FILE": os.devnull})


def install_python(packages, wanted, rev, lockfile, root):
    """Unpack each wanted package with the exact wheels its lockfile gives it and its
    dependencies. Unpacking a wheel runs no code from the package."""
    store = root.parent / (root.name + "-wheels")
    store.mkdir(parents=True)
    closures = {}
    for ident in wanted:
        seen, queue = [], [ident]
        while queue:
            current = queue.pop()
            if current not in seen and (current == ident or fits(packages[current])):
                seen.append(current)
                queue += [target for _, target in packages[current]["deps"]]
        closures[ident] = seen

    def fetch(ident):
        try:
            name, data = wheel(packages[ident], rev, lockfile)
        except (Unsupported, DownloadFailed) as error:
            return error
        (store / name).write_bytes(data)
        return store / name
    every = list(dict.fromkeys(i for closure in closures.values() for i in closure))
    with ThreadPoolExecutor(8) as pool:
        wheels = dict(zip(every, pool.map(fetch, every)))
    problems = {i: w for i, w in wheels.items() if isinstance(w, Exception)}
    folders = {}
    for number, (ident, closure) in enumerate(closures.items()):
        if ident in problems:
            continue
        folder = root / f"w{number}"
        result = pip("--no-deps", "--no-index", "--target", str(folder),
                     *(str(wheels[i]) for i in closure if i not in problems))
        if result.returncode:
            problems[ident] = Unsupported("pip could not unpack it for this Python version")
        else:
            folders[ident] = folder
    shutil.rmtree(store)
    return folders, problems


def fetch_python(name, version, dest):
    """For a requirements file, which does not lock dependencies."""
    for _ in range(3):
        result = pip("--retries", "5", "--target", str(dest), f"{name}=={version}")
        if result.returncode == 0:
            return None
        if "No matching distribution" in result.stderr:
            return Unsupported("there is no ready-built wheel for this Python version")
        shutil.rmtree(dest, ignore_errors=True)
    return DownloadFailed("PyPI could not be reached. Run the check again")


def share_copies(bundle):
    """Turn identical files into hard links, so that each is sent once. The old and the
    new version of a package mostly load the same dependencies. Stage 2 undoes this."""
    sizes = {}
    for folder, _, names in os.walk(bundle):
        for name in names:
            path = Path(folder, name)
            if not path.is_symlink() and (info := path.stat()).st_size > 1024:
                sizes.setdefault((info.st_size, info.st_mode), []).append(path)
    for paths in sizes.values():
        first = {}
        for path in paths if len(paths) > 1 else ():
            with path.open("rb") as source:
                original = first.setdefault(hashlib.file_digest(source, "sha256").digest(), path)
            if original is not path:
                path.unlink()
                path.hardlink_to(original)


def hand_over(bundle, jobs):
    """Pack everything for stage 2, split over the outputs. Returns a problem or None."""
    share_copies(bundle)
    with subprocess.Popen(["tar", "-cz", "-C", str(bundle), "."], stdout=subprocess.PIPE) as tar:
        for part in range(PARTS):
            (OUT / f"part{part}").mkdir(parents=True, exist_ok=True)
            (OUT / f"part{part}" / "data").write_bytes(tar.stdout.read(PART_BYTES))
        too_large = bool(tar.stdout.read(1))
        if too_large:
            tar.kill()
    if not too_large:
        return "The changed packages could not be packed" if tar.returncode else None

    def size(job):
        folder = bundle / job.get("new_path", "missing")
        return sum(f.lstat().st_size for f in folder.rglob("*") if f.is_file()) // 1_000_000
    largest = sorted(((size(j), j) for j in jobs), key=lambda s: -s[0])[:3]
    return (f"The changed packages are too large to test together (over {PARTS * PART_BYTES // 1_000_000} MB "
            "compressed). Split this pull request. Largest: "
            + ", ".join(f"{plain(j['name'])} {plain(j['new'])} ({mb} MB)" for mb, j in largest))


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    bundle = WORK / "bundle"
    bundle.mkdir(parents=True)
    jobs, texts, skipped, failed = [], {}, [], 0
    head_files, base_files = requirement_files("HEAD"), requirement_files(BASE) if BASE else {}
    locks = [path for path in git("ls-files", "-z").stdout.decode().split("\0")
             if Path(path).name in NODE_LOCKS | PYTHON_LOCKS]
    for path in [*locks, *head_files]:
        is_lock = path in locks
        if is_lock:
            head_text, base_text = show("HEAD", path), show(BASE, path) if BASE else None
        else:
            head_text, base_text = head_files[path], base_files.get(path)
        if head_text is None or head_text == base_text:
            continue
        texts[path] = {"new": head_text, "old": base_text}
        try:
            found = (changed_lock if is_lock else changed_requirements)(path, base_text, head_text)
            # Requirements files often repeat each other's pins: test the same change once.
            jobs += [j for j in found if is_lock or not any(
                all(j[k] == other[k] for k in ("name", "old", "new")) for other in jobs if "new_id" not in other)]
        except Unsupported as error:
            skipped.append({"label": path, "file": path, "line": 1, "why": f"The reason: {error}."})
            continue
        except Exception as error:  # a lockfile we cannot read must never look like a pass
            print(f"::error file={plain(path)}::Could not read this lockfile ({type(error).__name__})")
            return 1
        if not is_lock:
            before = {line for _, line in requirement_lines(base_text or "")}
            for number, line in requirement_lines(head_text):
                if line not in before and (untested := untested_requirement(line, path, head_files)):
                    skipped.append({"label": untested[0], "file": path, "line": number, "why": untested[1]})

    def label(job):
        return f"{job['name']}@{job['new']}"
    elsewhere = [label(j) for j in jobs if not j["runs_here"]]
    jobs = [j for j in jobs if j["runs_here"]]
    skipped += [{"label": label(j), "file": j["file"], "line": j["line"],
                 "why": "Split the pull request or raise FORETASTER_MAX_PACKAGES."} for j in jobs[MAX_PACKAGES:]]
    jobs = jobs[:MAX_PACKAGES]
    print(f"{len(jobs)} changed package(s) to test, {len(skipped)} skipped, "
          f"{len(elsewhere)} for other platforms")

    for lockfile in sorted({j["file"] for j in jobs if "new_id" in j}):
        group = [j for j in jobs if j["file"] == lockfile]
        setup = install_python if Path(lockfile).name in PYTHON_LOCKS else install
        for side, rev in (("new", "HEAD"), ("old", BASE)):
            wanted = [j[f"{side}_id"] for j in group if j[f"{side}_id"]]
            if not wanted:
                continue
            root = bundle / side / re.sub(r"\W", "_", lockfile)
            packages = read_lock(lockfile, texts[lockfile][side])
            for job in group if side == "new" else ():
                packages[job["new_id"]]["source"] = job.pop("source")
            folders, problems = setup(packages, wanted, rev, lockfile, root)
            for ident, error in problems.items():
                if side == "new" and ident not in wanted and isinstance(error, DownloadFailed):
                    failed += 1
                    print(f"::error file={plain(lockfile)}::Could not test this file's changes: "
                          f"{plain(packages[ident]['name'])}: {error}.")
            for job in group:
                ident = job.pop(f"{side}_id")
                if ident in folders:
                    job[f"{side}_path"] = str(folders[ident].relative_to(bundle))
                elif ident:
                    job[f"{side}_problem"] = str(problems.get(ident, "it was not downloaded"))
                    if side == "new" and isinstance(problems.get(ident), DownloadFailed):
                        job["failed"] = True
    for number, job in enumerate(j for j in jobs if Path(j["file"]).name not in NODE_LOCKS | PYTHON_LOCKS):
        for side in ("new", "old"):
            if job[side]:
                job[f"{side}_path"] = f"{side}/py{number}"
                problem = fetch_python(job["name"], job[side], bundle / side / f"py{number}")
                if problem:
                    job[f"{side}_problem"] = str(problem)
                    job["failed"] = side == "new" and isinstance(problem, DownloadFailed)

    for job in jobs:
        if job.pop("failed", False):
            failed += 1
            print(f"::error file={plain(job['file'])},line={job['line']}::Could not test {plain(label(job))}: "
                  f"{job['new_problem']}.")
    if failed:
        return 1
    (bundle / "plan.json").write_text(json.dumps({"jobs": jobs, "skipped": skipped, "elsewhere": elsewhere}))
    problem = hand_over(bundle, jobs)
    if problem:
        print(f"::error::{problem}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
