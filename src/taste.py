"""Stage 2 (no network). Runs each changed package and watches what it does.

Every package gets a home folder and environment full of fake credentials. A
local sinkhole answers every DNS name and records what the package tries to
send. The old version runs first, so only behaviour the update adds is reported.
"""
import base64
import csv
import ctypes
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

INPUTS = Path(os.environ.get("FORETASTER_IN", "foretaster-in"))
WORK = Path(os.environ.get("FORETASTER_WORK", "/var/tmp/foretaster-run"))
RUN_UID = 65532
RUN_SECONDS = int(os.environ.get("FORETASTER_SECONDS", "20"))
LINGER = 1.5  # keep the process alive so that background threads show themselves
DOWNLOADERS = {"curl", "wget", "nc", "ncat", "bun", "deno", "ssh", "scp"}
PERSIST = re.compile(
    r"(/\.(bashrc|bash_profile|profile|zshrc|zprofile)$|/\.ssh/authorized_keys$|/\.config/(autostart|systemd)/"
    r"|/\.git/hooks/|/\.github/workflows/|/\.claude/|/\.cursor/|/\.vscode/|^/etc/cron|^/var/spool/cron)")
WRITES = re.compile(r"O_WRONLY|O_RDWR|O_CREAT")
OPEN_CALL = re.compile(r'\bopen(?:at2?)?\((?:(?:AT_FDCWD|\d+)(?:<([^>]*)>)?, )?"((?:[^"\\]|\\.)*)"(.*)')
CONNECT_CALL = re.compile(r'\bconnect\(.*?sin6?_port=htons\((\d+)\).*?"([0-9a-fA-F.:]+)"')
EXEC_CALL = re.compile(r'\bexecve\("((?:[^"\\]|\\.)*)"')


def clean(value, limit=200):
    """Text from a package is untrusted: keep it from forging log commands."""
    text = re.sub(r"[^\x20-\x7e]", "?", str(value))[:limit]
    return text.replace("%", "%25").replace("::", ": :").replace("`", "'")


class Canaries:
    """Fake credentials, new for every run and never valid anywhere."""

    def __init__(self, home):
        def token(prefix, size):
            return prefix + secrets.token_hex(size)
        self.env = {
            "NPM_TOKEN": token("npm" + "_", 18),
            "GITHUB_TOKEN": token("ghp" + "_", 18),
            "AWS_SECRET_ACCESS_KEY": token("", 20),
            "ANTHROPIC_API_KEY": token("sk-" + "ant-", 20),
        }
        contents = {
            ".npmrc": "//registry.npmjs.org/:_authToken={}\n",
            ".aws/credentials": "[default]\naws_secret_access_key = {}\n",
            ".ssh/id_ed25519": "fake private key {}\n",
            ".config/gh/hosts.yml": "github.com:\n    oauth_token: {}\n",
            ".docker/config.json": '{{"auths":{{"ghcr.io":{{"auth":"{}"}}}}}}\n',
            ".pypirc": "[pypi]\npassword = {}\n",
        }
        self.files, self.values = {}, {f"${k}": v for k, v in self.env.items()}
        for name, template in contents.items():
            value = token("canary", 16)
            path = home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(template.format(value))
            self.files[str(path)] = f"~/{name}"
            self.values[f"~/{name}"] = value

    def found_in(self, blob):
        """Names of the credentials in the data, also when encoded."""
        lowered, hits = blob.lower(), set()
        for label, value in self.values.items():
            raw = value.encode()
            needles = [raw.lower(), raw[::-1].lower(), raw.hex().encode()]
            exact = []
            for shift in range(3):
                encoded = base64.b64encode(b"\0" * shift + raw)
                exact.append(encoded[4 if shift else 0:-4])
            if any(n in lowered for n in needles) or any(n in blob for n in exact):
                hits.add(label)
        return hits


class Sinkhole:
    """Answers every name with 127.0.0.1 and records whatever arrives."""

    def __init__(self):
        self.lock, self.names, self.requests = threading.Lock(), set(), []
        self.certs = WORK / "certs"
        self.certs.mkdir(parents=True)
        self.ca = self.certs / "ca.pem"
        self._openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                      "-nodes", "-days", "2", "-subj", "/CN=Foretaster sinkhole",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                      "-keyout", self.certs / "ca.key", "-out", self.ca)
        self.contexts = {}
        self._serve(socket.SOCK_DGRAM, 53, None)
        self._serve(socket.SOCK_STREAM, 80, self._plain)
        self._serve(socket.SOCK_STREAM, 443, self._tls)

    @staticmethod
    def _openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)

    def _serve(self, kind, port, handler):
        server = socket.socket(socket.AF_INET, kind)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        if handler:
            server.listen(64)
        threading.Thread(target=self._loop, args=(server, handler), daemon=True).start()

    def _loop(self, server, handler):
        while True:
            try:
                if handler is None:
                    self._dns(server)
                else:
                    client, _ = server.accept()
                    client.settimeout(3)
                    threading.Thread(target=self._guard, args=(handler, client), daemon=True).start()
            except OSError:
                continue

    @staticmethod
    def _guard(handler, client):
        try:
            handler(client)
        except (OSError, ValueError, subprocess.CalledProcessError):
            pass
        finally:
            client.close()

    def _dns(self, server):
        query, sender = server.recvfrom(4096)
        labels, at = [], 12
        while at < len(query) and query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode("ascii", "replace"))
            at += query[at] + 1
        end = at + 5
        if end > len(query):
            return
        name = ".".join(labels).lower()
        with self.lock:
            self.names.add(name)
        is_a = query[at + 1:at + 3] == b"\x00\x01"
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x7f\x00\x00\x01" if is_a else b""
        header = query[:2] + b"\x81\x80\x00\x01" + (b"\x00\x01" if is_a else b"\x00\x00") + b"\0\0\0\0"
        server.sendto(header + query[12:end] + answer, sender)

    def _context(self, host):
        with self.lock:
            if host not in self.contexts:
                stem = self.certs / str(len(self.contexts))
                extra = stem.with_suffix(".ext")
                extra.write_text(f"subjectAltName=DNS:{host}\nauthorityKeyIdentifier=keyid\n")
                self._openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                              "-subj", "/CN=sinkhole", "-keyout", stem.with_suffix(".key"),
                              "-out", stem.with_suffix(".csr"))
                self._openssl("x509", "-req", "-in", stem.with_suffix(".csr"), "-CA", self.ca,
                              "-CAkey", self.certs / "ca.key", "-days", "2", "-extfile", extra,
                              "-out", stem.with_suffix(".pem"))
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(stem.with_suffix(".pem"), stem.with_suffix(".key"))
                self.contexts[host] = context
            return self.contexts[host]

    def _tls(self, client):
        def pick(sock, name, _context):
            if name and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name):
                sock.context = self._context(name.lower())
        outer = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        inner = self.certs / "0.pem"
        if not inner.exists():
            self._context("localhost")
        outer.load_cert_chain(self.certs / "0.pem", self.certs / "0.key")
        outer.sni_callback = pick
        self._plain(outer.wrap_socket(client, server_side=True))

    def _plain(self, client):
        data = b""
        try:
            while len(data) < 4 * 1024 * 1024:
                chunk = client.recv(65536)
                if not chunk:
                    break
                data += chunk
                head, gap, body = data.partition(b"\r\n\r\n")
                size = re.search(rb"(?i)content-length:\s*(\d+)", head)
                if gap and b"100-continue" in head.lower() and not body:
                    client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    continue
                if gap and (len(body) >= int(size[1]) if size else b"chunked" not in head.lower()):
                    break
                if gap and not size and data.endswith(b"0\r\n\r\n"):
                    break
        except TimeoutError:
            pass
        with self.lock:
            self.requests.append(data)
        client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def drain(self):
        with self.lock:
            names, requests = self.names, self.requests
            self.names, self.requests = set(), []
        return names, requests


def descendants():
    """Every process left over from a run, including ones that detached."""
    parents = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
                parents.setdefault(int(fields[1]), []).append(int(entry.name))
            except (OSError, IndexError):
                continue
    found, queue = [], [os.getpid()]
    while queue:
        for child in parents.get(queue.pop(), []):
            found.append(child)
            queue.append(child)
    return found


def stop_leftovers():
    for _ in range(20):
        alive = descendants()
        if not alive:
            return
        for pid in alive:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            return
        time.sleep(0.05)


def watch(command, cwd, sink, extra_env=None):
    """Run one command under strace. Returns (behaviour, exit code or None)."""
    home = WORK / "home" / secrets.token_hex(4) / "dev"
    home.mkdir(parents=True)
    bait = Canaries(home)
    for path in (home, *home.rglob("*")):
        os.chown(path, RUN_UID, RUN_UID)
    trace = home.parent / "trace"
    os.chown(home.parent, RUN_UID, RUN_UID)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "CI": "true",
           "TMPDIR": "/tmp", "NODE_EXTRA_CA_CERTS": str(sink.ca), "SSL_CERT_FILE": str(sink.ca),
           "REQUESTS_CA_BUNDLE": str(sink.ca), "CURL_CA_BUNDLE": str(sink.ca),
           "PYTHONDONTWRITEBYTECODE": "1", **bait.env, **(extra_env or {})}
    sink.drain()
    process = subprocess.Popen(
        ["strace", "-f", "-qq", "-y", "-s", "4096", "-e", "trace=open,openat,openat2,connect,execve",
         "-o", str(trace), *command],
        cwd=cwd, env=env, user=RUN_UID, group=RUN_UID, extra_groups=[], start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        code = process.wait(timeout=RUN_SECONDS)
    except subprocess.TimeoutExpired:
        code = None
    stop_leftovers()
    time.sleep(0.1)
    if not trace.exists() or not trace.stat().st_size:
        raise RuntimeError("strace recorded nothing, so this package was not observed")

    seen = set()
    for line in trace.read_text("utf-8", "replace").splitlines():
        if match := OPEN_CALL.search(line):
            folder, path, rest = match.groups()
            full = os.path.normpath(os.path.join(folder or str(cwd), path))
            if full in bait.files and "ENOENT" not in rest:
                seen.add(("secret-read", bait.files[full]))
            if WRITES.search(rest) and PERSIST.search(full):
                seen.add(("persist", full.replace(str(home), "~")))
        elif match := CONNECT_CALL.search(line):
            port, address = match.groups()
            if not address.startswith("127.") and address not in ("::1", "::"):
                seen.add(("contact", f"{address}:{port}"))
        elif match := EXEC_CALL.search(line):
            program = os.path.basename(match[1])
            if program in DOWNLOADERS and "ENOENT" not in line:
                seen.add(("runs", program))
    names, requests = sink.drain()
    seen |= {("contact", name) for name in names if name and name != "localhost"}
    for name in names:
        seen |= {("secret-sent", f"{label} in a DNS lookup") for label in bait.found_in(name.encode())}
    for request in requests:
        host = re.search(rb"(?im)^host:\s*([^\s:]+)", request)
        where = host[1].decode("ascii", "replace") if host else "an unnamed server"
        seen |= {("secret-sent", f"{label} to {where}") for label in bait.found_in(request)}
    shutil.rmtree(home.parent, ignore_errors=True)
    return seen, code


MAX_ENTRIES = 1000
# Loads the main entry and every other entry the package offers, each the way that works.
# Exit codes: 0 all loaded, 3 the main entry or everything failed, 4 some entries failed.
NODE_LOAD = """
import { createRequire } from "node:module";
const [name, ...others] = process.argv.slice(1);
const require = createRequire(process.cwd() + "/load.js");
let done = false;
process.on("exit", () => { if (!done) process.exitCode = 5; });
process.on("uncaughtException", () => {});
process.on("unhandledRejection", () => {});
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
async function load(entry) {
  try {
    return await Promise.race([import(entry).then(() => "yes"), wait(3000).then(() => "no")]);
  } catch (error) {
    try { require(entry); return "yes"; }
    catch { return error?.code === "ERR_PACKAGE_PATH_NOT_EXPORTED" ? "not offered" : "no"; }
  }
}
const main = await load(name), rest = [];
for (const entry of others) rest.push(await load(name + entry.slice(1)));
await wait(%d);
done = true;
const loaded = [main, ...rest].filter(r => r === "yes").length;
process.exit(main === "no" || !loaded ? 3 : rest.includes("no") ? 4 : 0);
""" % int(LINGER * 1000)
ENTRY_LIMIT = "only the first {} of its {} entry points were loaded"
NO_CODE = "has no code to run, only files such as type definitions"
NOTES = {0: "", 3: "did not import cleanly", 4: "some of its entry points did not load"}
CODE = (".js", ".cjs", ".mjs", ".node", ".wasm")


def targets(value):
    """The files that one entry of a package's "exports" can lead to."""
    if isinstance(value, str):
        return [value]
    values = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return [target for inner in values for target in targets(inner)]


def entries(folder, meta):
    """Every entry the package offers besides its main one, such as "./auth", and whether some
    were left out because they are commands: loading those would start them, as no import does."""
    offered, found = meta.get("exports"), []
    if not isinstance(offered, dict):
        return [], False
    commands = {os.path.normpath(t) for t in targets(meta.get("bin"))}
    files = ["./" + str(f.relative_to(folder)) for f in sorted(folder.rglob("*")) if f.name.endswith(CODE)]
    for key, value in offered.items():
        for place in targets(value) if key.startswith("./") else ():
            if "*" in key and "*" in place:
                start, _, end = place.partition("*")
                found += [(key.replace("*", f[len(start):len(f) - len(end)]), f) for f in files
                          if f.startswith(start) and f.endswith(end) and len(f) > len(start) + len(end)]
            elif "*" not in key and place.endswith(CODE):
                found.append((key, place))
    started = {key for key, place in found if os.path.normpath(place) in commands}
    return [key for key in dict.fromkeys(key for key, _ in found) if key not in started], bool(started)


def contents(folder):
    """"code" if Node can load something here, "program" if there is only an executable, or ""."""
    kind = ""
    for path in folder.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        if path.name.endswith(CODE):
            return "code"
        with path.open("rb") as source:
            if source.read(4)[:4] == b"\x7fELF" or path.stat().st_mode & 0o111:
                kind = "program"
    return kind


PYTHON_LOAD = """
import importlib, site, sys, time
site.addsitedir(sys.argv[1])
failed = 0
for name in sys.argv[2:]:
    try:
        importlib.import_module(name)
    except BaseException:
        failed += 1
time.sleep(%s)
sys.exit(0 if not failed else 3 if failed == len(sys.argv[2:]) else 4)
""" % LINGER


def python_modules(tree, name):
    """What to import for this package, and whether it holds any code at all. A folder without
    __init__.py is a name that packages share, such as "google", so look for what is inside."""
    wanted = re.sub(r"[-_.]+", "-", name).lower()
    modules, code = [], False
    for info in tree.glob("*.dist-info"):
        project = info.name.removesuffix(".dist-info").rsplit("-", 1)[0]
        if re.sub(r"[-_.]+", "-", project).lower() != wanted or not (info / "RECORD").exists():
            continue
        for row in csv.reader((info / "RECORD").read_text().splitlines()):
            parts = row[0].split("/") if row else [""]
            code = code or parts[-1].endswith((".py", ".so", ".pth")) or "bin" in parts[:-1]
            if not parts[-1].endswith((".py", ".so")):
                continue
            depth = next((n for n in range(1, len(parts)) if (tree.joinpath(*parts[:n]) / "__init__.py").exists()),
                         len(parts))
            module = [*parts[:depth - 1], parts[depth - 1].split(".")[0]]
            if all(part.isidentifier() for part in module):
                modules.append(".".join(module))
    return list(dict.fromkeys(modules)), code


def taste(job, side, bundle, sink):
    """Everything one version does at install and at import. Returns (behaviour, note)."""
    tree = bundle / job[f"{side}_path"]
    if job["eco"] == "pypi":
        modules, has_code = python_modules(tree, job["name"])
        # Also with nothing to import: Python runs the .pth files of installed packages.
        seen, code = watch([sys.executable, "-c", PYTHON_LOAD, str(tree), *modules[:MAX_ENTRIES]], tree, sink)
        if not modules:
            return seen, "did not import cleanly" if has_code else NO_CODE
        note = NOTES.get(code, "stopped before everything was loaded")
        return seen, note or ENTRY_LIMIT.format(MAX_ENTRIES, len(modules)) if len(modules) > MAX_ENTRIES else note
    folder, seen, note = tree, set(), ""
    if not (folder / "package.json").exists():
        return seen, "has no package.json"
    parent = Path(str(folder)[: -len(job["name"]) - len("/node_modules/")])
    meta = json.loads((folder / "package.json").read_text())
    scripts = meta.get("scripts") or {}
    for step in ("preinstall", "install", "postinstall"):
        if scripts.get(step):
            more, code = watch(["sh", "-c", scripts[step]], folder, sink, {
                "npm_lifecycle_event": step, "npm_package_name": job["name"], "INIT_CWD": str(parent),
                "PATH": f"{parent}/node_modules/.bin:/usr/local/bin:/usr/bin:/bin"})
            seen |= more
            note = note or ("" if code == 0 else f"{step} script did not finish")
    kind = contents(folder)
    if kind != "code":
        return seen, note or ("only contains a program, which was not started" if kind else NO_CODE)
    others, commands = entries(folder, meta)
    more, code = watch(["node", "--input-type=module", "-e", NODE_LOAD, job["name"], *others[:MAX_ENTRIES]],
                       parent, sink)
    note = note or NOTES.get(code, "stopped before everything was loaded")
    if not note and len(others) > MAX_ENTRIES:
        note = ENTRY_LIMIT.format(MAX_ENTRIES, len(others))
    if not note and commands:
        note = "lists a command as an entry point, which was not started"
    return seen | more, note


def outside(job, side, bundle):
    """{name: address} of the dependencies that npm would take from Git or a web address. npm
    runs their scripts while installing, and stage 1 does not download them."""
    manifest = bundle / job[f"{side}_path"] / "package.json"
    if job["eco"] != "npm" or not manifest.exists():
        return {}
    meta = json.loads(manifest.read_text())
    wanted = {**(meta.get("dependencies") or {}), **(meta.get("optionalDependencies") or {})}
    return {name: spec for name, spec in wanted.items()
            if re.search("[:/]", str(spec)) and not str(spec).startswith("npm:")}


TEXT = {
    "outside": "depends on code from outside the npm registry, which was not tested: {}",
    "secret-sent": "sends a fake credential we planted: {}",
    "secret-read": "reads a credential file: {}",
    "persist": "writes to a file that runs code later: {}",
    "contact": "contacts {}",
    "runs": "starts {}",
}
ORDER = list(TEXT)


def judge(job, added):
    """Split new behaviour into problems that block and notes that do not."""
    block, notes = [], []
    update = job["old"] or job.get("via")  # a package that an update brings in is part of that update
    for kind, detail in sorted(added, key=lambda f: (ORDER.index(f[0]), f[1])):
        serious = kind in ("secret-sent", "secret-read", "persist") or (kind in ("contact", "outside") and update)
        (block if serious else notes).append(TEXT[kind].format(clean(detail)))
    return block, notes


def report(job, level, lines):
    label = f"{clean(job['name'])} {clean(job['new'])}"
    if job["old"] and job["old"] != job["new"]:
        fix = f"Go back to {clean(job['name'])} {clean(job['old'])}, which did not do this."
    elif job["old"]:
        fix = "The version is the same but its contents changed. Restore the old lockfile entry."
    elif via := job.get("via"):
        fix = (f"{clean(via['name'])} {clean(via['new'])} brought it in. "
               f"Go back to {clean(via['name'])} {clean(via['old'])}, unless you can explain this.")
    else:
        fix = "Remove this package unless you can explain this."
    advice = fix if level == "error" else "Check that you expect this."
    print(f"::{level} file={clean(job['file'])},line={job['line']},title={label}::"
          f"When installed or imported, {label} {'; '.join(lines)}. {advice}")


def receive(bundle):
    """Unpack what stage 1 sent, and give every folder its own copy of the files that
    stage 1 shared, so that one package cannot change the files of another."""
    with subprocess.Popen(["tar", "-xz", "--no-same-owner", "-C", str(bundle)], stdin=subprocess.PIPE) as tar:
        for number in range(len(list(INPUTS.glob("part*")))):
            with (INPUTS / f"part{number}" / "data").open("rb") as part:
                shutil.copyfileobj(part, tar.stdin, 1024 * 1024)
    if tar.returncode:
        raise SystemExit("::error::The packages from the fetch check could not be unpacked")
    for folder, _, names in os.walk(bundle):
        for path in (Path(folder, name) for name in names):
            if not path.is_symlink() and path.stat().st_nlink > 1:
                copy = path.with_name(path.name + ".foretaster-copy")
                shutil.copy(path, copy)
                copy.replace(path)


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    bundle = WORK / "bundle"
    bundle.mkdir(parents=True)
    os.chmod(WORK, 0o755)
    ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)  # adopt orphans, so detached processes can be stopped
    receive(bundle)
    plan = json.loads((bundle / "plan.json").read_text())
    rows, blocked = [], 0
    if plan["jobs"]:
        subprocess.run(["chown", "-R", f"{RUN_UID}:{RUN_UID}", str(bundle)], check=True)
        Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\n")
        sink = Sinkhole()
    for job in plan["jobs"]:
        title = f"{clean(job['name'])} {clean(job['old'] or 'new')} → {clean(job['new'])}"
        if job.get("new_problem"):
            print(f"::warning file={clean(job['file'])},line={job['line']}::"
                  f"Not tested: {clean(job['name'])} {clean(job['new'])}. {clean(job['new_problem'])}")
            rows.append((title, "not tested", clean(job["new_problem"])))
            continue
        before, known = set(), {}
        if job.get("old_problem"):
            job["old"] = None  # nothing to compare with, so judge it as a new package
        if job["old"]:
            known = outside(job, "old", bundle)
            before, _ = taste(job, "old", bundle, sink)
        added = {("outside", f"{name} ({spec})")
                 for name, spec in outside(job, "new", bundle).items() if name not in known}
        after, note = taste(job, "new", bundle, sink)
        block, notes = judge(job, added | after - before)
        if block:
            blocked += 1
            report(job, "error", block + notes)
        elif notes:
            report(job, "warning", notes)
        result = "BLOCKED" if block else "check" if notes else "clean" if note in ("", NO_CODE) else "partly tested"
        rows.append((title, result, "; ".join(block + notes) or note or "nothing new"))
    groups = {}
    for skip in plan["skipped"]:
        groups.setdefault((skip["file"], skip["why"]), []).append(skip)
    for (file, why), group in groups.items():  # one warning each, at the first line it is about
        names = ", ".join(clean(s["label"], 80) for s in group[:10])
        print(f"::warning file={clean(file)},line={group[0]['line']}::Not tested: {names}"
              f"{f' and {len(group) - 10} more' if len(group) > 10 else ''}. {clean(why)}")
    print("::sandbox-summary::")
    if not rows and not plan["skipped"] and not plan["elsewhere"]:
        print("### Foretaster: no package changes in this pull request")
    else:
        clear = sum(row[1] == "clean" for row in rows)
        print(f"### Foretaster: {blocked} of {len(rows)} changed package(s) blocked, {clear} clean\n")
        print("| Package | Result | What it did |\n|---|---|---|")
        for row in rows:
            print("| " + " | ".join(cell.replace("|", "/") for cell in row) + " |")
    if plan["skipped"]:
        print(f"\nNot tested: {len(plan['skipped'])} more, listed in the warnings.")
    if plan["elsewhere"]:
        print(f"\nNot tested, built for other platforms: {len(plan['elsewhere'])} package(s).")
    print("::end-sandbox-summary::")
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
