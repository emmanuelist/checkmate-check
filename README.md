# Foretaster

Kings had someone taste their food first. Foretaster does that for your packages.

It is a [Chainguard Check](https://www.chainguard.dev) that runs every npm and PyPI package a pull request adds or updates, inside a sealed VM full of fake credentials. If the update steals them, the pull request fails.

A vulnerability scanner knows about packages that someone has already reported. Foretaster looks at what the new version does, so it can also catch a theft that nobody has reported yet.

This is what a failure looks like, on the changed line of the lockfile:

> When installed or imported, tidy-text 1.0.1 sends a fake credential we planted: ~/.npmrc to collector.example; reads a credential file: ~/.npmrc; contacts collector.example. Remove this package unless you can explain this.

We wrote that `tidy-text` package ourselves to test the Check. It is harmless and was never published.

## Add it to your repository

You need Chainguard Checks turned on (`chainctl develop init`) and the Chainguard App installed on the repository. Foretaster is one file with no secrets and no settings to fill in.

If the App is limited to selected repositories, add this one in the [App's settings on GitHub](https://github.com/settings/installations). Until you do, no check appears on your pull requests. After adding it, push a new commit to start the first run.

If your checks are in `.chainguard/ci/`, or you have none yet:

```sh
mkdir -p .chainguard/ci
curl -fsSL https://raw.githubusercontent.com/emmanuelist/foretaster/main/.chainguard/ci/foretaster.yaml \
  -o .chainguard/ci/foretaster.yaml
```

If you have a `.chainguard/ci.yaml` file, put it next to that file instead:

```sh
curl -fsSL https://raw.githubusercontent.com/emmanuelist/foretaster/main/.chainguard/ci/foretaster.yaml \
  -o .chainguard/foretaster.yaml
```

Run `chainctl checks validate`, then open a pull request with the new file. The Check passes and says "no package changes in this pull request". It starts testing with the next pull request that changes a lockfile.

To stop a merge when it fails, make `Chainguard Checks (presubmit)` a required status check on your default branch.

## What it reads

| Ecosystem | Files |
|---|---|
| npm | `package-lock.json` and `npm-shrinkwrap.json` (npm 7+), `pnpm-lock.yaml` (pnpm 8+), `yarn.lock` (Yarn 1 and 4) |
| Python | `uv.lock`, `poetry.lock`, and lines pinned with `==` in requirements files: `requirements*.txt`, `*requirements.txt`, `.txt` files in a `requirements` folder, and any file these include with `-r` or `-c` |

It finds these files anywhere in the repository and tests only the packages that changed, including indirect dependencies.

## How it works

1. **`fetch` has network access and runs no package code.** It compares the lockfiles with the base branch, then downloads the old and the new version of each changed package. Downloads are checked against the lockfile's checksums where it has usable ones.
2. **`packages` runs the code and has no network access.** It runs install scripts and then imports the package, first the old version and then the new one. A local stand-in answers every DNS, HTTP and HTTPS request and records what was sent.

Comparing with the old version keeps normal behaviour quiet. A package that always contacted a server is not reported for it. One that starts to is.

| Result | When |
|---|---|
| **Fails** | The new version sends a fake credential, reads a credential file, or writes to a file that runs code later, such as `~/.bashrc` or a Git hook |
| **Fails** | An update contacts a server that the old version did not, or brings in a new package that contacts one |
| **Fails** | An npm update starts to depend on code from Git or a web address instead of the registry |
| **Fails** | A lockfile entry points at another package's file, a checksum does not match, or a package cannot be downloaded |
| **Warns** | A package you add yourself contacts a server or depends on code from outside the registry, or a package starts a tool such as `curl` |
| **Partly tested** | Some of the package's code did not load. The summary says why |
| **Not tested** | The package cannot be tested, such as a Git dependency. The summary says why |

The fake credentials cover npm, PyPI, GitHub, AWS, Anthropic, Docker and SSH. They are new for every run and never worked anywhere.

## How well it works

- **False alarms: 0 in 928 real updates.** We compared popular npm and PyPI packages, and their dependencies, between May 15 and December 20, 2026. 869 were clean and 59 were partly tested. A few packages appear more than once. An earlier version wrongly blocked one of these updates, and we fixed the cause before the final run.
- **Attacks we wrote ourselves:** the tests block thefts from install scripts, imports, secondary entry points and Python `.pth` files.
- **Copies of real attacks: 3 of 4 blocked.** See below.
- **Time:** a pull request with 13 changed packages took 1 minute 22 seconds on Chainguard Checks. 200 packages took about 12 minutes to test on a laptop.

### Copies of real attacks

We rebuilt four malicious releases from 2026 using public write-ups. The copies are harmless and are part of the [tests](tests/run_tests.py): they act only on fake credentials inside the test, and they download nothing.

| Real release | How it got in | Result |
|---|---|---|
| [axios 1.14.1](https://www.elastic.co/security-labs/threat-command/axios-one-rat-to-rule-them-all) | It added a new dependency. That package's install script fetched a program, then deleted itself | **Blocked**: the new package contacts a server |
| [litellm 1.82.8](https://www.stepsecurity.io/blog/litellm-credential-stealer-hidden-in-pypi-wheel) | A `.pth` file started a hidden process whenever Python started. It encrypted what it stole | **Blocked**: it reads credential files, contacts a server and installs a background service |
| [TanStack packages, May 2026](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem) | It added an optional dependency from a Git commit, whose scripts run at install | **Blocked**: the update depends on code from outside the registry. Foretaster does not run that code |
| [litellm 1.82.7](https://www.stepsecurity.io/blog/litellm-credential-stealer-hidden-in-pypi-wheel) | The same theft as 1.82.8, inside the proxy module. It ran when the proxy was imported or started | **Missed** |

Our first version blocked only litellm 1.82.8. The axios and TanStack copies got through, so we changed the Check, and these results are for the changed version. That makes them a record of what we fixed, not a prediction for attacks we have not seen.

## What it does not catch

- **Code that waits.** Each step runs for at most 20 seconds, so a package that acts later, or only on a certain date, gets through.
- **Code that notices the sandbox** and behaves.
- **Code that only runs when you call it.** Foretaster installs and imports packages. It does not call their functions or start their command-line tools.
- **npm packages without an `exports` list** only have their main entry loaded.
- **Python modules inside a package** are loaded only if importing the package loads them. This is how the litellm 1.82.7 copy gets through.
- **Packages built for other systems.** Checks usually run on arm64 Linux, so a Windows, macOS or x86-only build is listed as not tested.
- **Python packages without a ready-built wheel**, Git dependencies and npm 6 lockfiles are reported as not tested.
- **Dependencies of `requirements.txt` packages** are not pinned there, so the latest versions are used. New or changed lines without `==` are not tested, and a warning lists them.

Replacing a registry release with a Git fork of the same version fails the Check, even when you mean to do it.

Foretaster is one layer. Keep your vulnerability scanner and your lockfile reviews.

## Settings

Both are optional. Add them under `vars:` in the check they belong to.

| Variable | Check | Default | What it does |
|---|---|---|---|
| `FORETASTER_MAX_PACKAGES` | `fetch` | `200` | The most packages to test in one pull request. The rest are listed as not tested. If you raise it, raise `timeout` on `packages` too |
| `FORETASTER_SECONDS` | `packages` | `20` | How long each install script or import may run |

## Work on it

`src/fetch.py` and `src/taste.py` are the two stages. `build.py` puts them into the one file you copy, so run it after every change:

```sh
python3 build.py
tests/run.sh
```

The tests need Docker. They run both stages from start to finish in containers with no network access. The packages that steal are harmless: they use fake credentials, only act inside the test, and are never published.

## Licence

[Apache 2.0](LICENSE)
