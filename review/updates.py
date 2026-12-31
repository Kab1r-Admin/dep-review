import difflib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

TOOL = Path(__file__).parent / "renovate"
CONFIG_FILES = [
    *(f"{d}renovate.json{e}" for d in ("", ".github/", ".gitlab/") for e in ("", "c", "5")),
    ".renovaterc",
    *(f".renovaterc.json{e}" for e in ("", "c", "5")),
]
PASSTHROUGH = ("PATH", "HOME", "TMPDIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE")
ANCHOR = re.compile(r"(?:^|\s)&([\w-]+)")


class ExtractFailed(Exception):
    pass


@dataclass
class Dep:
    manager: str
    file: str
    raw: dict

    @property
    def key(self):
        d = self.raw
        return (
            self.manager,
            d.get("depName"),
            d.get("packageName"),
            d.get("datasource"),
            d.get("depType"),
            tuple(d.get("registryUrls") or ()),
        )

    @property
    def version(self):
        return tuple(self.raw.get(k) for k in ("currentValue", "currentDigest", "lockedVersion"))


def repo_config(tree, scratch):
    for name in CONFIG_FILES:
        if (path := Path(tree, name)).is_file():
            out = Path(scratch, Path(name).name)
            shutil.copyfile(path, out)
            return out, name
    if (pkg := Path(tree, "package.json")).is_file():
        try:
            data = json.loads(pkg.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError):
            data = {}
        if isinstance(data, dict) and "renovate" in data:
            out = Path(scratch, "renovate.json")
            out.write_text(json.dumps(data["renovate"]))
            return out, "package.json"
    return None, None


def renovate_env(scratch, extra):
    env = {k: os.environ[k] for k in PASSTHROUGH if k in os.environ}
    if token := os.environ.get("GITHUB_TOKEN"):
        env["GITHUB_COM_TOKEN"] = token
    env.update(
        LOG_LEVEL="warn",
        LOG_FORMAT="json",
        RENOVATE_BASE_DIR=str(Path(scratch, "renovate")),
        **extra,
    )
    return env


def node():
    return os.environ.get("DEP_REVIEW_NODE", "node")


def extract(tree, config, scratch, tag):
    report = Path(scratch, f"extract-{tag}.json")
    env = renovate_env(
        scratch,
        {
            "RENOVATE_PLATFORM": "local",
            "RENOVATE_DRY_RUN": "extract",
            "RENOVATE_REQUIRE_CONFIG": "ignored",
            "RENOVATE_CONFIG_FILE": str(config),
            "RENOVATE_REPORT_TYPE": "file",
            "RENOVATE_REPORT_PATH": str(report),
        },
    )
    run = subprocess.run(
        [node(), str(TOOL / "node_modules/renovate/dist/renovate.js")],
        cwd=tree, env=env, capture_output=True, text=True, timeout=900,
    )
    if run.returncode or not report.exists():
        tail = [json.loads(l).get("msg", l) for l in run.stdout.splitlines()[-5:] if l.startswith("{")]
        raise ExtractFailed(f"Renovate could not read the {tag} branch: {'; '.join(tail) or run.stderr[-300:]}")
    return json.loads(report.read_text())["repositories"]["local"].get("packageFiles") or {}


def artifact_managers():
    run = subprocess.run(
        [node(), str(TOOL / "managers.mjs")], cwd=TOOL, capture_output=True, text=True, timeout=300, check=True
    )
    return set(json.loads(run.stdout.strip().splitlines()[-1]))


def by_file(package_files):
    files, locks = {}, {}
    for manager, entries in package_files.items():
        for e in entries:
            files.setdefault(e["packageFile"], []).extend(Dep(manager, e["packageFile"], d) for d in e.get("deps") or [])
            for lock in e.get("lockFiles") or []:
                locks.setdefault(lock, set()).add(e["packageFile"])
    return files, locks


def budget(pairs):
    out = {}
    for x, y in pairs:
        a, b = x.raw, y.raw
        if a.get("replaceString") and b.get("replaceString"):
            old, new = a["replaceString"], b["replaceString"]
            inner = {(a.get(k), b.get(k)): max(old.count(a.get(k) or "\0"), 1) for k in ("currentValue", "currentDigest") if a.get(k) != b.get(k)}
            if any(not (o and n) for o, n in inner) or not substituted(old, new, inner):
                return None
            subs = [(old, new)]
        else:
            subs = [(a.get(k), b.get(k)) for k in ("currentValue", "currentDigest")]
        for old, new in subs:
            if old == new:
                continue
            if not (old and new):
                return None
            out[(old, new)] = out.get((old, new), 0) + 1
    return out


def substituted(before, after, swaps):
    if swaps is None:
        return False
    if not swaps:
        return before == after
    keys = sorted(swaps)
    pattern = re.compile("|".join(map(re.escape, sorted({o for o, _ in keys}, key=len, reverse=True))))
    segs, occ, pos = [], [], 0
    for m in pattern.finditer(before):
        segs.append(before[pos:m.start()])
        occ.append(m[0])
        pos = m.end()
    segs.append(before[pos:])
    most = tuple(swaps[k] for k in keys)
    states = {(0, most)}
    for k, seg in enumerate(segs):
        states = {(at + len(seg), left) for at, left in states if after.startswith(seg, at)}
        if k == len(occ) or not states:
            break
        nxt = set()
        for at, left in states:
            if after.startswith(occ[k], at):
                nxt.add((at + len(occ[k]), left))
            for i, (old, new) in enumerate(keys):
                if old == occ[k] and left[i] and after.startswith(new, at):
                    nxt.add((at + len(new), left[:i] + (left[i] - 1,) + left[i + 1:]))
        states = nxt
    return any(at == len(after) and all(l < m for l, m in zip(left, most)) for at, left in states)


def anchor_moved(path, before, after):
    if not path.endswith((".yaml", ".yml")):
        return False
    b, a = before.splitlines(), after.splitlines()
    names = set()
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, b, a, autojunk=False).get_opcodes():
        if op != "equal":
            names |= {n for line in b[i1:i2] + a[j1:j2] for n in ANCHOR.findall(line)}
    return any(re.search(rf"\*{re.escape(n)}\b", after) for n in names)


LOCK_NAMES = re.compile(
    r"(^|/)(go\.sum|go\.work\.sum|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|deno\.lock"
    r"|Cargo\.lock|poetry\.lock|uv\.lock|pdm\.lock|pixi\.lock|Pipfile\.lock|Gemfile\.lock|composer\.lock|mix\.lock|pubspec\.lock"
    r"|Chart\.lock|\.terraform\.lock\.hcl|flake\.lock|gradle\.lockfile|packages\.lock\.json|Package\.resolved|conan\.lock)$"
)


@dataclass
class Analysis:
    updates: list
    regenerated: dict
    lockfiles: dict
    unexplained: dict


def match(before, after):
    pool = {}
    for x in before:
        pool.setdefault(x.key, []).append(x)
    pairs, added = [], []
    for y in after:
        if candidates := pool.get(y.key):
            x = candidates.pop(0)
            if x.version != y.version:
                pairs.append((x, y))
        else:
            added.append(y)
    return pairs, added


def analyze(before, after, changed, read, regenerating, config_files=()):
    fb, lb = by_file(before)
    fa, la = by_file(after)
    updates, regenerated, lockfiles, unexplained = [], {}, {}, {}
    owners = {}
    for path in changed:
        owners[path] = lb.get(path, set()) | la.get(path, set())
        if not owners[path] and LOCK_NAMES.search(path):
            owners[path] = {
                f for f, deps in fa.items()
                if Path(f).parent == Path(path).parent and any(d.manager in regenerating for d in deps)
            }
    for path in changed:
        if path in config_files:
            unexplained[path] = "Changes the Renovate config this review reads."
            continue
        if owners[path]:
            continue
        b, a = fb.get(path, []), fa.get(path, [])
        if not b and not a:
            unexplained[path] = "Renovate finds no dependencies in this file."
            continue
        pairs, added = match(b, a)
        tool = {d.manager for d in b + a} <= regenerating
        if not pairs and not added:
            unexplained[path] = "Changes this file without changing any dependency version."
            continue
        old, new = read(path, "base"), read(path, "head")
        if not added and len(b) == len(a) and substituted(old, new, budget(pairs)) and not anchor_moved(path, old, new):
            updates += pairs
        elif tool:
            regenerated[path] = pairs + [(None, y) for y in added]
            updates += regenerated[path]
        else:
            unexplained[path] = "Changes more than the dependency versions Renovate updated."
    for path in changed:
        if not owners[path] or path in config_files:
            continue
        for owner in sorted(owners[path]):
            if owner not in changed:
                pairs, added = match(fb.get(owner, []), fa.get(owner, []))
                updates += pairs + [(None, y) for y in added]
        lockfiles[path] = sorted(owners[path])
    return Analysis(updates, regenerated, lockfiles, unexplained)
