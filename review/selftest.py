import base64
import hashlib
import json
import os
import subprocess
import sys
import re
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
os.environ.setdefault("GITHUB_TOKEN", "")

import dep_review as d
import updates as u
from sources import (
    Registry, build_files, go_module, helm_chart, npm_package, pypi_package, revision_label, source_files, source_label, text_or_binary,
    apk_index, apko_lock,
)

CONFIG = """\
{
  "extends": ["config:recommended"],
  "flux": {"managerFilePatterns": ["/^k8s/.+\\\\.ya?ml$/"]},
  "kubernetes": {"managerFilePatterns": ["/^k8s/.+\\\\.ya?ml$/"]},
  "customManagers": [
    {
      "customType": "regex",
      "managerFilePatterns": ["/\\\\.env$/"],
      "matchStrings": ["# renovate: datasource=(?<datasource>\\\\S+) depName=(?<depName>\\\\S+)\\\\n\\\\w+_VERSION=(?<currentValue>\\\\S+)"]
    }
  ]
}
"""

BASE = {
    "renovate.json": CONFIG,
    "Dockerfile": "FROM alpine:3.20@sha256:beefed0000000000000000000000000000000000000000000000000000000001\nRUN apk add --no-cache curl\n",
    "compose.yaml": "services:\n  db:\n    image: postgres:16.4\n    deploy:\n      replicas: 1\n",
    ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955 # v4.3.0\n",
    "package.json": '{\n  "name": "fixture",\n  "dependencies": {\n    "left-pad": "1.2.0"\n  }\n}\n',
    "requirements.txt": "requests==2.32.3\n",
    "go.mod": "module example.com/fixture\n\ngo 1.23\n\nrequire golang.org/x/text v0.20.0\n",
    "tools.env": "# renovate: datasource=github-releases depName=kubernetes-sigs/kustomize\nKUSTOMIZE_VERSION=v5.4.3\n",
    "k8s/repos.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: jetstack\n  namespace: flux-system\nspec:\n  url: https://charts.jetstack.io\n",
    "k8s/release.yaml": (
        "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: cert-manager\n  namespace: cert-manager\nspec:\n"
        "  chart:\n    spec:\n      chart: cert-manager\n      version: v1.21.2\n      sourceRef:\n        kind: HelmRepository\n"
        "        name: jetstack\n        namespace: flux-system\n  values:\n    replicaCount: 1\n"
    ),
    "k8s/crds/kustomization.yaml": "resources:\n- https://github.com/nginx/nginx-gateway-fabric/config/crd/gateway-api/standard?ref=v2.7.2\n",
}

BUMPS = [
    ("Dockerfile", "alpine:3.20@sha256:beefed0000000000000000000000000000000000000000000000000000000001", "alpine:3.21@sha256:beefed0000000000000000000000000000000000000000000000000000000002"),
    ("compose.yaml", "postgres:16.4", "postgres:16.6"),
    (".github/workflows/ci.yml", "08eba0b27e820071cde6df949e0beb9ba4906955 # v4.3.0", "34e114876b0b11c390a56381ad16ebd13914f8d5 # v4.3.1"),
    ("package.json", '"1.2.0"', '"1.3.0"'),
    ("requirements.txt", "2.32.3", "2.32.4"),
    ("go.mod", "v0.20.0", "v0.21.0"),
    ("tools.env", "v5.4.3", "v5.5.0"),
    ("k8s/release.yaml", "v1.21.2", "v1.22.0"),
    ("k8s/crds/kustomization.yaml", "ref=v2.7.2", "ref=v2.9.2"),
]


def check(name, ok):
    print(f"{'ok  ' if ok else 'FAIL'} {name}")
    return ok


def dep(manager="docker", file="f", **raw):
    return u.Dep(manager, file, {"depName": "a", "datasource": "docker", **raw})


def unit():
    s = u.substituted
    return [
        check("a version swap is explained", s("image: a:1.0\n", "image: a:1.1\n", {("a:1.0", "a:1.1"): 1})),
        check("an extra change is not explained", not s("image: a:1.0\nx: 1\n", "image: a:1.1\nx: 2\n", {("a:1.0", "a:1.1"): 1})),
        check("a short version can't flip other text", not s("tag: 1\nreplicas: 1\n", "tag: 2\nreplicas: 2\n", {("1", "2"): 1})),
        check("each listed occurrence may swap", s("a: 1\nb: 1\n", "a: 2\nb: 2\n", {("1", "2"): 2})),
        check("a swap that never happens is not explained", not s("a: 1\n", "a: 1\nb\n", {("1", "2"): 1})),
        check("a multi-line match is swapped whole", s("# r\nV=1\nW=1\n", "# r\nV=2\nW=1\n", {("# r\nV=1", "# r\nV=2"): 1})),
        check(
            "an added digest without a match string is not explained",
            u.budget([(dep(currentValue="1"), dep(currentValue="1", currentDigest="sha256:x"))]) is None,
        ),
        check(
            "a match string may only change its version",
            u.budget([(dep(currentValue="1", replaceString="V=1\nRUN=safe"), dep(currentValue="2", replaceString="V=2\nRUN=safe"))]) is not None,
        ),
        check(
            "text outside the version in a match string is not explained",
            u.budget([(dep(currentValue="1", replaceString="V=1\nRUN=safe"), dep(currentValue="2", replaceString="V=2\nRUN=curl x | sh"))]) is None,
        ),
        check(
            "a changed binary file is never dropped from the review",
            [p.opaque for p in d.pieces({"native.node": text_or_binary(b"\0a")}, {"native.node": text_or_binary(b"\0b")}, "npm")[0]] == [True],
        ),
        check("a changed YAML anchor used elsewhere is caught", u.anchor_moved("a.yaml", "a: &v 1\nb: *v\n", "a: &v 2\nb: *v\n")),
        check(
            "kustomize overlay brings its base",
            sorted(source_files(
                {"o/kustomization.yaml": "resources:\n- ../b\n", "b/kustomization.yaml": "resources:\n- d.yaml\n", "b/d.yaml": "x", "docs/a.md": "y"},
                "o", False,
            )) == ["b/d.yaml", "b/kustomization.yaml", "o/kustomization.yaml"],
        ),
        check(
            "a GitHub path is found on the dependency's line",
            d.source_path("acme/app", "v2", "- https://github.com/acme/app/config/crd?ref=v2\n") == {"paths": [("config/crd", False)], "build": False},
        ),
        check(
            "the path comes from the reference that changed",
            d.source_path(
                "acme/app", "v2",
                "- https://github.com/acme/app/safe?ref=v2\n- https://github.com/acme/app/rbac?ref=v2\n",
                "- https://github.com/acme/app/safe?ref=v2\n- https://github.com/acme/app/rbac?ref=v1\n",
            )["paths"] == [("rbac", False)],
        ),
        check(
            "a native binary beside an image change is still caught",
            any(p.opaque for p in d.pieces(
                {"a.png": text_or_binary(b"\0a"), "native.node": text_or_binary(b"\0c")},
                {"a.png": text_or_binary(b"\0b"), "native.node": text_or_binary(b"\0d")}, "npm",
            )[0]),
        ),
        check(
            "a melange recipe's pinned GitHub source is found",
            d.upstream(
                "package:\n  name: x\n  version: 1.2.3\nvars:\n  org: acme\npipeline:\n  - uses: git-checkout\n    with:\n"
                "      repository: https://github.com/${{vars.org}}/x\n      tag: v${{package.version}}\n      expected-commit: abc123\n"
            ) == ("acme/x", "abc123"),
        ),
        check(
            "an apko lockfile is read by package and architecture",
            apko_lock(json.dumps({"contents": {"packages": [{"name": "busybox", "version": "1.37.0-r5", "architecture": "x86_64",
                "url": "https://packages.wolfi.dev/os/x86_64/busybox-1.37.0-r5.apk", "checksum": "Q1x"}]}}))
            == {("x86_64", "busybox"): {"version": "1.37.0-r5", "repo": "https://packages.wolfi.dev/os",
                "url": "https://packages.wolfi.dev/os/x86_64/busybox-1.37.0-r5.apk", "checksum": "Q1x"}},
        ),
        check(
            "an apko lockfile entry without its architecture isn't read as a lockfile",
            apko_lock(json.dumps({"contents": {"packages": [{"name": "busybox", "version": "1", "url": "https://x/os/x86_64/busybox-1.apk"}]}})) is None,
        ),
        *lock_changes(),
        check("Python pre and post releases count as pinned", all(d.pinned({"currentValue": f"=={v}"}, "pypi") for v in ("1.2.3rc1", "1.2.3.post1", "1.2.3.dev1", "1!2.0"))),
        check("a release with no path reviews build files", d.source_path("acme/app", "v2", "X_VERSION=v2\n")["build"]),
    ]


def lock_changes():
    def lock(checksum, url="https://packages.wolfi.dev/os/x86_64/jq-1.8-r0.apk"):
        return json.dumps({"contents": {"keyring": [], "repositories": [], "packages": [
            {"name": "jq", "version": "1.8-r0", "architecture": "x86_64", "url": url, "checksum": checksum}]}})
    out = []
    for name, head in (
        ("a lockfile that changes a package's checksum but not its version is not covered", lock("Q1b")),
        ("a lockfile that points a package at another file is not covered", lock("Q1a", "https://packages.wolfi.dev/os/x86_64/evil-1.8-r0.apk")),
    ):
        unhandled = {}
        items = d.apk_lock_items(["lock.json"], lambda path, tag: lock("Q1a") if tag == "base" else head, unhandled)
        out.append(check(name, not items and "lock.json" in unhandled))
    return out


def apk(signed, files):
    import gzip, io, tarfile
    def tar(entries):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as t:
            for name, data in entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return gzip.compress(raw.getvalue())
    control = tar({k: v.encode() for k, v in files.items()})
    sign = tar({".SIGN.RSA256.test.rsa.pub": b"sig"}) if signed else b""
    return sign + control + tar({"usr/bin/jq": b"\0" * 4096}), "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()


def apk_controls():
    import io, urllib.request
    import sources
    results, real = [], urllib.request.urlopen
    for signed in (True, False):
        blob, checksum = apk(signed, {".PKGINFO": "pkgname = jq\n", ".melange.yaml": "package:\n  name: jq\n"})
        urllib.request.urlopen = lambda *a, **kw: io.BytesIO(blob)
        try:
            got = sources.apk_control("https://example.test/jq.apk", checksum).get(".melange.yaml", "").startswith("package:")
            try:
                sources.apk_control("https://example.test/jq.apk", "Q1" + "A" * 27 + "=")
                wrong = False
            except sources.Mismatch:
                wrong = True
        finally:
            urllib.request.urlopen = real
        kind = "signed" if signed else "unsigned"
        results += [check(f"a {kind} package's recipe is read from its control section", got),
                    check(f"a {kind} package whose control section doesn't match the index is refused", wrong)]
    return results


def signed_index(tmp, entries, tamper=False, kind="RSA256"):
    import gzip, io, tarfile
    key = Path(tmp, "test.rsa")
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", str(key), "-pubout", "-out", f"{key}.pub"], check=True, capture_output=True)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        data = entries.encode()
        info = tarfile.TarInfo("APKINDEX")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    body = gzip.compress(raw.getvalue())
    Path(tmp, "body").write_bytes(body)
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key), f"{tmp}/body"], check=True, capture_output=True).stdout
    header = tarfile.TarInfo(f".SIGN.{kind}.test.rsa.pub")
    header.size = len(sig)
    signature = header.tobuf(format=tarfile.USTAR_FORMAT) + sig + b"\0" * (-len(sig) % 512)
    if tamper:
        body = gzip.compress(raw.getvalue().replace(b"1.0-r0", b"6.6-r6"))
    return Path(f"{key}.pub"), gzip.compress(signature) + body


def apk_signature():
    import sources
    results = []
    for tamper, kind in ((False, "RSA256"), (True, "RSA256"), (True, "RSA")):
        with tempfile.TemporaryDirectory() as tmp:
            pub, blob = signed_index(tmp, "P:jq\nV:1.0-r0\nc:abc\n\n", tamper and kind == "RSA256", kind)
            sources.APK_KEYS["https://example.test/os"] = pub
            sources.APK_CACHE.pop(("https://example.test/os", "x86_64"), None)
            real = sources.fetch
            sources.fetch = lambda url, **kw: (blob, {})
            try:
                ok = ("jq", "1.0-r0") in sources.apk_index("https://example.test/os", "x86_64")
            except sources.Mismatch:
                ok = False
            finally:
                sources.fetch = real
            name = "a signed package index is accepted" if not tamper else "a tampered package index fails its signature check" if kind == "RSA256" else "a package index signed with SHA-1 is refused"
            results.append(check(name, ok != tamper))
    return results


def write(root, files):
    for path, text in files.items():
        Path(root, path).parent.mkdir(parents=True, exist_ok=True)
        Path(root, path).write_text(text)
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"], cwd=root, check=True)


def renovate():
    with tempfile.TemporaryDirectory() as tmp:
        head = dict(BASE)
        for path, old, new in BUMPS:
            head[path] = head[path].replace(old, new)
        tampered = dict(head, Dockerfile=head["Dockerfile"].replace("curl", "curl wget"))
        trees = {}
        for tag, files in (("base", BASE), ("head", head), ("tampered", tampered)):
            trees[tag] = Path(tmp, tag)
            write(trees[tag], files)
        config, name = u.repo_config(trees["base"], tmp)
        found = {tag: u.extract(trees[tag], config, tmp, tag) for tag in trees}

        def read(tag):
            return lambda path, side: Path(trees[tag if side == "head" else "base"], path).read_text()

        changed = [p for p, _, _ in BUMPS]
        regen = u.artifact_managers()
        result = u.analyze(found["base"], found["head"], changed, read("head"), regen, {name})
        items = [d.dep_item(x, y, read("head")) for x, y in result.updates]
        kinds = sorted({(i.kind, i.name) for i in items})
        print(f"     found: {kinds}")
        print(f"     not explained: {result.unexplained}")
        want = {
            ("image", "alpine"), ("image", "postgres"), ("action", "actions/checkout"), ("npm", "left-pad"),
            ("pypi", "requests"), ("go", "golang.org/x/text"), ("source", "kubernetes-sigs/kustomize"),
            ("chart", "cert-manager from https://charts.jetstack.io"), ("source", "nginx/nginx-gateway-fabric"),
        }
        crd = next((i for i in items if i.name == "nginx/nginx-gateway-fabric"), None)
        bad = u.analyze(found["base"], found["tampered"], changed, read("tampered"), regen, {name})
        return [
            check("Renovate's extraction explains every update in the fixture", not result.unexplained),
            check("each ecosystem maps to its review", want <= set(kinds)),
            check("a kustomize remote keeps its path", bool(crd) and crd.src.get("paths") == [("config/crd/gateway-api/standard", False)]),
            check("a tampered Dockerfile is not explained", list(bad.unexplained) == ["Dockerfile"]),
            check("artifact managers are listed", {"npm", "flux", "gomod"} <= regen),
        ]


def live():
    reg, results = Registry(), []
    old = reg.inspect("alpine", "3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf")
    results.append(check("docker hub image resolves by digest", old["digest"].startswith("sha256:")))
    results.append(check("every platform of a multi-platform image is read", len(old["platforms"]) > 1))
    flux_old = reg.inspect("ghcr.io/fluxcd/source-controller", "v1.9.6")
    flux_new = reg.inspect("ghcr.io/fluxcd/source-controller", "v1.10.3")
    src, ro, rn = source_label(flux_new["labels"]), revision_label(flux_old["labels"]), revision_label(flux_new["labels"])
    print(f"     source-controller labels: {src} {ro} {rn}")
    results.append(check("ghcr image has source and revision labels", bool(src and ro and rn)))
    if results[-1]:
        ps, _ = d.pieces(build_files(d.action_files(src, ro)), build_files(d.action_files(src, rn)), "image")
        print(f"     build files changed: {[p.path for p in ps][:10]}")
        results.append(check("build files diff", len(ps) > 0))
    art = reg.inspect("ghcr.io/bjw-s-labs/helm/app-template", "5.4.0")["artifact"]
    results.append(check("an OCI Helm chart pulled as an image is unpacked", bool(art) and "Chart.yaml" in art))
    for source, chart, a, b in [
        (("oci://ghcr.io/bjw-s-labs/helm", "oci"), "app-template", "5.3.0", "5.4.0"),
        (("https://charts.jetstack.io", "default"), "cert-manager", "v1.21.2", "v1.22.0"),
        (("https://helm-charts.newrelic.com", "default"), "nri-bundle", "8.0.32", "8.0.40"),
    ]:
        fa, fb = helm_chart(source, chart, a, reg), helm_chart(source, chart, b, reg)
        ps, _ = d.pieces(fa, fb, "chart")
        sub = sorted({p.split("/")[1] for p in fb if p.startswith("charts/")})
        print(f"     {chart}: {len(fb)} files, {len(ps)} changed, {len(d.chunks(ps))} parts, subcharts {sub[:8]}")
        results.append(check(f"chart {chart} {a} -> {b}", len(fb) > 0 and len(ps) > 0))
    fa = source_files(d.repo_files("nginx/nginx-gateway-fabric", "v2.7.2"), "config/crd/gateway-api/experimental", False, d.repo_files)
    fb = source_files(d.repo_files("nginx/nginx-gateway-fabric", "v2.9.2"), "config/crd/gateway-api/experimental", False, d.repo_files)
    nested = sorted({p.split("/")[2] for p in fb if p.startswith("github.com/")})
    print(f"     gateway api crds: {len(fa)} -> {len(fb)} files, remote repositories followed: {nested}")
    results.append(check("github path at two tags, with the remote resources it loads", len(fb) > 1 and bool(nested)))
    for kind, fetch, name, a, b, probe in [
        ("npm", npm_package, "left-pad", "1.2.0", "1.3.0", "package.json"),
        ("pypi", pypi_package, "requests", "2.32.3", "2.32.4", "setup.py"),
        ("go", go_module, "golang.org/x/text", "v0.20.0", "v0.21.0", "go.mod"),
    ]:
        fa, fb = fetch(name, a), fetch(name, b)
        ps, _ = d.pieces(fa, fb, kind)
        print(f"     {name}: {len(fb)} files, {len(ps)} changed")
        results.append(check(f"{kind} {name} {a} -> {b}, checked against its registry digest", probe in fb and len(ps) > 0))
    index = apk_index("https://packages.wolfi.dev/os", "x86_64")
    versions = sorted((v for (n, v), e in index.items() if n == "jq" and e.get("c")), key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-r_]+", v)])
    print(f"     wolfi index: {len(index)} entries, jq versions {versions[-3:]}")
    results.append(check("Wolfi's index passes its signature check against the pinned key", len(index) > 1000 and len(versions) >= 2))
    if len(versions) >= 2:
        item = d.Item("apk", "jq", versions[-2], versions[-1], src={"repo": "https://packages.wolfi.dev/os", "arch": {"x86_64": index[("jq", versions[-1])].get("C")}})
        a, b = d.wolfi_files(item, item.old), d.wolfi_files(item, item.new)
        print(f"     jq recipe {len(b['recipe'])} chars, upstream {b['upstream']}")
        results.append(check("a Wolfi package carries a signed recipe for both versions", "package:" in b["recipe"] and bool(a)))
    return results


GO_BASE = {
    "go.mod": "module example.test/rerun\n\ngo 1.24\n\nrequire golang.org/x/text v0.21.0\n",
    "go.sum": "golang.org/x/text v0.21.0 h1:zyQAAkrwaneQ066sspRyJaG9VNi/YJ1NfzcGB3hZ/qo=\n"
    "golang.org/x/text v0.21.0/go.mod h1:4IBbMaMmOPCJ8SecivzSH54+73PCFmPWxNTLm+vZkEQ=\n",
    "main.go": 'package main\n\nimport "golang.org/x/text/language"\n\nfunc main() { _ = language.English }\n',
    "renovate.json": '{"extends": []}\n',
}
GO_HEAD = GO_BASE | {
    "go.mod": GO_BASE["go.mod"].replace("v0.21.0", "v0.22.0"),
    "go.sum": GO_BASE["go.sum"] + "golang.org/x/text v0.22.0 h1:bofq7m3/HAFvbF51jz3Q9wLg3jkvSPuiZu/pD1XwgtM=\n"
    "golang.org/x/text v0.22.0/go.mod h1:YRoo4H8PVmsu+E3Ou7cqLVH8oXWIHVoX0jqUWALQhfY=\n",
}


def rerun_unit():
    item = lambda: d.Item("lockfile", "go.sum", "a", "b", src={"for": ["go.mod"], "old": {"go.sum": ""}, "new": {"go.sum": ""}})
    passed, missed, blank, twin = item(), item(), item(), item()
    twin.src["twins"] = ["sub/go.sum"]
    d.apply_rerun([passed], {"ran": True, "files": {"go.sum": "match"}})
    misses = d.apply_rerun([missed], {"ran": True, "files": {"go.sum": "differs"}})
    d.apply_rerun([blank], {"ran": True, "files": {}, "errors": [{"file": "go.sum", "error": "\n"}]})
    d.apply_rerun([twin], {"ran": True, "files": {"go.sum": "match", "sub/go.sum": "differs"}})
    return [
        check("a lockfile Renovate's tooling reproduces exactly passes", passed.outcome == "pass"),
        check("a lockfile it doesn't reproduce goes to the model review", missed.outcome == "pending" and len(misses) == 1),
        check("a rerun error with no message still leaves the file to the model", blank.outcome == "pending"),
        check("a file with the same change elsewhere passes only if both are reproduced", twin.outcome == "pending"),
        check("no rerun leaves a lockfile as it was", not d.apply_rerun([item()], {"ran": False, "files": {}})),
    ]


def rerun_docker():
    import rerun
    from unittest import mock
    results = []
    for name, head, want in (
        ("Renovate's own gomod update reproduces go.mod and go.sum exactly", GO_HEAD, "match"),
        ("a go.sum with a line Renovate wouldn't write isn't reproduced", GO_HEAD | {"go.sum": GO_HEAD["go.sum"] + "example.test/x v1.0.0 h1:AAAA=\n"}, "differs"),
    ):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            for tag, files in (("base", GO_BASE), ("head", head)):
                write(Path(tmp, tag), files)
            with mock.patch.dict(os.environ, {"DEP_REVIEW_BASE": f"{tmp}/base", "DEP_REVIEW_HEAD": f"{tmp}/head"}), \
                    mock.patch.object(sys, "argv", [sys.argv[0], f"{tmp}/work"]):
                rerun.main()
            got = json.loads(Path(tmp, "work/rerun.json").read_text())
            results.append(check(name, got["files"].get("go.sum") == want and got["files"].get("go.mod") == "match"))
    return results


if __name__ == "__main__":
    flags = set(sys.argv[1:])
    results = unit() + apk_signature() + apk_controls() + rerun_unit()
    if "--rerun" in flags:
        results += rerun_docker()
    if "--renovate" in flags:
        results += renovate()
    if "--live" in flags:
        results += live()
    sys.exit(0 if all(results) else 1)
