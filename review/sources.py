import hashlib
import io
import json
import posixpath
import re
import tarfile
import threading
import base64
import os
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

import yaml

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
GITHUB_REF = re.compile(
    r"(?:https://|git::https://)?github\.com/(?P<repo>[\w.-]+/[\w.-]+?)(?:\.git)?(?P<path>/[^?\s\"']*)?\?(?:[^\s\"'#]*&)?ref=(?P<ref>[\w.-]+)(?=$|[&#\s\"'\],])"
)
RAW = re.compile(r"https://raw\.githubusercontent\.com/(?P<repo>[\w.-]+/[\w.-]+)/(?P<ref>[\w.-]+)/(?P<path>[^\s\"'?#]+)")
SOURCE_LABEL = re.compile(r"^(?:git\+)?https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?:/.*)?$")
BUILD = re.compile(
    r"(^|/)(Dockerfile[^/]*|[^/]*\.Dockerfile|Containerfile[^/]*|docker-bake\.hcl|\.goreleaser[^/]*|Makefile|[^/]*\.mk"
    r"|go\.mod|go\.sum|package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock"
    r"|poetry\.lock|uv\.lock|Pipfile(\.lock)?|Gemfile(\.lock)?|composer\.(json|lock)|setup\.(py|cfg)|MANIFEST\.in"
    r"|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|CMakeLists\.txt|meson\.build|BUILD(\.bazel)?|WORKSPACE|MODULE\.bazel"
    r"|[^/]*\.bzl|Justfile|justfile|Taskfile\.ya?ml|Earthfile|flake\.(nix|lock)|default\.nix|go\.work|\.npmrc|\.yarnrc(\.yml)?|build\.zig|requirements[^/]*\.txt|pyproject\.toml|Cargo\.toml|build\.rs|[^/]*\.sh|entrypoint[^/]*)$"
    r"|^\.github/workflows/|^(hack|scripts|build|ci|docker)/"
)
LOCKFILE = re.compile(r"(^|/)(go\.sum|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|Gemfile\.lock|composer\.lock)$")
NOT_BUILD = re.compile(r"(^|/)(vendor|node_modules|testdata|third_party|tests?|e2e|examples?|docs?)/")
HELM_CONFIG = "application/vnd.cncf.helm.config.v1+json"
IMAGE_CONFIGS = ("application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json")
INDEXES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
AGENT = {"User-Agent": "dep-review (+https://github.com/Kab1r-Admin/dep-review)"}
ACCEPT = ", ".join(
    INDEXES + ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
)


def split_image(ref):
    name, _, digest = ref.partition("@")
    tag = ""
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    return name, tag, digest


def image_version(version):
    tag, _, digest = version.partition("@")
    return tag, digest


def fetch(url, accept=None, timeout=120):
    req = urllib.request.Request(url, headers=AGENT | ({"Accept": accept} if accept else {}))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(), r.headers


def untar(blob, nested=True, strip=True):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            rel = m.name.removeprefix("./")
            if strip:
                rel = rel.split("/", 1)[1] if "/" in rel else rel
            raw = tar.extractfile(m).read()
            if nested and rel.startswith("charts/") and rel.endswith(".tgz"):
                files.update({f"{rel[:-4]}/{k}": v for k, v in untar(raw).items()})
                continue
            files[rel] = text_or_binary(raw)
    return files


class Binary(str):
    pass


def text_or_binary(raw):
    return raw.decode("utf-8", "replace") if b"\0" not in raw[:8192] else Binary(f"\0binary sha256:{hashlib.sha256(raw).hexdigest()}")


class StripAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


OPENER = urllib.request.build_opener(StripAuthOnRedirect)


class Mismatch(Exception):
    pass


class NotCovered(Exception):
    pass


class Registry:
    def __init__(self):
        self.tokens = {}
        self.lock = threading.Lock()

    @staticmethod
    def locate(name):
        first, _, rest = name.partition("/")
        if not rest or not ("." in first or ":" in first or first == "localhost"):
            host, repo = "registry-1.docker.io", name
        else:
            host, repo = first, rest
        if host in ("docker.io", "index.docker.io"):
            host = "registry-1.docker.io"
        if host == "registry-1.docker.io" and "/" not in repo:
            repo = f"library/{repo}"
        return host, repo

    def get(self, name, path, accept, retried=False):
        host, repo = self.locate(name)
        headers = AGENT | {"Accept": accept}
        if tok := self.tokens.get((host, repo)):
            headers["Authorization"] = f"Bearer {tok}"
        try:
            with OPENER.open(urllib.request.Request(f"https://{host}/v2/{repo}/{path}", headers=headers), timeout=120) as r:
                return r.read(), r.headers
        except urllib.error.HTTPError as e:
            if e.code != 401 or retried:
                raise
            params = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("WWW-Authenticate", "")))
            query = urllib.parse.urlencode(
                {"service": params.get("service", host), "scope": params.get("scope", f"repository:{repo}:pull")}
            )
            body, _ = fetch(f"{params['realm']}?{query}", timeout=60)
            token = json.loads(body)
            with self.lock:
                self.tokens[(host, repo)] = token.get("token") or token.get("access_token")
            return self.get(name, path, accept, retried=True)

    def manifest(self, name, reference):
        body, headers = self.get(name, f"manifests/{reference}", ACCEPT)
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        if DIGEST.fullmatch(reference) and digest != reference:
            raise Mismatch(f"{name}@{reference} returned content with digest {digest}")
        return digest, json.loads(body)

    def blob(self, name, digest):
        body, _ = self.get(name, f"blobs/{digest}", "*/*")
        if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
            raise Mismatch(f"blob {digest} of {name} doesn't match its digest")
        return body

    def inspect(self, name, version):
        tag, digest = image_version(version)
        tag = tag.replace("+", "_")
        tag_digest = top = None
        if tag:
            try:
                tag_digest, top = self.manifest(name, tag)
            except urllib.error.HTTPError as e:
                if not digest or e.code != 404:
                    raise
        if digest and digest != tag_digest:
            _, top = self.manifest(name, digest)
        digest = digest or tag_digest
        manifests = [top]
        if top.get("mediaType") in INDEXES or "manifests" in top:
            entries = [m for m in top.get("manifests") or [] if (m.get("platform") or {}).get("os") not in (None, "unknown")]
            entries.sort(key=lambda m: (m["platform"].get("os"), m["platform"].get("architecture")) != ("linux", "amd64"))
            manifests = [self.manifest(name, m["digest"])[1] for m in entries]
        out = {"digest": digest, "tag_digest": tag_digest, "labels": {}, "platforms": [], "artifact": None}
        for manifest in manifests:
            config_type = (manifest.get("config") or {}).get("mediaType")
            if manifest.get("artifactType") or config_type not in IMAGE_CONFIGS:
                out["artifact"] = self.contents(name, manifest, helm=config_type == HELM_CONFIG)
                return out
            config = json.loads(self.blob(name, manifest["config"]["digest"]))
            out["platforms"].append((config.get("config") or {}).get("Labels") or {})
        out["labels"] = out["platforms"][0] if out["platforms"] else {}
        return out


    def contents(self, name, manifest, helm=False):
        files, layers = {}, manifest.get("layers") or []
        for i, layer in enumerate(layers):
            blob = self.blob(name, layer["digest"])
            title = (layer.get("annotations") or {}).get("org.opencontainers.image.title") or layer["digest"]
            try:
                unpacked = untar(blob, nested=helm, strip=helm)
            except tarfile.TarError:
                unpacked = {title: text_or_binary(blob)}
            prefix = f"layer-{i}/" if len(layers) > 1 else ""
            files.update({prefix + k: v for k, v in unpacked.items()})
        return files


INDEX_LOCK = threading.Lock()
INDEX_CACHE = {}


def helm_chart(source, chart, version, registry):
    url, kind = source
    if kind == "oci":
        art = registry.inspect(f"{url.removeprefix('oci://').rstrip('/')}/{chart}", version.replace("+", "_"))["artifact"]
        if art is None:
            raise Mismatch(f"{url}/{chart}:{version} isn't a Helm chart")
        return art
    with INDEX_LOCK:
        if url not in INDEX_CACHE:
            INDEX_CACHE[url] = yaml.safe_load(fetch(f"{url.rstrip('/')}/index.yaml")[0])
        index = INDEX_CACHE[url]
    entry = next((e for e in (index.get("entries") or {}).get(chart, []) if str(e.get("version")) == version), None)
    if entry is None:
        raise Mismatch(f"{chart} {version} isn't in {url}/index.yaml")
    blob, _ = fetch(urllib.parse.urljoin(f"{url.rstrip('/')}/", entry["urls"][0]))
    if (want := entry.get("digest")) and hashlib.sha256(blob).hexdigest() != want:
        raise Mismatch(f"{chart} {version} doesn't match the digest in {url}/index.yaml")
    return untar(blob)


def source_label(labels):
    m = SOURCE_LABEL.match(labels.get("org.opencontainers.image.source", ""))
    return m[1].lower() if m else None


def revision_label(labels):
    rev = labels.get("org.opencontainers.image.revision", "")
    return rev if re.fullmatch(r"[0-9a-f]{40}", rev) else None


def build_files(files):
    return {p: t for p, t in files.items() if BUILD.search(p) and not NOT_BUILD.search(p)}


KUSTOMIZE_LISTS = (
    "resources", "bases", "components", "crds", "patchesStrategicMerge",
    "transformers", "generators", "validators", "configurations",
)
KUSTOMIZATIONS = ("kustomization.yaml", "kustomization.yml", "Kustomization")


def under(d):
    return f"{d}/" if d else ""


def kustomize_entries(doc):
    entries = [e for key in KUSTOMIZE_LISTS for e in doc.get(key) or [] if isinstance(e, str)]
    entries += [
        p["path"] for key in ("patches", "patchesJson6902", "replacements") for p in doc.get(key) or [] if isinstance(p, dict) and p.get("path")
    ]
    if isinstance(doc.get("openapi"), dict) and doc["openapi"].get("path"):
        entries.append(doc["openapi"]["path"])
    if doc.get("helmCharts") or doc.get("helmChartInflationGenerator"):
        raise NotCovered("kustomization inflates Helm charts this review doesn't fetch")
    for gen in (doc.get("configMapGenerator") or []) + (doc.get("secretGenerator") or []):
        entries += [f.split("=", 1)[-1] for f in gen.get("files") or []] + list(gen.get("envs") or [])
    return entries


def remote_files(entry, fetch, depth):
    if fetch and depth < 3 and (m := GITHUB_REF.fullmatch(entry) or RAW.fullmatch(entry)):
        single = m.re is RAW
        sub = urllib.parse.unquote(m["path"] or "").strip("/").replace("//", "/")
        nested = source_files(fetch(m["repo"], m["ref"]), sub, single, fetch, depth + 1)
        return {f"github.com/{m['repo']}/{k}": v for k, v in nested.items()}
    raise NotCovered(f"loads a remote resource this review can't follow: {entry}")


def source_files(files, path, single, fetch=None, depth=0):
    if single:
        if path not in files:
            raise NotCovered(f"{path} isn't in the repository at that tag")
        return {path: files[path]}
    dirs, picked, queue, remote = set(), set(), [path], {}
    while queue:
        d = queue.pop()
        if d in dirs:
            continue
        dirs.add(d)
        k = next((files[under(d) + n] for n in KUSTOMIZATIONS if files.get(under(d) + n)), None)
        try:
            doc = yaml.safe_load(k) if k else None
        except yaml.YAMLError as e:
            raise NotCovered(f"{under(d)}kustomization doesn't parse: {e}")
        for e in kustomize_entries(doc) if isinstance(doc, dict) else []:
            if "://" in e or e.startswith(("github.com/", "git@")):
                for k, v in remote_files(e, fetch, depth).items():
                    if remote.setdefault(k, v) != v:
                        raise NotCovered(f"{under(d)}kustomization loads {k} at more than one version")
                continue
            target = posixpath.normpath(posixpath.join(d, e))
            target = "" if target == "." else target
            if target == ".." or target.startswith("../"):
                raise NotCovered(f"{under(d)}kustomization reaches outside the repository: {e}")
            if target in files:
                picked.add(target)
            elif any(p.startswith(under(target)) for p in files):
                queue.append(target)
            else:
                raise NotCovered(f"{under(d)}kustomization names {e}, which isn't in the repository at that tag")
    found = {p: t for p, t in files.items() if p in picked or any(p.startswith(under(d)) for d in dirs)}
    if not found:
        raise NotCovered(f"{path or 'the repository root'} isn't in the repository at that tag")
    return found | remote


def verified(blob, algo, want, what):
    got = hashlib.new(algo, blob)
    if want not in (got.hexdigest(), base64.b64encode(got.digest()).decode()):
        raise Mismatch(f"{what} doesn't match the {algo} digest its registry lists")
    return blob


def unzip(blob, strip=""):
    files = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            raw = z.read(info)
            files[info.filename.removeprefix(strip)] = text_or_binary(raw)
    return files


def npm_package(name, version):
    meta = json.loads(fetch(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/{urllib.parse.quote(version)}")[0])
    dist = meta["dist"]
    blob, _ = fetch(dist["tarball"])
    algo, _, want = (dist.get("integrity") or "").partition("-")
    if algo in ("sha512", "sha384", "sha256"):
        verified(blob, algo, want, f"{name} {version}")
    else:
        verified(blob, "sha1", dist["shasum"], f"{name} {version}")
    return untar(blob, nested=False)


def pypi_package(name, version):
    meta = json.loads(fetch(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json")[0])
    dists = meta.get("urls") or []
    pick = next((d for d in dists if d["packagetype"] == "sdist"), None) or next(
        (d for d in dists if d["filename"].endswith("-none-any.whl")), None
    )
    if pick is None:
        raise NotCovered(f"{name} {version} has no source or pure-Python distribution to review")
    blob = verified(fetch(pick["url"])[0], "sha256", pick["digests"]["sha256"], pick["filename"])
    if pick["filename"].endswith(".whl"):
        return unzip(blob)
    if pick["filename"].endswith(".zip"):
        files = unzip(blob)
        return {k.split("/", 1)[-1]: v for k, v in files.items()}
    return untar(blob, nested=False)


def go_escape(path):
    return re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), path)


def go_module(module, version):
    where = f"{go_escape(module)}@{go_escape(version)}"
    blob, _ = fetch(f"https://proxy.golang.org/{go_escape(module)}/@v/{go_escape(version)}.zip")
    lookup = fetch(f"https://sum.golang.org/lookup/{where}")[0].decode()
    want = re.search(rf"^{re.escape(module)} {re.escape(version)} (h1:\S+)$", lookup, re.M)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        names = sorted(n for n in z.namelist() if not n.endswith("/"))
        summary = "".join(f"{hashlib.sha256(z.read(n)).hexdigest()}  {n}\n" for n in names)
    got = "h1:" + base64.b64encode(hashlib.sha256(summary.encode()).digest()).decode()
    if not want or want[1] != got:
        raise Mismatch(f"{module} {version} from the Go module proxy doesn't match the Go checksum database")
    return unzip(blob, strip=f"{module}@{version}/")


APK_KEYS = {"https://packages.wolfi.dev/os": Path(__file__).with_name("wolfi-signing.rsa.pub")}
APK_SOURCES = {"https://packages.wolfi.dev/os": "wolfi-dev/os"}
APK_LOCK = threading.Lock()
APK_CACHE = {}


def gzip_members(blob):
    out = []
    while blob:
        z = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = z.decompress(blob)
        used = len(blob) - len(z.unused_data)
        out.append((blob[:used], data))
        blob = z.unused_data
    return out


def tar_entry(data):
    return data[:100].rstrip(b"\0").decode(), data[512:512 + int(data[124:136].strip(b"\0 ") or b"0", 8)]


def verify_rsa(key, signature, data, digest):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "sig").write_bytes(signature)
        Path(tmp, "data").write_bytes(data)
        run = subprocess.run(
            ["openssl", "dgst", f"-{digest}", "-verify", str(key), "-signature", f"{tmp}/sig", f"{tmp}/data"],
            capture_output=True, text=True, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
    return run.returncode == 0


def apk_index(repo, arch):
    repo = repo.rstrip("/")
    with APK_LOCK:
        if (repo, arch) in APK_CACHE:
            return APK_CACHE[(repo, arch)]
    if repo not in APK_KEYS:
        raise NotCovered(f"no signing key is pinned for the package repository {repo}")
    blob, _ = fetch(f"{repo}/{arch}/APKINDEX.tar.gz", timeout=300)
    members = gzip_members(blob)
    name, signature = tar_entry(members[0][1])
    m = re.fullmatch(r"\.SIGN\.RSA256\.(.+)", name)
    key = APK_KEYS[repo]
    if not m or m[1] != key.name:
        raise Mismatch(f"{repo}/{arch}/APKINDEX.tar.gz isn't signed with the pinned key ({name or 'no signature'})")
    if not verify_rsa(key, signature, b"".join(raw for raw, _ in members[1:]), "sha256"):
        raise Mismatch(f"{repo}/{arch}/APKINDEX.tar.gz fails its signature check")
    index = tarfile.open(fileobj=io.BytesIO(b"".join(data for _, data in members[1:]))).extractfile("APKINDEX").read().decode()
    entries = {}
    for block in index.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
        if "P" in fields and "V" in fields:
            entries[(fields["P"], fields["V"])] = fields
    with APK_LOCK:
        APK_CACHE[(repo, arch)] = entries
    return entries


def apko_lock(text):
    try:
        doc = json.loads(text)
        packages = doc["contents"]["packages"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return None
    fields = ("url", "architecture", "name", "version")
    if not isinstance(packages, list) or not all(
        isinstance(p, dict) and all(isinstance(p.get(k), str) for k in fields) and p["url"].endswith(".apk") for p in packages
    ):
        return None
    return {
        (p["architecture"], p["name"]): {"version": p["version"], "repo": p["url"].rsplit("/", 2)[0], "url": p["url"], "checksum": p.get("checksum")}
        for p in packages
    }


def leading_members(buf):
    out, count = [], 1
    while len(out) < count and buf:
        z = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = z.decompress(buf)
        if not z.eof:
            return None
        used = len(buf) - len(z.unused_data)
        out.append((buf[:used], data))
        if len(out) == 1 and tar_entry(data)[0].startswith(".SIGN."):
            count = 2
        buf = z.unused_data
    return out if len(out) == count else None


def apk_control(url, checksum, limit=64 << 20):
    buf, members = b"", None
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=300) as r:
        while members is None:
            chunk = r.read(1 << 20)
            if not chunk:
                raise Mismatch(f"{url} isn't a complete APK package")
            if len(buf) > limit:
                raise NotCovered(f"{url} has a control section too large to read")
            buf += chunk
            members = leading_members(buf)
    control_raw, control = members[-1]
    if base64.b64encode(hashlib.sha1(control_raw).digest()).decode() != (checksum or "").removeprefix("Q1"):
        raise Mismatch(f"{url} doesn't match the checksum in the signed index")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(control), mode="r:") as tar:
        for m in tar.getmembers():
            if m.isfile():
                files[m.name.removeprefix("./")] = tar.extractfile(m).read().decode("utf-8", "replace")
    return files
