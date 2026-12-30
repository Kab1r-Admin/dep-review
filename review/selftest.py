import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
os.environ.setdefault("GITHUB_TOKEN", "")

import dep_review as d
from manifests import Catalog, Registry, build_files, explain, helm_chart, references, revision_label, source_files, source_label

REPOS = """\
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: jetstack
  namespace: flux-system
spec:
  url: https://charts.jetstack.io
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: common
  namespace: flux-system
spec:
  type: oci
  url: oci://ghcr.io/bjw-s-labs/helm
"""

RELEASE = """\
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: demo
  namespace: demo
spec:
  chart:
    spec:
      chart: &chart app-template
      version: 5.3.0
      sourceRef:
        kind: HelmRepository
        name: common
        namespace: flux-system
  values:
    controllers:
      main:
        containers:
          main:
            image:
              repository: alpine
              tag: 3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
          side:
            image: ghcr.io/fluxcd/source-controller:v1.9.6
---
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- https://github.com/nginx/nginx-gateway-fabric/config/crd/gateway-api/experimental?ref=v2.7.2
"""

ENV = """\
# renovate: datasource=docker depName=ghcr.io/goauthentik/server
AUTHENTIK_IMAGE=ghcr.io/goauthentik/server
AUTHENTIK_VERSION=2026.5.6
AUTHENTIK_DIGEST=sha256:ed120caf710ccf82ef0026f0bc74e51615bc95ebff228a7a2d6fc60c441c3868
"""


def check(name, ok):
    print(f"{'ok  ' if ok else 'FAIL'} {name}")
    return ok


def unit(root):
    (root / "repos.yaml").write_text(REPOS)
    catalog = Catalog(root)
    after = (
        RELEASE.replace("version: 5.3.0", "version: 5.4.0")
        .replace("3.24@sha256:f59a", "3.25@sha256:dea0")
        .replace("ref=v2.7.2", "ref=v2.9.2")
    )
    explained, changed = explain(RELEASE, after, references("r.yaml", RELEASE, catalog), references("r.yaml", after, catalog))
    kinds = sorted(k[0] for k in changed)
    results = [
        check("release changes explained", explained),
        check("release finds chart, image and source", kinds == ["chart", "image", "source"]),
        check(
            "chart resolves to its OCI repository",
            any(r.info.get("source") == ("oci://ghcr.io/bjw-s-labs/helm", "oci") for r in changed.values()),
        ),
    ]
    swapped = RELEASE.replace("repository: alpine", "repository: example/alpine")
    results.append(
        check("changed image name is not explained", not explain(RELEASE, swapped, references("r.yaml", RELEASE, catalog), references("r.yaml", swapped, catalog))[0])
    )
    extra = after + "  extra: line\n"
    results.append(
        check("extra line is not explained", not explain(RELEASE, extra, references("r.yaml", RELEASE, catalog), references("r.yaml", extra, catalog))[0])
    )
    env = ENV.replace("2026.5.6", "2026.5.7").replace("ed120caf", "0000caf0")
    explained, changed = explain(ENV, env, references("v.env", ENV, catalog), references("v.env", env, catalog))
    results.append(check("annotated env pair explained as one image", explained and len(changed) == 1))
    flow = 'resources: ["https://raw.githubusercontent.com/acme/op/v1/rbac.yaml", "https://raw.githubusercontent.com/acme/op/v1/deploy%20files/app.yaml"]\n'
    flow2 = flow.replace("/v1/", "/v2/")
    explained, changed = explain(flow, flow2, references("k.yaml", flow, catalog), references("k.yaml", flow2, catalog))
    paths = sorted(r.info["path"] for r in changed.values())
    results.append(check("every reference on one line is kept", explained and paths == ["deploy files/app.yaml", "rbac.yaml"]))
    grouped = "# renovate: datasource=docker depName=alpine\nALPINE_VERSION=3.20\nPYTHON_VERSION=3.12\n"
    bumped = grouped.replace("3.12", "3.13")
    results.append(check("annotation stops at the next variable group", not explain(grouped, bumped, references("v.env", grouped, catalog), references("v.env", bumped, catalog))[0]))
    oci = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata:\n  name: x\nspec:\n  url: oci://ghcr.io/acme/manifests\n  ref:\n    tag: v1\n  layerSelector:\n    mediaType: application/vnd.acme.tar\n"
    oci2 = oci.replace("tag: v1", "tag: v2")
    _, changed = explain(oci, oci2, references("o.yaml", oci, catalog), references("o.yaml", oci2, catalog))
    results.append(check("OCIRepository keeps its layer selector", [r.info.get("layer") for r in changed.values()] == ["application/vnd.acme.tar"]))
    args = 'args: ["https://raw.githubusercontent.com/acme/app/v1/config.yaml", "--plugin=https://plugins.example/v1/plugin.so"]\n'
    args2 = args.replace("/v1/", "/v2/")
    results.append(check("a version change outside the reference is not explained", not explain(args, args2, references("a.yaml", args, catalog), references("a.yaml", args2, catalog))[0]))
    two = oci + "---\n" + oci.replace("name: x", "name: y").replace("application/vnd.acme.tar", "application/vnd.other.tar")
    two2 = two.replace("tag: v1", "tag: v2")
    _, changed = explain(two, two2, references("o.yaml", two, catalog), references("o.yaml", two2, catalog))
    results.append(check("two OCIRepository layers stay two reviews", len(changed) == 2))
    files = {"overlays/prod/kustomization.yaml": "resources:\n- ../../base\n", "base/kustomization.yaml": "resources:\n- deployment.yaml\n", "base/deployment.yaml": "x", "docs/a.md": "y"}
    results.append(check("kustomize overlay brings its base", sorted(source_files(files, "overlays/prod", False)) == ["base/deployment.yaml", "base/kustomization.yaml", "overlays/prod/kustomization.yaml"]))
    alias = "a:\n  image:\n    repository: acme/front\n    tag: &release v1\nb:\n  image:\n    repository: acme/worker\n    tag: *release\n"
    alias2 = alias.replace("&release v1", "&release v2")
    results.append(check("a changed YAML anchor that is used elsewhere is not explained", not explain(alias, alias2, references("y.yaml", alias, catalog), references("y.yaml", alias2, catalog))[0]))
    slash = "resources:\n- https://github.com/acme/app/config?ref=v1/production\n"
    slash2 = slash.replace("v1/", "v2/")
    results.append(check("a GitHub ref with a slash is not explained", not explain(slash, slash2, references("k.yaml", slash, catalog), references("k.yaml", slash2, catalog))[0]))
    local = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nspec:\n  chart:\n    spec:\n      chart: ./charts/app\n      sourceRef:\n        kind: GitRepository\n        name: flux-system\n  values:\n    image:\n      repository: ghcr.io/acme/app\n      tag: 1.0.0\n"
    local2 = local.replace("tag: 1.0.0", "tag: 1.1.0")
    explained, changed = explain(local, local2, references("h.yaml", local, catalog), references("h.yaml", local2, catalog))
    results.append(check("HelmRelease with a local chart and no version", explained and [k[0] for k in changed] == ["image"]))
    files["overlays/prod/kustomization.yaml"] += "transformers:\n- ../../shared/transform.yaml\n"
    files["shared/transform.yaml"] = "kind: ImageTagTransformer\n"
    results.append(check("kustomize transformers are followed", "shared/transform.yaml" in source_files(files, "overlays/prod", False)))
    return results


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
    return results


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        results = unit(Path(tmp))
    if "--live" in sys.argv:
        results += live()
    sys.exit(0 if all(results) else 1)
