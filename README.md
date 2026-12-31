# dep-review

Reviews Renovate pull requests for supply-chain attacks before they merge.

A repository opts in with a caller workflow and the shared Renovate preset. On each Renovate pull request the review:

1. Lists what changed by asking Renovate itself. Renovate's own extraction, at a pinned version, runs on the base and head commits with the base branch's Renovate config, so it finds dependencies in every file and format Renovate updates, custom managers included, and nothing in the pull request can change how it's read. Every changed file must then be explained: the head file has to equal the base file with only the updated dependencies' version strings swapped (see [What counts as explained](#what-counts-as-explained)). Crate versions come from every `Cargo.lock`.
2. Skips crate versions that `cargo vet` already accepts through imported audits. A Rust toolchain bump passes without a model call only when the pull request changes nothing but the channel line of `rust-toolchain.toml` (or the legacy `rust-toolchain`), from one official release name to another: `stable`, `beta`, `nightly`, a dated channel or a version number. Any other change in that file, or any other file in the same pull request, blocks it.
3. Diffs each remaining version against the one it replaces, fetched from where it's published (see [What each kind of update gets](#what-each-kind-of-update-gets)). A new dependency is diffed against nothing.
4. Splits large diffs into parts of about 240,000 characters, risky files first: build scripts, manifests, proc-macro source, binaries, and changes that add `unsafe`, FFI, process, network, file or environment access, or long encoded strings. Identical file changes are reviewed once. Risky parts go straight to Claude Sonnet 5.5. Other source, then tests, docs and fixtures, go to Claude Haiku 5.5, and anything Haiku doesn't call benign goes to Sonnet, whose verdict stands. Only a concrete concern, naming a file and what its code does, counts against a dependency.
5. Retries model and network failures with backoff, then retries any unfinished dependency once more in the same run.
6. Sets a `dep-review` commit status on the pull request's head and writes a table to the run summary, with a checkbox for each row's outcome:
   - `success`: every dependency reviewed and passed
   - `failure`: at least one dependency blocked by a concrete concern, or a toolchain bump that changes more than the channel
   - `pending`: a review couldn't finish, for example after the spend cap; Renovate won't automerge, and the next update to the pull request runs it again
   - `error`: a change this review doesn't cover, such as a source other than crates.io or a file it doesn't understand

The review authenticates to Claude with Workload Identity Federation: the job's GitHub OIDC token is exchanged for a short-lived Anthropic token, so there's no API key anywhere. GitHub writes use the job's own `GITHUB_TOKEN`. A run stops calling the model once its estimated spend reaches `budget-usd` (default $5), and anything left is marked incomplete.

It runs in report-only mode: the status isn't required, and nothing is pushed to the pull request.

## What counts as explained

For each changed file, the dependencies Renovate finds at the base and head commits are matched by manager, name, package, datasource and registry. The file is explained when the head content is the base content with only those dependencies' old version strings replaced by their new ones: the whole string Renovate matched where it reports one (an image reference, a `uses:` line, a custom manager's match), otherwise the version and digest. Where Renovate's match covers more than the version, only the version and digest inside it may differ. Each swap is limited to as many places as Renovate found that dependency, so a short version can't also change an unrelated line, and a changed YAML anchor that's used elsewhere is not explained.

Some ecosystem tools rewrite more than a version: `go mod tidy`, `flux install` and lockfile updates. When the file belongs to a manager that Renovate updates with such a tool, the new and changed dependencies Renovate finds are each reviewed, and the file's own diff is reviewed as a whole by Sonnet, once for identical copies. Lockfiles are reviewed the same way, as a diff; `Cargo.lock` gets the per-crate review instead.

Anything else is a change this review doesn't cover: a file Renovate finds no dependencies in, a file whose dependencies changed name or source, a change to the Renovate config (for a `renovate` key in `package.json`, only that key counts), or extraction failing.

## What each kind of update gets

- Container images (`docker` datasource): both versions are fetched from the registry by digest and must match it, so the pinned digest is the image that deploys. Labels are read from every platform of a multi-platform image. If its platforms disagree on the `org.opencontainers.image.source` repository or commit, or the source names a different GitHub repository than the version it replaces, the update is blocked. If both versions carry that label and an `org.opencontainers.image.revision` commit, the source repository's build and release files are reviewed between the two commits: Dockerfiles, CI workflows, build scripts, Makefiles and other build tool files, dependency manifests, lockfiles and package setup scripts. Otherwise the image passes on the registry checks alone, and the note says so.
- OCI artifacts pulled the same way, such as Helm charts and Flux artifacts in an OCI registry: every layer is unpacked and diffed.
- Helm charts (`helm` datasource), from the chart repository Renovate resolved: the published chart at both versions, subcharts unpacked, after checking the download against the digest in `index.yaml`. A chart's templates and values are what get deployed, so this review covers them fully. Chart files that add hooks, privileged or host access, RBAC, webhooks, downloads, encoded strings, or image and registry changes go straight to Sonnet.
- GitHub Actions: the action's source at both commits.
- Other GitHub tags, releases and digests: when the dependency's line names a path (`https://github.com/<owner>/<repo>/<path>?ref=<tag>`, kustomize remotes, `raw.githubusercontent.com` links), the files under that path at both tags, plus any local bases, components, patches, transformers, generators and replacements its kustomization pulls in, and GitHub resources it loads at a pinned ref, up to three levels deep. Otherwise, the repository's build and release files between the two tags.
- npm, PyPI and Go modules: the published package at both versions, checked against the registry's integrity hash (npm), the listed SHA-256 (PyPI, source distribution first) or the Go checksum database. Install and build files go straight to Sonnet.
- Wolfi packages, from an apko lockfile (`contents.packages` with `.apk` URLs) or Renovate's `apk` datasource: Wolfi's `APKINDEX.tar.gz` for each architecture must pass its RSA signature check against Wolfi's public key, pinned in this repository, and list the new version, with the same checksum the lockfile pins. The index names the commit of `wolfi-dev/os` each package was built from, and the package's melange recipe is reviewed between the two commits. When both recipes check the source out of the same GitHub repository at a pinned commit, that repository's build and release files are reviewed between the two commits too; a recipe that moves to another repository is blocked. A lockfile change to its repositories or keys is not covered.
- Crates: the published `.crate` files, unless `cargo vet` already accepts the version.

A changed binary file in a package, chart or artifact, other than images and fonts, can't be read, so that dependency is not covered. Datasources this review can't fetch yet (for example RubyGems, Maven, NuGet, Terraform registries, or a custom datasource) and version ranges with no single pinned release are not covered, so they stay for you.

What it can't check for an image: whether the image's contents were really built from the source it names. Labels are written by whoever pushed the image, so an attacker with the publisher's registry credentials can push a malicious image with honest-looking labels, and this review would pass it. The application source between releases isn't reviewed either, only how it's built. For Wolfi, the link from a package to its recipe commit is Wolfi's signed claim, not something this review can rebuild, and the upstream source itself is only reviewed for how it's built. The same goes for release binaries downloaded from GitHub: the review covers how the release is built, not the binaries themselves. Transitive packages in lockfiles other than `Cargo.lock` are reviewed as part of the lockfile diff, not one by one. The 7-day release age in the preset is what covers those cases.

## Opting a repository in

`.github/workflows/dep-review.yml`:

```yaml
name: dep-review
on:
  pull_request:
    types: [opened, synchronize, reopened]
permissions: {}
jobs:
  review:
    uses: Kab1r-Admin/dep-review/.github/workflows/review.yml@main
    permissions:
      contents: read
      pull-requests: read
      statuses: write
      id-token: write
    with:
      organization-id: ${{ vars.ANTHROPIC_ORGANIZATION_ID }}
      federation-rule-id: ${{ vars.DEP_REVIEW_FEDERATION_RULE_ID }}
```

If Renovate runs as your own GitHub App rather than the Renovate app, pass that app's bot login as `renovate-login`, such as `my-app[bot]`; the review only runs on pull requests that login opens.

Renovate config: add `github>Kab1r-Admin/dep-review` to `extends`. The preset holds new releases back for 7 days and stops Renovate pinning this workflow to a digest, which the federation rule wouldn't accept.

For crates, run `cargo vet init` and import the shared audit sets (`cargo vet import mozilla`, `google`, `bytecode-alliance`, `zcash`, `isrg`, `embark-studios`), then `cargo vet regenerate exemptions`.

## Anthropic setup

One workspace for this review, with a monthly spend limit, and one service account (`developer` role) in it. A GitHub Actions federation issuer (`https://token.actions.githubusercontent.com`, discovery). One federation rule targeting that service account and workspace with scope `workspace:inference`, audience `https://api.anthropic.com`, and this CEL condition:

```
(claims.repository_owner == "<owner-a>" || claims.repository_owner == "<owner-b>")
  && claims.job_workflow_ref == "Kab1r-Admin/dep-review/.github/workflows/review.yml@refs/heads/main"
```

It doesn't check `claims.ref`: the review runs on pull request refs, not `main`. The owner list lives only in the rule. This workflow is public, so any repository can call it, and the workflow ref alone would match them all; a caller whose owner isn't in the rule gets no token.
