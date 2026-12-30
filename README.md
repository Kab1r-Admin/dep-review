# dep-review

Reviews Renovate pull requests for supply-chain attacks before they merge.

A repository opts in with a caller workflow and the shared Renovate preset. On each Renovate pull request the review:

1. Lists what changed: crate versions in every `Cargo.lock`, and GitHub Actions moved from one pinned commit to another.
2. Skips crate versions that `cargo vet` already accepts through imported audits. A Rust toolchain bump passes without a model call only when the pull request changes nothing but the channel line of `rust-toolchain.toml` (or the legacy `rust-toolchain`), from one official release name to another: `stable`, `beta`, `nightly`, a dated channel or a version number. Any other change in that file, or any other file in the same pull request, blocks it.
3. Diffs each remaining version against the one it replaces: the published `.crate` files, or the action's source at both commits. A new action is diffed against nothing.
4. Splits large diffs into parts of about 240,000 characters, risky files first: build scripts, manifests, proc-macro source, binaries, and changes that add `unsafe`, FFI, process, network, file or environment access, or long encoded strings. Identical file changes are reviewed once. Risky parts go straight to Claude Sonnet 5.5. Other source, then tests, docs and fixtures, go to Claude Haiku 5.5, and anything Haiku doesn't call benign goes to Sonnet, whose verdict stands. Only a concrete concern, naming a file and what its code does, counts against a dependency.
5. Retries model and network failures with backoff, then retries any unfinished dependency once more in the same run.
6. Sets a `dep-review` commit status on the pull request's head and writes a table to the run summary, with a checkbox for each row's outcome:
   - `success`: every dependency reviewed and passed
   - `failure`: at least one dependency blocked by a concrete concern, or a toolchain bump that changes more than the channel
   - `pending`: a review couldn't finish, for example after the spend cap; Renovate won't automerge, and the next update to the pull request runs it again
   - `error`: a change this review doesn't cover, such as a source other than crates.io or a file it doesn't understand

The review authenticates to Claude with Workload Identity Federation: the job's GitHub OIDC token is exchanged for a short-lived Anthropic token, so there's no API key anywhere. GitHub writes use the job's own `GITHUB_TOKEN`. A run stops calling the model once its estimated spend reaches `budget-usd` (default $5), and anything left is marked incomplete.

It runs in report-only mode: the status isn't required, and nothing is pushed to the pull request.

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
