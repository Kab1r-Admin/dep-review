# dep-review

Reviews Renovate pull requests for supply-chain attacks before they merge.

A repository opts in with a caller workflow and the shared Renovate preset. On each Renovate pull request the review:

1. Lists what changed: crate versions in every `Cargo.lock`, and GitHub Actions moved from one pinned commit to another.
2. Skips crate versions that `cargo vet` already accepts through imported audits, and bumps of `rust-toolchain.toml`.
3. Sends each remaining diff (the published `.crate` files, or the action's commits) to Claude Haiku 5.5, leaving out tests, docs and metadata. Anything Haiku doesn't call benign goes to Claude Sonnet 5.5, whose verdict stands.
4. Sets a `dep-review` commit status on the pull request's head and writes a table to the run summary:
   - `success`: everything reviewed and nothing flagged
   - `failure`: at least one diff flagged as suspicious or malicious
   - `error`: something needs a person, such as a diff over the size limit, a source other than crates.io, a new action, or a file this review doesn't understand

The review authenticates to Claude with Workload Identity Federation: the job's GitHub OIDC token is exchanged for a short-lived Anthropic token, so there's no API key anywhere. GitHub writes use the job's own `GITHUB_TOKEN`. A run stops calling the model once its estimated spend reaches `budget-usd` (default $5); whatever is left is marked for a person.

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

Renovate config: add `github>Kab1r-Admin/dep-review` to `extends`. The preset holds new releases back for 7 days and stops Renovate pinning this workflow to a digest, which the federation rule wouldn't accept.

For crates, run `cargo vet init` and import the shared audit sets (`cargo vet import mozilla`, `google`, `bytecode-alliance`, `zcash`, `isrg`, `embark-studios`), then `cargo vet regenerate exemptions`.

## Anthropic setup

One workspace for this review, with a monthly spend limit, and one service account (`developer` role) in it. A GitHub Actions federation issuer (`https://token.actions.githubusercontent.com`, discovery). One federation rule targeting that service account and workspace with scope `workspace:inference`, audience `https://api.anthropic.com`, and this CEL condition:

```
(claims.repository_owner == "<owner-a>" || claims.repository_owner == "<owner-b>")
  && claims.job_workflow_ref == "Kab1r-Admin/dep-review/.github/workflows/review.yml@refs/heads/main"
```

It doesn't check `claims.ref`: the review runs on pull request refs, not `main`. The owner list lives only in the rule. This workflow is public, so any repository can call it, and the workflow ref alone would match them all; a caller whose owner isn't in the rule gets no token.
