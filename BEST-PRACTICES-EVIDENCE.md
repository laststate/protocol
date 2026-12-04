# OpenSSF Best Practices Badge — Evidence & Gap Analysis

This is a **self-assessment / evidence map** for the OpenSSF Best Practices
("CII") Badge **passing** level. It is **not** a claim that the badge is
earned. A human must log in to <https://www.bestpractices.dev>, fill in the
answers, and **submit** for verification. We do **not** fabricate a badge.

Scorecard `CII-Best-Practices` reads whether a badge is registered on
bestpractices.dev; a local `scorecard --local` run cannot verify it. Currently
the project has **no earned badge**; status is **"in progress"**, not "passing".

## Scoring key

- **Met** — evidence present in this repo.
- **Partial** — evidence partly present; gap listed.
- **No** — not met; gap listed.
- **Human** — requires a human/org action; not verifiable from code.

## Basics

| Criterion | Status | Evidence / gap |
| --- | --- | --- |
| Has a human-readable name | Met | README title "LastState Protocol"; repo `laststate/protocol`. |
| Has a brief description | Met | README + `SECURITY.md`; spec in `spec/`. |
| Has a homepage URL | Met | `https://github.com/laststate/protocol`. |
| Has a license | Met | `LICENSE` Apache-2.0; `SPDX-License-Identifier: Apache-2.0` headers. |
| License is OSI-approved | Met | Apache-2.0. |
| License(s) in a `LICENSE` file | Met | `LICENSE`. |
| Documentation is in English | Met | `spec/`, `README.md`. |
| Project has public version-controlled source | Met | GitHub public repo. |
| Source repository is tracked | Met | git; full history. |
| Issues tracked in a tracker | Met | GitHub Issues. |
| `CONTRIBUTING` exists | Met | `CONTRIBUTING.md`. |
| Build system | Met | Go modules; `go build ./...`. |
| Build from source | Met | `go test ./...`; CI `ci.yml`. |
| `CODEOWNERS` | Met | `.github/CODEOWNERS`. |

## Change control

| Criterion | Status | Evidence / gap |
| --- | --- | --- |
| Public version-controlled repo | Met | GitHub. |
| Unique version numbers | Met | `VERSION`; semver tags `v*`. |
| Changelog | Met | `CHANGELOG.md`. |
| Changes via pull requests | Human | Branch protection is org-gated; not verifiable locally. |
| Code review before merging | Human | `CODEOWNERS` + PR template; requires branch protection. See human list. |
| Review requirement not satisfied by author | Human | Requires branch protection `require_code_owner_reviews`. |
| Signed tags / signed releases | Partial | Scaffolding in `SIGNING.md` + `release.yml` `provenance` + `sign`. No signed tag produced locally. |
| Branch protection | Human | Org-gated; not set locally. |
| `security.txt` | Partial | `.well-known/security.txt` committed; not served unless web site. |

## Reporting

| Criterion | Status | Evidence / gap |
| --- | --- | --- |
| Bug tracker | Met | GitHub Issues. |
| Security vulnerability reporting | Met | `SECURITY.md` + GitHub private vulnerability reporting. |
| `security@` contact / MX | Human | Requires org domain + MX + human responder. Not fabricated. See `SECURITY.md`. |
| Process for reporting | Met | `SECURITY.md`. |
| Disclosure policy | Met | `SECURITY.md`. |
| CVE IDs for known vulns | Partial | `Vulnerabilities` check resolves; no local claim. |

## Quality

| Criterion | Status | Evidence / gap |
| --- | --- | --- |
| Test suite | Met | `go test ./...`; `conformance/runner/run.py`; CI. |
| Tests run on new commits | Met | `ci.yml`. |
| Test coverage | Partial | Not measured; no gate lowered. Coverage not fabricated. |
| Warnings | Met | `go vet ./...`; `gofmt` check in CI. |
| No known critical bugs | Met | `govulncheck` clean; `Vulnerabilities` = 10. |
| Static analysis | Met | CodeQL SAST pinned; `govulncheck`. |
| `govulncheck` | Met | `govulncheck ./...` clean. |

## Security

| Criterion | Status | Evidence / gap |
| --- | --- | --- |
| `SECURITY.md` | Met | `SECURITY.md`. |
| `security.txt` | Partial | `.well-known/security.txt`. |
| Secure development knowledge | Met | `SECURITY.md` crypto design + provisioning. |
| `fuzzing` | Met | `FuzzValidate`, `FuzzParseTLVs`; `.clusterfuzzlite`. |
| `least privilege` | Met | `permissions: contents: read` + per-job; pinned SHA. |
| No `pull_request_target` + untrusted checkout | Met | Not used; `persist-credentials: false`. |
| No secrets on PR runs | Met | `consumer-vectors` uses no secrets on PR; `scanner` not run with secrets on `pull_request`. |
| No hardcoded secrets | Met | `trufflehog` 0 findings; `.gitignore` `.env`/`.pem`/`.key`. |
| `secret scanning` | Human | Org secret-scanning toggle + push protection. See human list. |
| Dependency update tool | Met | `.github/dependabot.yml` gomod + github-actions. |
| Known vulnerabilities resolved | Met | `go get -u ./...`, `go mod tidy`, `govulncheck` clean. |
| `slsa` provenance | Partial | `slsa-github-generator` pinned; not verified remote. |
| SBOM | Met | `sbom.cdx.json`, `sbom.spdx.json` generated; release scaffolding. |

## Analysis

| Criterion | Status | Evidence / gap |
| --- | --- | --- |
| `CodeQL` | Met | `.github/workflows/codeql.yml` pinned. |
| `Scorecard` | Met | `.github/workflows/scorecard.yml` pinned. |
| `ClusterFuzzLite` | Met | `.clusterfuzzlite`. |
| `gofmt` | Met | `gofmt` clean. |
| `go vet` | Met | `go vet ./...`. |

## Human / organization-gated items (not verifiable locally; not fabricated)

- Log in to <https://www.bestpractices.dev> and **submit** answers; **do not claim badge**.
- Branch protection / rulesets on `main`: required status checks, required reviews,
  dismiss stale reviews, no force-push, no deletion, require signed commits.
- `require_code_owner_reviews`, `require_last_push_approval`, `require_linear_history`.
- Org secret scanning + push protection toggle; `secret-scanning` + `dependabot` enabled.
- 2FA for org members; `read`-only org settings; not org admin here.
- `CODEOWNERS` owners have review rights; `@TheusHen` mapping.
- `security@<domain>` mailbox + valid **MX** + human responder. No domain/email known.
- Publish `security.txt` on a served web site.
- Signed tag ruleset; `gitsign`/GPG key provisioning; no key committed.
- `scorecard-action` `publish_results: true` on a pushed `main`; `id-token: write`.
- SLSA `provenance` + `sign` remote run; no local SLSA level claimed.
- Packaging `implementations/go/vX.Y.Z` submodule tag + verified `go get`.
- `Code-Review`, `Branch-Protection`, `Maintained`, `Contributors`,
  `Signed-Releases`, `Packaging`, `CII-Best-Practices` Scorecard checks require remote.
