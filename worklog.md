2026-07-07

- Started Phase 1 of issue #10 on `alert-proxy_v2`.
- Goal: integration abstraction, SigNoz compatibility integration, generic JSON webhook normalization, validation, examples, tests, push after phase completion.
- ACP Codex session queued as `simple-alert phase1 acp codex`; local implementation proceeding in repo as source of truth.
- ACP Codex failed without usable output; continued local implementation.
- Added `src/integration.rs`, generic integration config, canonical-event routing, generic webhook handler, example fixture/config, docs, and tests.
- Completed Phase 1 locally, committed `46dc513`, pushed, and checked Phase 1 boxes in issue #10.
- Started Phase 2: SQLite event/delivery records, background retry worker, redacted delivery errors, persistence-before-delivery tests, retry/dead-letter tests.
- Completed Phase 2 locally, committed `1b82cc1`, pushed, and checked Phase 2 boxes in issue #10.
- Started Phase 3: alert group records keyed by fingerprint, lifecycle/audit state, read APIs, action APIs, and tests.
- Completed Phase 3 locally, committed `0375174`, pushed, and checked Phase 3 boxes in issue #10.
- Started Phase 4: static operator UI at `/` and `/ui`, API-backed group table/detail panel, lifecycle/replay controls, route smoke test.
- Completed Phase 4 locally, committed `bef78fd`, pushed, and checked Phase 4 boxes in issue #10.
- Started Phase 5: generic webhook, Slack, Mattermost, and Discord receiver configs/adapters plus source preset validation.
- Completed Phase 5 locally, committed `e5769ed`, pushed, and checked Phase 5 boxes in issue #10.
- Started Phase 6: escalation policy config, route policy selection, persisted escalation tasks, and cancellation on ack/resolve.
- Completed Phase 6 locally, committed `a6589bf`, pushed, and checked Phase 6 boxes in issue #10.
- Started Phase 7: optional intelligence config disabled by default, advisory enrichment records/API, and UI advisory section.
- Started E2E core alert proxy test work on `alert-proxy_v2`: synthetic webhook generator, mock receivers, severity routing, canonical output checks, and alert-group dedupe assertions.
- Completed E2E test locally; `cargo fmt --check`, `cargo test`, and `git diff --check` pass with 44 tests.
- Fixed PR #12 Rust CI Clippy failures on `alert-proxy_v2`: removed a single-binding match in the generic webhook handler and cloned mock receiver payloads before later awaits in the E2E test. Verified `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and `cargo test` locally.

2026-07-10

- Started security workflow hardening on `security/sbom-scorecard`.
- Added SBOM support with Syft: standalone source SBOM workflow and release-time source/container SPDX JSON + CycloneDX JSON assets with checksums.
- Added OpenSSF Scorecard workflow with SARIF upload and public score publishing.
- Verified workflow syntax with `actionlint`, checked whitespace with `git diff --check`, and smoke-tested Syft source SBOM generation locally.
- Started release `v0.0.7`: bumped Cargo/README version references so the next release includes the SBOM and OpenSSF Scorecard workflow work from PR #23.
- Fixed repeated container SQLite startup failure for configs using relative `storage.path`: set the image working directory to `/var/lib/simple-alert-proxy/data`, pre-create it in the image, and add storage-open context for clearer container guidance.
- Updated `examples/config.yaml` to use the container-safe SQLite path directly so copied configs no longer need a manual storage path edit.
- Fixed `management.allow_unauthenticated: true` so it overrides the `server.auth` management fallback for `/debug/webhook` and other management endpoints.
- Started issue #30 implementation on `feat/user-management-rbac`: local users with Argon2id password hashes, SQLite-backed sessions, CSRF-protected cookie auth, bootstrap admin from `SIMPLE_ALERT_PROXY_BOOTSTRAP_ADMIN_PASSWORD`, admin user/team APIs, basic global RBAC, actor-aware lifecycle audit, WebUI login/admin panels, and docs/Quadlet env updates.
- Addressed Copilot review on PR #31: `POST /auth/logout` now requires CSRF for valid session-cookie logout requests, and login rate limiting preserves username case to match case-sensitive user lookup semantics.
- Started release `v0.0.9`: bumped Cargo/README version references after PR #31 local user management and PR #32 alert reactivation lifecycle fixes landed on `main`. Verified `cargo fmt --check`, `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, and `git diff --check`.

2026-07-17

- Started README/current-branch cleanup: fast-forwarded local `main` to `origin/main`, reviewed current README/config/source state, and expanded README input setup docs so generic JSON integrations and supported presets are covered alongside SigNoz.
- Rebased local `devel` onto current `main` by dropping the old devel-only patch range after audit showed the relevant behavior was already present or superseded on `main`; kept the README/current-state documentation update on rebased `devel`.
- Started issue #41 implementation on `feat/unify-signoz-integration`: adding built-in configured SigNoz/Alertmanager integration support while keeping `/webhooks/signoz` compatibility and grouped Google Chat delivery.

2026-07-18

- Implemented issue #43 on `issue-43-nightly-builds`: added scheduled/manual nightly Rust verification and container image build/publish workflow, documented nightly GHCR tags and retention behavior, and verified with `actionlint`, `cargo fmt --check`, `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, and `git diff --check`.

2026-07-22

- Continued interrupted issue #45 implementation: configurable SQLite alert retention defaulting to 90 days, startup/daily pruning, dependency cleanup, docs/config examples, and tests.
- Started release `v0.0.10`: bumped Cargo/README version references after PR #46 configurable retention landed on `main`.

2026-07-23

- Started issue #56 on `fix/issue-56`: redact `raw_payload` values returned by the alert-events management API while preserving stored raw payloads, plus focused API regression coverage.

2026-07-31

- Implemented OnCall core follow-up items 1 and 2 on `feat/team-ownership-scope`: cleaned the local `origin/main` tag ambiguity, fast-forwarded local `main` to `refs/remotes/origin/main`, diagnosed/fixed the Scorecard publish failure, added route/receiver team ownership, persisted alert group ownership, enforced scoped read/lifecycle permissions, added a `scoped` global role for membership-only users, updated UI/docs/examples, and verified with fmt, tests, clippy, and diff checks.

2026-08-01

- Daniel said to proceed after #62 was blocked by required review rather than mergeable state. Started the #3 on-call schedule slice stacked on `feat/team-ownership-scope`: static YAML on-call schedule config, escalation steps that can target a schedule instead of a direct receiver, validation/tests, and docs/examples.

2026-08-02

- Closed issue #30 after PRs #31 and #62 completed the user/team/RBAC ownership scope. Started #4 on `feat/escalation-chain-actions`: escalation worker execution for ordered steps, richer step targets, next-step scheduling, and chain regression coverage.
- Started release `v0.0.11`: bumped Cargo/README version references after PR #63 static on-call schedules and PR #64 escalation-chain execution landed on `main`.

2026-08-11

- Started issue #70 on `feat/grafana-integration`: first-class Grafana built-in webhook parser, per-instance canonical events, fixture/tests, and docs/examples.
- Addressed PR #73 lifecycle review findings: canonicalized Grafana `state` fallbacks, made instance status authoritative, and derived fallback fingerprints only from stable group/instance identity fields rather than status or array position. Verified with fmt, 106 tests, Clippy, and diff checks.
- Started issue #71 on `feat/matrix-receiver`: native Matrix receiver config and delivery through the Matrix Client-Server API, with env-token support, Matrix transaction IDs, mock-server tests, and docs/examples.
- Reviewed PR #72 with `openai/gpt-5.6-sol`: fixed Matrix replay transaction-ID reuse, tightened homeserver/room validation, prevented unsafe HTML link schemes, and verified with fmt, 109 tests, Clippy, and diff checks.
- Merged current `main` into `feat/grafana-integration` to resolve PR #73 conflicts after Matrix support landed, preserving both feature worklogs and verifying the combined receiver/integration code.
- Started issue #76 on `fix/issue-76-grafana-group-namespace`: adding explicit canonical group namespaces, Grafana integration/org isolation, and a safe SQLite uniqueness migration.
- Completed issue #76 implementation: canonical events and SQLite records now carry `group_namespace`; Grafana uses configured integration plus `orgId` while preserving raw fingerprints/group keys; receiver identity remains routing metadata; the migration preserves group IDs and dependent records while replacing global fingerprint uniqueness; regressions cover integration/org lifecycle, ownership/action isolation, scoped reads, escalation cancellation, and legacy database migration. Verified with formatting, 129 tests, Clippy with warnings denied, and diff checks.
- Started release `v0.0.12` from `main` at `b92d2a0`: bumped Cargo package metadata, lockfile, and the README container pull example after confirming post-merge `main` CI passed.
- Started issue #74 on `fix/issue-74-grafana-payload-isolation`: scope each canonical Grafana event's raw payload to its own alert instance while preserving group/common and unknown top-level context, with parser and end-to-end receiver/storage regressions.

2026-09-13

- Started generic outbound notification batching on `feat/generic-notification-batching`: canonical source group hints and instances, route-level normalized `group_by`, durable SQLite batches with recovery/bounds/retries, receiver-wide batch delivery, and migration of the SigNoZ/Google Chat special path.
- Completed issue #94 implementation locally: replaced the SigNoZ-only in-memory aggregator with generic durable notification batches, added source hints for SigNoZ/Grafana/generic JSON, route selector overrides and isolation, SQLite persistence/recovery/bounds/fan-out state, every receiver payload family, legacy config aliases, docs, and regression coverage.
- Audited limit-triggered flush bookkeeping and fixed every member delivery record to track the batch's accelerated due time. Verified formatting, Clippy with warnings denied, 147 tests, diff checks, and a clean release container build on the approved remote worker.
- Fixed PR #88 for Argon2 0.6: migrated password hashing to the new random-salt API, removed the obsolete direct `rand_core` dependency, and added new-hash and existing-PHC compatibility tests using generated and byte-vector fixtures that do not trip credential scanning. Verified formatting, 149 tests, Clippy with warnings denied, the locked dependency audit, diff checks, and a clean release container build.
- Started issue #93 on `feat/issue-93-notification-templates`: constrained MiniJinja notification contexts and rendering, receiver title/body and guarded JSON payload templates, startup validation, permanent template failures, documentation, and cross-receiver coverage.
- Completed issue #93 implementation locally: MiniJinja 2.24 compiles receiver templates once with strict undefined values, fuel/recursion/source/output bounds, an allow-listed normalized event/batch context, standard title/body rendering and guarded JSON payload rendering for every receiver, immediate permanent dead-letter classification, replay support, docs/examples, and end-to-end receiver coverage. Verified 163 tests, formatting, Clippy, dependency audit, diff checks, and a release container build on the approved remote worker.

2026-09-25

- Started issue #107 on `feat/issue-107-cloudevents`: CloudEvents 1.0 structured and binary JSON input, declarative alert mapping, context-aware routing, distinct occurrence identity, HTTP error classification, tests, and operator documentation.
- Completed issue #107 locally: added SDK-backed CloudEvents 1.0 decoding for structured and binary JSON modes, a shared declarative mapping model, canonical envelope preservation, source-plus-ID occurrence identity, mapping/routing access to context and extensions, 400/415 error classification, lifecycle/auth regressions, example payload/config, and operator docs. Verified formatting, 170 tests, Clippy with warnings denied, diff checks, a remote release container build, and container health. The dependency audit still reports the pre-existing `rustls` 0.23.43 advisory tracked by Dependabot PR #105.
- Started issue #109 on `feat/issue-109-outbound-cloudevents`: a distinct outbound CloudEvents webhook receiver with structured/binary JSON modes, normalized safe data contracts, stable retry/recovery IDs, replay-specific IDs, durable batch delivery, templates, tests, and operator documentation.
- Completed issue #109 locally: added SDK-encoded CloudEvents 1.0 structured and binary outbound delivery, startup-validated receiver config, raw-free single/batch data schemas, lifecycle subjects, stable delivery IDs across retry/recovery with replay renewal, data-only templates, full payload limits, docs/examples, and end-to-end transport/batch regressions. Verified formatting, 182 tests, Clippy with warnings denied, diff checks, and a release container build plus health smoke on the approved worker. The dependency audit still reports the pre-existing `rustls` 0.23.43 advisory; approved Dependabot PR #105 upgrades it to 0.23.45 and is green.

2026-09-26

- Started issue #111 on `feat/issue-111-system-e2e`: production-binary and container black-box coverage, startup/restart/TLS/shutdown behavior, failure artifacts, and separate CI gates.
- Initial process-boundary inspection found that unbatched queued/in-progress deliveries were not resumed on startup, TLS did not participate in graceful shutdown, and the process only listened for Ctrl-C rather than SIGTERM; recovery and shutdown fixes are in progress alongside regression coverage.
- Completed the issue #111 implementation locally: added reusable real-process/mock-receiver infrastructure, six release-binary journeys, a production-like Podman journey, restart recovery for batched and unbatched deliveries, transient/permanent response classification, SIGTERM/TLS graceful shutdown, verified ephemeral-CA HTTPS, Docker-format Podman builds that retain image health checks, redacted diagnostics, separate `system-e2e`/`container-e2e` CI jobs, and contributor docs. Verified 173 Rust tests, formatting, Clippy, six local binary system tests, diff checks, and the full non-root container journey on the approved Hetzner worker; `actionlint` was unavailable locally and remotely.
- Reconciled PR #110 with merged PR #112, preserving stable CloudEvents IDs across initial delivery and restart recovery while retaining replay-specific IDs through the shared recovered-delivery worker path. Added a CloudEvents restart-recovery regression and verified formatting, 186 Rust tests, Clippy with warnings denied, diff checks, a release build, and all six local binary system tests.
- Started a current-state documentation audit on `docs/refresh-current-project-state`: reviewing README, behavioral spec, compatibility matrix, PRD/OpenSpec, examples, contributor guidance, and Quadlet deployment against the merged code and test suites.
- Updated current docs for management sessions/RBAC/CSRF, process/container E2E coverage, CloudEvents and Matrix support, restart-safe delivery, conditional escalation stops, advisory-only intelligence scaffolding, container-oriented SQLite paths, and completed roadmap phases. Corrected the local quick start and Secure-cookie example, and forwarded the Quadlet environment file into the container so documented bootstrap-admin creation works.
- Verified the refreshed docs/config with formatting, all 186 Rust tests, Clippy with warnings denied, diff checks, and a dry-run of Podman's Quadlet generator on the approved worker.
- Started release `v0.0.13` from current `main` after merging the approved Rustls 0.23.45 security update: bumped Cargo package metadata, lockfile, and the README GHCR pull example.
- Verified the `v0.0.13` release candidate with formatting, 186 Rust tests, Clippy with warnings denied, a clean RustSec audit, a locked release build, all six production-binary E2E journeys, and diff checks.

2026-10-12

- Started issue #121 on `feat/issue-121-n8n-integration`: first-class n8n single/batch intake, authenticated n8n webhook delivery with stable idempotency keys, importable workflows, fixtures, docs, and regression coverage.
- Completed issue #121 locally: added the built-in n8n intake contract, environment-backed Header Auth for `n8n_webhook`, versioned raw-free single/batch payloads, retry/recovery-stable and replay-renewed idempotency keys, workflow exports, fixtures, docs, and unit/binary/container coverage. Verified formatting, 196 Rust tests, Clippy with warnings denied, diff checks, a locked release build, all seven production-binary journeys, and the full non-root Podman container journey on the approved worker.
- Started issue #122 on `feat/issue-122-gvmd-webhook`: adding a first-class gvmd Generic Webhook v1 intake profile, upstream-aligned fixtures/schema, deterministic canonical mappings, and intake-through-loopback compatibility coverage.
- Completed issue #122 locally: added strict gvmd Generic Webhook v1 task/new-SecInfo/updated-SecInfo/test parsing, point-in-time canonical mappings, test/live and event-kind-isolated identity/group hints, safe Greenbone metadata, pinned upstream fixtures/docs, actionable media/schema errors, and unit/process/container regressions. Hardened generated test certificates for current OpenSSL verification. Verified formatting, 203 Rust tests, Clippy with warnings denied, diff checks, a locked release build, all eight production-binary journeys, and the full non-root Podman container journey on the approved worker.

2026-11-29

- Reviewed all 13 open Dependabot PRs. Fixed the MiniJinja 3 render-context migration, repaired the split CodeQL action update by pinning init/analyze together, grouped future CodeQL Dependabot updates, and stacked the MiniJinja fix branch on the CodeQL repair branch for combined verification.
- Started converting all 12 remaining open PRs into one linear dependency stack, preserving the CodeQL repair below the MiniJinja migration and layering each remaining dependency update above the prior reviewed head.
- Started issue #167 on `chore/167-cargo-vet`: bootstrapping a committed cargo-vet policy for the locked Rust graph, adding a pinned CI gate, and documenting dependency-vetting maintenance.
- Completed issue #167 locally: imported audits from Mozilla, Google, the Bytecode Alliance, and ISRG; recorded exact-version bootstrap exemptions for the remaining graph; added a checksummed cargo-vet 0.10.3 CI gate; and documented maintenance. Verified the locked vet policy, the release-binary checksum/install path, workflow syntax, formatting, 203 Rust tests, Clippy with warnings denied, and diff checks.
