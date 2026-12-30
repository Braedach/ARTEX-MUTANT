# Changelog

This document records the changes **this repository, `Braedach/ARTEX-MUTANT`, adds on top of its base**
(`Braedach/ARTEX`, itself a fork of `jiwoochris/artex-global`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). See [Origin and attribution](README.md#origin-and-attribution)
for the full fork lineage.

Everything from **"Inherited pre-fork history"** down predates the `ARTEX-MUTANT` split (1 Nov 2026) and
describes work done in the upstream/base repositories, not this one — kept for reference, not maintained
going forward. In particular, the localization entries there (Spanish, Japanese, and everything under
"Localization (i18n)") no longer apply: this repository is deliberately **English-only** (see
[MAINTAINING.md](MAINTAINING.md)) and that work was reverted here. The upstream project's own per-version
release history (0.3.x and earlier) and contributor list are preserved verbatim in Chinese in
`CHANGELOG.zh.md`, kept unchanged so it stays easy to compare against upstream.

## [Unreleased]

### Publishing

- **`deploy/publish.sh` 1.2.0 never asks for a token and stores none.** It reads the build host's one token file, tries
  a failed sign-in 3 times, then stops with nothing built. It used to delete the token file when a sign-in was refused.
  Docker's sign-in is deleted on every exit, and other projects' untagged images are left alone.

### Multi-user accounts and roles (phase 2: API tokens)

- **API tokens** let a script or an assistant act as one account without its password. A token looks like
  `atk_` plus 40 random characters, is shown once at creation, and only its SHA-256 and a short public prefix
  are stored. It acts as its account, **capped at a role that is never admin**, expires (default 90 days,
  maximum 365) and can be revoked at any time. A token's effective role is the lower of the account's role and
  its cap, so demoting or disabling the account takes effect on the token at once.
- Tokens are accepted only in the `Authorization: Bearer` header (never as a cookie), cannot manage users or
  tokens, cannot change a password, and bad tokens are throttled per client. Use is recorded in the security
  log (`via token <prefix>`, never the token), and `last_used_at` is stamped.
- Admin-only management: `GET/POST /api/api-tokens`, `DELETE /api/api-tokens/{id}`, and an **API tokens** tab
  on the Users page.
- New table `api_tokens`.

### Multi-user accounts and roles (phase 1)

- **Per-user accounts with four cumulative roles: viewer, analyst, operator, admin.** Until now there was one
  shared admin password and every signed-in person could do everything, including running commands through the
  agents. Design: [docs/multiuser-design.md](docs/multiuser-design.md).
- **Deny-by-default permissions.** Every API route maps to a `resource:action` permission in one table
  (`server/rbac.go`); a route with no entry is refused, and a test fails the build if any registered route is
  missing from the table or the table lists a route that no longer exists. Role invariants are tested over the
  real route set (viewers never change anything, analysts only triage findings, operators never reach
  configuration, secrets, LLM keys, system or users).
- **Immediate effect.** Sessions carry a user id and a token version; disabling a user, changing a role or
  resetting a password ends the affected sessions at once. Browser sessions slide (12 hours idle, 7 days absolute).
- **Account management** (admin): create users, change roles, disable or enable, reset to a temporary password
  that must be changed at first sign-in, plus a security log of sign-ins, failures, denied requests, account
  changes and every state-changing request with the acting user. The last enabled admin cannot be removed or
  demoted, and nobody can change their own role.
- **Upgrade is automatic.** The existing admin password becomes the first admin account (username `ARTEX`);
  everyone signs in once more. The old password row is left in place, so rolling back to the previous image
  still works. `ARTEX_ADMIN_PASSWORD` (and the new optional `ARTEX_ADMIN_USERNAME`) still bootstrap a fresh install.
- **Web UI:** username field on the sign-in page, role-aware navigation, a Users page (accounts and security
  log), a forced password-change screen, and a dashboard that tolerates sections a role cannot read.
- **`reset-password.sh`** now resets a named account (`--login <name>`, default `ARTEX`), unlocks it and ends its
  sessions.
- Passwords set through the new paths must be at least 12 characters. Failed sign-ins lock an account for 15
  minutes after 10 failures, on top of the existing per-client throttle.
- New tables: `users`, `security_log`; new column `tasks.created_by`.

### Token efficiency (cost)

- **Prompt caching was never switched on, and is now on by default for every provider.** Every agent call
  re-sends the tool definitions and the system prompt (8k to 40k tokens), and for the Anthropic wire format
  the system prompt was only marked cacheable when a global MCP server existed (`deferredSystem` returned
  boundary 0 otherwise). On a stack with no MCP servers, no request ever carried a cache marker: a
  two-task, three-minute run on the production stack used 1,007,257 input tokens with 0 cached. The system
  prompt is now always cacheable, and a moving breakpoint on the last conversation block lets each turn read
  the previous turn's prefix from the cache. OpenAI-style providers cache a stable prefix automatically, so
  `prefix_stability_test.go` pins that the tool list and default prompts are byte-identical between calls.
  A gateway that speaks the Anthropic format but rejects `cache_control` gets one retry without markers and
  is not sent them again. Switch: Settings -> Cost controls, or `ARTEX_PROMPT_CACHE=off`. See
  `docs/token-efficiency.md` for the measurements and the design.
- **New per-task token budget.** A task that goes over it (cost-weighted: uncached input 1, cache read 0.1,
  cache write 1.25, output 5) is paused with a line in the server log until you raise the budget and resume.
  Default 25 million units, 0 = unlimited. Settings -> Cost controls.
- **The dashboard token view defaults to the ledger ("New")**, which meters every call. The old default
  under-counted (547.8k against 1,007k for the same run).

### Security hardening

- **Dependency alert cleared (`minimatch`, moderate denial of service)**: the vulnerable copy came in through the
  `shadcn` build tool (`shadcn` -> `ts-morph` 26 -> `@ts-morph/common` -> `minimatch` 10). `shadcn` has not moved off
  `ts-morph` 26 yet, so `web/package.json` now overrides it to `ts-morph` ^28, whose `@ts-morph/common` uses the
  fixed `minimatch` 11. Build-time tooling only (nothing in the shipped app uses it); `npm audit` reports none.
  Verified with a full `npm ci`, the static build, `vitest`, `biome`, `tsc`, and the `shadcn` CLI itself.
- **The login token is no longer readable by page script** (code-scanning `js/clear-text-storage-of-sensitive-data`,
  and the accepted risk recorded in the maintainer's security review). The JWT used to sit in `localStorage` and in a
  cookie written by JavaScript, so any script on the page (an XSS, a malicious dependency) could steal an admin
  session. The server now sets it as an `HttpOnly`, `SameSite=Strict` cookie (`Secure` whenever the request arrived
  over HTTPS or through a proxy that says so); the web UI stores and sends nothing and asks `GET /api/auth/session`
  whether it is signed in. New `POST /api/auth/logout` clears the cookie (only the server can, since it is
  `HttpOnly`). Because the cookie is now the browser's credential, state-changing requests that rely on it are
  refused unless same-origin (`Sec-Fetch-Site`, with `Origin` as fallback; an explicitly trusted CORS origin is
  allowed), which also closes the same-site/sibling-port CSRF case `SameSite` alone does not cover. Credentialed
  CORS is granted only to explicitly listed origins, never through `*`. Existing browsers are migrated: the old
  `localStorage` token and script-written cookie are removed once, which signs those sessions out a single time.
  **Breaking for scripts:** a `?token=` query parameter is no longer accepted anywhere, including event streams
  (it leaked through logs, proxies and Referer); send `Authorization: Bearer <token>`, which still works, or the
  cookie. Login, init and change-password responses still include the token for such clients. Tested with new Go
  tests against a real database (cookie flags, Secure behind a proxy, no cookie on failed login, URL token refused,
  session and logout endpoints, password change re-issuing the cookie and revoking old sessions, a CSRF matrix,
  CORS credentials), new web tests, and an end-to-end run of the real server and embedded UI in a browser,
  including a cross-site navigation and a same-site form POST attack.
- **A custom HTTP tool's own headers no longer follow a redirect to another host**: `net/http` strips only
  `Authorization` and `Cookie` across hosts and copies every other header, so an API key in a custom header would be
  handed to wherever the server redirected. The tool's configured headers are now dropped when a redirect leaves the
  original host (same-host redirects keep them). Notification channels already refused cross-host redirects. Idea
  taken from the redirect rule in `wufufu770/reArtex`'s `netguard`; implemented fresh here with tests.
- **Host deletion can no longer move the traffic store's internal directories**: a recorded host is attacker-influenced,
  and host deletion moves the matching per-host directory aside. A host named `_blobs`, `_ca`, `_index` or
  `_delete_staging` mapped onto the proxy's own blob store, CA directory or index. Host directories now come from one
  checked helper (strictly inside the traffic directory, never a `_`-prefixed name), staging refuses any path outside
  it, and restoring checks both ends. Tests added. (Code-scanning `go/path-injection` alerts in `traffic`.)
- **A worker run that did nothing is no longer recorded as `done`**: a run that ends naturally with no tool call and no
  text (a thinking-only turn the existing empty-turn nudge could not rescue) was classified as a successful
  completion, so the planner treated the direction as covered and the task could stall with nothing found. It is now
  classified `exhausted`, like a turn-limit hit, so the planner re-approaches. Only the classification half of
  upstream `artex-global` #72 is taken: the re-prompt already exists here, so no agent prompt changes.
- **Stored credentials are bound to the address they were saved for**: the LLM connection test and the model-list
  endpoint fell back to a stored profile key (or the global key) against whatever base URL and proxy the request
  named, so anyone holding a session could send the stored key to a server they control. A stored key is now used
  only when the request's address and proxy match the stored ones; otherwise the key must be entered. The
  MCP legacy-SSE client also refuses a server-announced POST endpoint on a different origin, which would have
  carried the configured `Authorization` headers to a host the operator never set up. (Notification channels
  already had this protection.) Found while triaging code-scanning request-forgery alerts; same class as a
  critical fix in `BaaRai/ARTEX`, implemented fresh here with tests.
- **Path handling hardened at the point of use** (code-scanning `go/path-injection` and `go/zipslip` alerts): every
  skill-directory join now goes through `joinWithin`, an independent `filepath.IsLocal` / `Rel` containment check
  (rejecting `.`, `..` and absolute paths), on top of the existing name whitelists; skill-upload and task-archive
  extraction use it too. Found while triaging: a recorded traffic host of `.` or `..` mapped onto the traffic
  directory or its parent (`sanitize` only replaced separators), so a host-delete could target the wrong directory;
  those two names are now neutralised. Tests added for both.
- **Go dependency vulnerabilities fixed** (`govulncheck` now reports none): `klauspost/compress` v1.18.7 -> v1.20.2
  (GO-2026-6865, reachable from the self-update archive handling), `andybalholm/brotli` v1.2.1 -> v1.2.7
  (GO-2026-6888) and `golang.org/x/crypto` v0.58.0 -> v0.59.0 (GO-2026-5932), plus the `x/*` modules they pull in.
- **Platform secrets are off-limits to the agent's file tools** (new `pathguard` package): `Read`, `Write`, `Edit`,
  `MultiEdit`, `LS`, `Glob` and `Grep` can no longer reach the JWT signing key, the MITM CA directory, the container
  env file, `/run/secrets`, or `/proc/<pid>/{environ,cmdline,mem,maps,mounts}`. Symlinks (including a symlinked
  parent of a new file) and relative paths are resolved before the check, and `Grep` over a directory that
  contains a secret is refused. The list is compiled in and fed from the live key and data directories, never the
  database, so a settings write cannot disable it. `Bash` stays with the intercept rules and the judge. Design
  informed by the equivalent package in `wufufu770/reArtex`; implemented fresh here.
- **Custom-tool command templates are escaped for their own quoting context**: a `{name}` placeholder the template
  wraps in double quotes (`echo "{target}"`) previously received a single-quoted value, where the value's `"`,
  `$(...)` and backticks stayed live and could close the template's quote and run a second command. Placeholders are
  now rendered in a single pass and escaped for the context they sit in (bare, `"..."`, `'...'`), and a substituted
  value is never re-scanned, so it cannot inject another parameter. HTTP/JSON templates are unchanged. Identified
  upstream (`artex-global` #69, open); implemented fresh here, shell-only, with tests that run the result through
  a real shell.
- **Unreadable intercept rules now fail toward a human**, not toward allow: when the rule set cannot be loaded
  (for example a database hiccup), `Match` returns an `ask` decision instead of "no rule matched", which the guard
  previously turned into default-allow for the mandatory-floor tools. With the database still down the approval
  itself fails closed. This closes the failure mode the earlier load-failure logging (#5) only made visible.
  Independently identified upstream (`artex-global` #53); implemented fresh here with its own tests.

## [0.2.0] · 2026-11-03 · ARTEX-MUTANT hardening & cleanup release

The first versioned release cut from this repository as its own, no-longer-upstream-tracking home (see
[Origin and attribution](README.md#origin-and-attribution)) — everything below accumulated since the
1 Nov 2026 split, built and published as `ghcr.io/braedach/artex-mutant:v0.2.0`. Bumped to 0.2.0 rather
than a patch release: the audit chain, the mandatory intercept floor, and the path-guard are genuinely
new hardening surfaces, not incremental fixes to existing ones.

### Security hardening

Each fix below is a fresh implementation and its own tests against this source — none is a merge of
another fork's code, even where its published analysis identified the issue (see
[Origin and attribution](README.md#origin-and-attribution)).

- **LLM judge fails closed by default**, not open: a model error or unparseable reply now defaults to
  `deny` rather than `allow` once the fallback judge is enabled ([#1](https://github.com/Braedach/ARTEX-MUTANT/pull/1)).
- **One-shot secrets are scrubbed from the process environment** after startup reads them
  (`ARTEX_PG_DSN`, LLM API keys, `ARTEX_ADMIN_PASSWORD`, `ARTEX_SETUP_TOKEN`) — closes a path where a
  Bash tool call running as the server's own UID could read them back via `/proc/<pid>/environ`
  ([#1](https://github.com/Braedach/ARTEX-MUTANT/pull/1)).
- **JSON-escape intercept bypass closed**: a rule's pattern is now also matched against the input with
  `\uXXXX` escapes resolved, not only the raw bytes, so a JSON-escaped word can no longer sail past a
  literal-text rule ([#2](https://github.com/Braedach/ARTEX-MUTANT/pull/2)).
- **Workspace symlink escape closed**: paths are resolved through `filepath.EvalSymlinks` before being
  confined to the work-dir root ([#3](https://github.com/Braedach/ARTEX-MUTANT/pull/3)).
- **`steer_work` is bounded**: a maximum message length and queue depth stop an unbounded steer-message
  queue ([#4](https://github.com/Braedach/ARTEX-MUTANT/pull/4)).
- **Intercept rule/tool-enablement load failures are now logged**, rate-limited: previously a DB hiccup
  silently skipped intercept scrutiny for every tool call with no visible trace
  ([#5](https://github.com/Braedach/ARTEX-MUTANT/pull/5)).
- **`norma` SDK bumped v0.4.3 → v0.4.4** — fixes stream parsing dropping input usage and `thought_signature`,
  and four edge cases in long-task large output ([#7](https://github.com/Braedach/ARTEX-MUTANT/pull/7)).
- **Bounded ask-timeout + ask-fatigue guard**: a DB rule's `ask` decision with no configured timeout no
  longer waits indefinitely (closing an infinite-wait window for an unattended background task); and more
  than 5 identical `(agent, tool, input)` ask requests within 10 minutes now auto-deny without creating a
  new pending record or waking a human ([#8](https://github.com/Braedach/ARTEX-MUTANT/pull/8)).
- **Tamper-evident audit chain**, and the default-allow logging gap closed: every terminal intercept
  decision — including the majority case where no rule matched and the judge was off — is now appended to
  `audit_chain_log`, a hash-linked, append-only table (DB trigger rejects `UPDATE`/`DELETE`/`TRUNCATE`
  outright) separate from `intercept_pending` so routine task-archival deletion can never look like
  tampering. `GET /api/audit/verify` independently re-verifies the whole chain. See
  [Audit chain integrity](README.md#audit-chain-integrity) ([#9](https://github.com/Braedach/ARTEX-MUTANT/pull/9)).
- **Mandatory intercept floor**: the highest-risk tools (`Bash`, `Write`, `Edit`, `MultiEdit`, `WebFetch`,
  `web_search`, `shell_open`, `shell_send`) now always enter intercept scrutiny regardless of the
  `intercept_enabled_tools` setting — a settings write (via the API, or any other DB-write path) can no
  longer silently remove them from scrutiny ([#10](https://github.com/Braedach/ARTEX-MUTANT/pull/10)).
- **Path-guard**: intercept rule matching now also tries the input with relative path fragments (e.g.
  `../../etc/passwd`) resolved against the call's real working directory, so a rule written to catch an
  absolute path can no longer be defeated by writing it as a relative traversal instead
  ([#11](https://github.com/Braedach/ARTEX-MUTANT/pull/11)).
- **Dependency security bumps**: `github.com/klauspost/compress` v1.18.6 → v1.18.7 (high-severity
  integer-overflow/OOB-write fix), plus a non-breaking `npm audit fix` pass on `web/` that took it from 24
  vulnerabilities (2 critical, 13 high) down to 6, with zero critical/high remaining
  ([#15](https://github.com/Braedach/ARTEX-MUTANT/pull/15)); `ip-address` 10.2.0 → 10.7.5 in
  `skills/api-recon/scripts` ([#16](https://github.com/Braedach/ARTEX-MUTANT/pull/16)); `puppeteer-core`
  23.11.1 → 25.16.0 in the same package (9 high alerts, all transitive deps of it), verified compatible
  with a real launch smoke test against the script's exact options before forcing the major bump
  ([#19](https://github.com/Braedach/ARTEX-MUTANT/pull/19)). GitHub's Dependabot count across all three
  manifests (`web/`, `skills/api-recon/scripts/`, `go.mod`) went from 127 open alerts to 2 (both a
  `shadcn` CLI dependency whose only "fix" is a version downgrade — an npm registry name-reuse artifact,
  not forced).

### English-only identity

- **Converted the repository's own identity to English-only**: non-English docs/UI files removed,
  README rewritten as this repository's own (not a fork notice), sources acknowledged for license
  compliance, old screenshots removed pending fresh ones
  ([#6](https://github.com/Braedach/ARTEX-MUTANT/pull/6)).
- **Translated seeded database content and report templates the frontend cleanup missed**: all 20
  built-in tool-call intercept rules and all 4 built-in asset-blocking rules (previously Chinese
  name/message/note, inserted directly into the DB at first boot, with a one-time migration for databases
  that already seeded the old text); the Markdown report generators (exploration-graph report, findings
  summary/detail export, CSV header), previously entirely Korean; and `scripts/check-external-links.py`
  and its allowlist ([#14](https://github.com/Braedach/ARTEX-MUTANT/pull/14)).
- **Translated the built-in agents' own names and descriptions** (`goals`/`planner`/`mainagent`/
  `worker`/`auto`/`pentest` in `db.go`'s `builtinAgents`, including their prompt-variable catalog) —
  previously Chinese, visible throughout the UI (agent picker, chat header, System → Agents). This seed
  runs `ON CONFLICT DO UPDATE` on every startup, so no separate migration was needed. Also translated
  `server/conversations.go`'s HTTP-facing error/status text (request validation, the default
  conversation title, retest-outcome reasons) and its sibling retest reasons in `db/finding_retests.go`,
  found via a live screenshot that caught the leftover Chinese agent description and a Korean default
  conversation title ("새 대화") in the running app.
- **Translated the startup banner** ("AI 자율 침투 테스트 시스템" / "버전 ... 수신 대기 ...") — also found live,
  rebuilding the local dev image; this is exactly what `docker compose logs artex` shows an operator
  looking for the setup token ([#20](https://github.com/Braedach/ARTEX-MUTANT/pull/20)).
- **Added fresh English screenshots** (dashboard, chat, intercept rules), captured from this repository's
  own build, fulfilling the placeholder #6 left behind when the old multi-language screenshots were
  removed ([#21](https://github.com/Braedach/ARTEX-MUTANT/pull/21)).
- **The real remaining scope here is large**, not a handful of files: `db/company_scope.go`,
  `db/task_archives_restore.go`, `db/asset_intercept_match.go`, and — found while fixing the above —
  roughly 35 files across `server/` and `selfupdate/` each carrying their own
  `*_localized_test.go` pinning their HTTP-facing error text to Korean (a shared `assertKoreanError`
  helper). This is effectively the whole `server` package's user-facing message surface, not a loose
  end — worth planning as its own dedicated pass rather than folding further into ad hoc fixes.
  Deliberately **not** touched, both here and going forward: `agent/promptcatalog.go`'s DB-seeded agent
  reasoning prompts (see [Agent-prompt integrity](README.md#agent-prompt-integrity)), and
  `server/conversations.go`'s trigger-message-skeleton functions (`taskContextHeader`,
  `mergeTriggeredRuns`, `mergeAllRuns`) and `db/finding_retests.go`'s retest-instruction/tool-validation
  text (lines constructing or validating the agent's own conversational input) — both feed into agent
  input rather than an HTTP response, with `trigger_merge_test.go` explicitly pinning the former's
  current framing, so the same caution applies as to the protected prompts.

### Fixed

- **The LLM page's "Healthy" badge now reflects reality.** It's driven entirely by a circuit-breaker
  that previously only changed on a real production call failing — a profile saved with a bad or
  truncated API key kept showing "Healthy" even immediately after manually testing it and seeing the
  test fail, because "Test connection" never touched that circuit breaker at all. A test's outcome is
  now fed into the same registry production calls use (same hard-failure classification: 401/402/403/404
  trip the breaker immediately), so a failing test shows "Tripped" right away and a passing one clears a
  previously-tripped profile. Found live validating this release against a real target
  ([#22](https://github.com/Braedach/ARTEX-MUTANT/pull/22)).

### Infrastructure

- Split from `Braedach/ARTEX` into this repository (1 Nov 2026): no longer upstream-tracking, build/deploy
  repointed from `davros`/`claude`. `Braedach/ARTEX`'s inherited `release.yml` duplicate-release workflow
  disabled on this repository. `Braedach/ARTEX` itself was later deleted outright (same date) once the
  split was fully verified — see [Origin and attribution](README.md#origin-and-attribution).
- Repository housekeeping: 7 fully-merged branches removed after confirming each was contained in `main`'s
  history and had no open PR; 2 Dependabot PRs with internally desynced, broken lockfiles closed as
  superseded by [#15](https://github.com/Braedach/ARTEX-MUTANT/pull/15), which resolves the same target
  versions.

---

## Inherited pre-fork history

## [Unreleased] *(upstream, pre-fork — see note above)*

### Localization (i18n)

- **Added Spanish documentation.** Translated `README.es.md` from the English README into natural Spanish and added a Spanish link to the language navigation of all five READMEs (English, Korean, Chinese, Spanish, Japanese). Code, commands, payloads, URLs and identifiers are preserved; only descriptive text is translated.
- **Added Japanese (ja) across the whole localization stack.** Japanese joins the app's supported languages and can be selected in Settings. UI messages (`web/messages/ja.json`), the date locale (`ja-JP`), the agent output language, and the settings and server message catalogs (`config/msg_i18n.go`, `server/errmsg_catalog.go`) are translated into Japanese, while the agents' internal reasoning prompts stay in their original language as for every other locale. For docs, `README.ja.md` was added and the language navigation and supported-language notes across all five READMEs were updated to include Japanese.

### Fixed

- Distinguish task report loading failures from empty reports and offer a retry button. Late responses from a previous task cannot replace the current task report.

## [0.3.15-global.1] · 2026-10-14 · ARTEX-global transition release

The release that turns the Korean edition (`0.3.15-ko.1`) into ARTEX-global, a multilingual edition for defenders and researchers worldwide. Based on upstream ARTEX 0.3.15; no agent features were changed.

### Identity · multilingual (ARTEX-global rename)

- **Rebranded the ARTEX Korean edition as the ARTEX global edition.** The identity shifts from a region-specific edition to a multilingual edition that defenders and researchers worldwide can reach. No agent features were changed; only the multilingual layer and the docs were touched.
  - **Switched the default language from Korean to English.** User-facing output now defaults to English (bootstrap layer `config.DefaultLanguage`, web `DEFAULT_LOCALE`, `config.example.json`, and the `.env.example` comment); Korean, Chinese, and Spanish are selectable in Settings. The agent-package standalone fallback (`agent.defaultOutputLang`) and the Korean golden tests were left in place to avoid regressions.
  - **Reworded the identity strings to the global edition.** Replaced the "Korean edition" wording in the READMEs (Korean, English, Chinese), CONTRIBUTING, SECURITY, the maintainer runbook, and the issue/PR templates, and renamed the English README's "Why a Korean edition" section and its anchor (`#why-a-korean-edition` → `#why-a-global-edition`). The repository slug and image path are renamed to `artex-global` together in the 'Repository rename' section below in this release.

### English-first README and screenshots

- **Promoted the English README to the repository landing page.** The English document is now `README.md` (the first screen), the Korean body moved to `README.ko.md`, and the links/anchors from the root docs to the top-level README were rewired to English=`README.md`, Korean=`README.ko.md`. The README links inside the detections tree were left as-is.
- **Replaced the preview screenshots with English ones.** Recaptured the mock UI in the default English and placed them under `screenshots/en/` (dashboard, findings, chat); the old Korean captures (`screenshots/ko/`) were removed.
- **Made on-screen dates follow the app language.** Replaced 18 hard-coded `ko-KR` locales with `getDateLocale()` in `web/src/i18n/datetime.ts` (display language → BCP47), so dates render in English by default.
- **Translated the demo data to English.** Translated ~220 user-facing Korean strings in the mock data (`web/src/lib/mock/{data,handler}.ts`) to English, preserving commands, payloads, URLs, and identifiers verbatim.

### Repository rename (artex-ko → artex-global)

- **Renamed the repository to `artex-global`.** Changed the GitHub slug to `jiwoochris/artex-global` (old URLs kept via GitHub redirects) and the container image path to `ghcr.io/jiwoochris/artex-global`. Replaced 126 occurrences across 37 files in the repo — badges, clone URLs, `docker-compose.yml`, `release.yml`, `install.sh`, docs, edition labels, detection-rule authors, the MISP event name. The upstream Go module (`github.com/Autumn-27/artex`) and the historical version tag (`0.3.15-ko.1`) were left unchanged.

### Localization (i18n)

- **Show built-in agent names and descriptions per language.** The built-in agents (goal decomposition, planning, main, execution, Auto, penetration test, vulnerability retest) are DB seed data (`builtinAgents` in `db/db.go` and the retest agent in `server/finding_retests.go`), so their names, descriptions, and prompt-variable labels used to appear only in Chinese. They are now looked up by agent `key` in `web/messages/` and shown in the current language (falling back to the DB value). User-created agents keep showing their DB values. Applied to the agent list, the editor drawer, and the chat screen; approval/intercept records that come from a chat now show the agent name instead of its internal key (e.g. `pentest`).

### Upstream sync

- **Model judge (fallback approval) token usage is reported separately (upstream 0.3.15, #191).** This upstream change was missing from 0.3.15-ko.1. Judge calls are metered as `worker=judge`, served by the new `GET /api/intercept/judge/usage`. Under the model judge switch in "System → Command interception", a card shows cumulative calls, input, output and cache read/write plus a 30-day daily bar chart.

### Security

- **Closed the remaining gaps in the #22 auth hardening.** A failed password-hash read was still folded into "no password" in token verification and in startup first-run handling, caching an empty hash. Token verification now refuses on a failed read, and startup skips env-var initialisation and setup-token issuance. `ARTEX_ADMIN_PASSWORD` initialisation is also stored once via `InsertSettingIfAbsent` and checked against the 72-byte limit. The `/setup` screen shows a retry notice instead of the form when it cannot confirm the state (the UI part of upstream #197).

## [0.3.15-ko.1] · 2026-10-12 · First Korean-edition release

The first release of the Korean edition, based on upstream ARTEX 0.3.15.

### Distribution

- **The Korean-edition Docker image is now published.** Upstream's `autumn27/artex` image was taken down from Docker Hub, which broke the `docker compose up -d` quick start. Each release tag now pushes a multi-architecture (amd64/arm64) image to `ghcr.io/jiwoochris/artex-global`, and `docker-compose.yml` pulls that image.

### Security

- **Blocked remote takeover of the first-run admin account.** An instance without a password accepted `POST /api/auth/init` unauthenticated, so whoever reached the port first could set the admin password and obtain a JWT (privately reported by Dangel). Initialisation now requires the setup token (`setup_token`) printed only on the server console at startup, and wrong attempts are rate-limited. Added `ARTEX_SETUP_TOKEN` and `ARTEX_ADMIN_PASSWORD` for unattended deployments and a token field on the `/setup` screen.
- **Default bind address is now 127.0.0.1.** The `artex -addr` default moves from `:8787` to `127.0.0.1:8787`, and `docker-compose.yml` publishes 8787 as `${ARTEX_BIND:-127.0.0.1}`. Deployments reached from other machines must pass `-addr :8787` or set `ARTEX_BIND=0.0.0.0` in `.env`. Starting without a password on a non-loopback address logs a warning.
- **Changing the password invalidates every existing token.** The JWT signing key is derived from the password hash, so a change through the UI, `reset-password.sh`, or a direct DB edit ends earlier sessions. Users must log in once after upgrading. The change-password response carries a fresh token so the current browser session continues.
- **Replaced wildcard CORS with an allowlist.** Instead of `Access-Control-Allow-Origin: *`, headers are only sent for origins in `ARTEX_CORS_ORIGINS` (default: `next dev` at `http://localhost:5173`). Also added server-side minimum password length (8) and audit logs for failed initialisation/login attempts (with client address).
- **Ported the authentication hardening from upstream ARTEX 0.3.15.** Password-setting reads now fail closed with 503 instead of reporting `initialized:false` (`authStatus`, `authInit`, `authLogin`, change-password). First-time setup is atomic via `INSERT ... ON CONFLICT DO NOTHING` ([`db.InsertSettingIfAbsent`](db/settings.go)), so the primary-key constraint protects the existing value even when the read check is unreliable. Passwords over 72 bytes are rejected with 400 instead of 500, and a database connection-pool cap (32) reduces the path where a `too many clients` error can masquerade as a read failure. Ported to match upstream commit `a951e4a` (0.3.15); only the parts not already covered by PR #20 were added.

### Localization (i18n)

- **Added switching to English, Chinese and Spanish.** Korean remains the default. Picking a language under "Display language" in Settings switches the web UI (`web/messages/{ko,en,zh,es}.json`), agent-written reports, summaries and chat replies, and server error messages and status labels together. Operator console logs and the server default follow `ARTEX_LANG` (or `language` in the config file). The agent's behavioural-instruction body is still left in its original language.
- **Forced user-facing output into Korean.** The benchmarked agent's behavioral-instruction body (the "brain") is left in its original language to preserve performance, and a code-level fixed segment (`langDirective`) instructs the agent to write only the user-facing output (vulnerability reports, fact summaries, final summaries, chat replies) in Korean. Commands, payloads, code, and raw logs are kept in their original form.
- **Translated the web UI into Korean.** Introduced `next-intl` into the Next App Router and split the strings into `web/messages/ko.json` and `web/messages/zh.json`. The original Chinese is preserved in `zh.json` so that it can be compared against upstream updates. Screen strings for the dashboard, vulnerabilities, chat, notification delivery, interception, LLM settings, and more were translated into Korean.
- **Translated the server API's user-facing errors and responses into Korean.** HTTP error and response text that is returned to the browser was replaced with Korean. Text that feeds back into the agent brain as input, however, was kept in its original language to prevent benchmark drift, and the reasoning behind each such decision is recorded in the repository's working documents.
- **Reorganized the documentation in Korean.** Created a Korean `README.md`, kept an English `README.en.md` alongside it, and preserved the original Chinese as `README.zh.md`.

### Defense and detection resources

- **Added a defense and detection guide.** A Korean guide (`docs/defense-ko.md`) and an English version with the same content (`docs/defense-en.md`) that cover how an autonomous AI attack differs from a traditional scanner, the fingerprints (IoCs) a defender can observe, entry points and hardening, detection rules, and incident response.
- **Provides deployable detection rules.** The guide's fingerprints were turned into rules you can use directly. The host and log layer is covered by [Sigma](https://sigmahq.io) atomic and correlation rules ([`detections/sigma/`](detections/sigma/)), and the network layer by [Suricata](https://suricata.io) rules ([`detections/suricata/`](detections/suricata/)) that target the enrich prober and norma SDK WebFetch User-Agents.
- **Visualized ATT&CK coverage.** The techniques that the rules tag were organized into a MITRE ATT&CK Navigator layer ([`detections/attack/`](detections/attack/)).
- **Provides machine-readable indicators of compromise (IoCs) in standard formats.** The unique fingerprints that ARTEX emits were collected into a single CSV ([`detections/indicators/artex_indicators.csv`](detections/indicators/artex_indicators.csv)), along with a MISP event ([`detections/indicators/artex_indicators.misp.json`](detections/indicators/artex_indicators.misp.json)) carrying the same indicators that can be imported straight into a threat-intelligence platform. Indicators that a rule backs are marked with `to_ids`, while host-forensic ports are marked separately as triage clues.
- **Attached reproducible detection tests.** Eight test suites prove the rules by actually running them (Sigma structure and compilation checks, Sigma live event-matching, backend portability, SigmaHQ convention lint, Suricata load and firing, ATT&CK layer consistency, indicator-to-source matching, and MISP export ↔ CSV synchronization). A batch runner that runs them all at once and a pre-commit example were added and wired into the CI merge gate. Sigma live event-matching confirms that the rules not only compile but actually fire on malicious sample events and stay silent on benign ones, for both the atomic and the correlation rules.

### Repository hardening

- **Added security and misuse warnings and Korean legal notices.** The scope of use, notices under the Network Act and the Personal Information Protection Act, and a misuse-prohibition warning were added at the top of the README.
- **Replaced the screen preview with Korean UI screenshots.**
- **Set up a maintainer runbook and a contributing guide.** Added a runbook (`MAINTAINING.md`) for preventing upstream-sync and translation drift, and a detection-rule contribution contract (`CONTRIBUTING.md`). The runbook also documents the release pipeline's build assumptions and how to verify them locally without a tag.
- **Added push/PR merge-gate CI.** The upstream repository ran CI only on tag releases, but this fork runs — on every push and pull request — a Go build, static analysis (`go vet`), and unit tests ([`ci.yml`](.github/workflows/ci.yml)); a Korean UI static build ([`web.yml`](.github/workflows/web.yml)); and integrity checks for the documentation's repository-internal links and image references ([`docs.yml`](.github/workflows/docs.yml)), catching regressions introduced during localization before they merge. Integration tests that require a database are verified alongside a PostgreSQL service isolated per package. The documentation link check runs as a deterministic script ([`scripts/check-doc-links.py`](scripts/check-doc-links.py)) that does not depend on an external network, so the many relative links the multilingual documents point at one another — and the screen-preview images — cannot merge while broken. Documentation anchor (`#heading`) links are also checked against headings using the same slug rules as GitHub, catching table-of-contents and cross-reference links that silently break when heading text changes. The detection-rule suite is handled by the merge gate described in the "Defense and detection resources" section above.
- **Periodically checks external-link liveness.** External links the documents point at — the defense guide's incident-reporting channels and standards references — depend on remote server state and are flaky, so they are kept out of the merge gate; instead a non-blocking workflow ([`external-links`](.github/workflows/external-links.yml)) runs a browser-User-Agent, GET, redirect-following check ([`scripts/check-external-links.py`](scripts/check-external-links.py)) every Monday and on manual dispatch. A host that is alive but blocks the check method (bot protection, rate limiting) and upstream-inherited dead links we cannot fix (an allowlist) are not counted as failures, so it turns red only when an external link our documents curate newly breaks.
- **Established contribution and governance infrastructure.** Added bug, feature, and translation issue templates ([`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/)) and a pull-request template ([`PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md)), a security-vulnerability reporting policy (`SECURITY.md`), and a code of conduct (`CODE_OF_CONDUCT.md`), so that external contributors submit issues, PRs, and security reports in a consistent format.
- **Completed an English documentation layer for overseas contributors.** This repository is Korean-first, but English versions of the core documents are provided so that contributors, security researchers, and defenders who do not read Korean can reach the same information. In addition to the English `README.en.md` and the defense guide (`docs/defense-en.md`), there are English versions of the changelog (`CHANGELOG.md`), the security reporting policy (`SECURITY.md`), the code of conduct (`CODE_OF_CONDUCT.md`), the contributing guide (`CONTRIBUTING.md`), the maintainer runbook (`MAINTAINING.md`), the traffic-evidence design document (`docs/finding-traffic-evidence-en.md`), and the bug, feature, and translation issue templates. The Korean and English versions link to each other in their headers, so you can move to the other language from whichever one you arrive at. (The pull-request template is currently Korean-only.)

---

The upstream ARTEX project's per-version release history and contributor list can be viewed verbatim in `CHANGELOG.zh.md`.
