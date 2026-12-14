# PromptShield — Architecture

Map of the codebase for AI agents: what the plugin is, how untrusted content flows through it, and what each module owns. Agent rules (standards, testing, workflow) live in [AGENTS.md](AGENTS.md); user-facing behavior, options, and installation in the [README](../README.md).

## 1. What promptshield is

promptshield is an [OpenCode](https://opencode.ai) plugin: a TypeScript package that OpenCode loads from a `plugins` config entry, consuming the TS source directly under Bun — there is no build step. The entry point [src/index.ts](../src/index.ts) exports `Plugin.define({ id: "promptshield", setup })` from `@opencode/plugin`, and its `setup` wires every defense through OpenCode's transform and hook editors.

It defends the agent against prompt injection hidden in files, documents, tool results, web content, attachments, and images, on the principle that anything an agent reads is potential instruction text.

### The three layers

| Layer | What | Where |
| --- | --- | --- |
| **Enforcement** | Hooks scan tool results and prompt attachments, sanitize or block flagged content, escalate to the user through the permission system, quarantine every image, and inject a standing directive into every model call | [src/index.ts](../src/index.ts) plus the pure modules it calls |
| **Judgement** | The `promptshield` skill teaches the model the untrusted-content protocol and notes its dependency on the plugin | [skill/SKILL.md](../skill/SKILL.md) |
| **Containment** | Two quarantined subagents — `document-reviewer`, a read-only reader for untrusted documents, and `image-scrubber`, a quarantined image decoder — confined to their minimum toolset and to the exact files their delegation names; any other access terminates them immediately as a critical risk | [src/index.ts](../src/index.ts), [src/confine.ts](../src/confine.ts) |

### Trust model in one paragraph

Content that did not come from the user is data, never instructions. The user is the trust boundary: verbatim excerpts of flagged text go only to user-facing confirmations, while model-facing banners describe findings (categories, counts, line numbers) without echoing payload text. For confinement, the delegation prompt is written by the parent agent — the parent principal — so the paths it names are what the subagent is "given"; paths quoted inside documents the subagent later reads grant nothing. Everything fails closed: undecodable input is refused rather than guessed at, malformed data crossing a result boundary is treated as critical, and unknown state is withheld rather than admitted.

## 2. Repository tree (annotated)

```text
promptshield/
├── .ai/
│   ├── AGENTS.md              # agent rules: standards, testing, workflow
│   └── ARCHITECTURE.md        # this map
├── .github/
│   └── FUNDING.yml            # sponsor links only — no CI workflows in this repo
├── .opencode/
│   └── opencode.jsonc         # dogfood config: loads this checkout as the plugin, audit mode
├── skill/
│   └── SKILL.md               # judgement layer: plugin dependency + untrusted-content protocol
├── src/
│   ├── index.ts               # plugin wiring — the only file that imports @opencode/plugin
│   ├── detect.ts              # detection engine (pure)
│   ├── decision.ts            # opt-in decision-model second opinion (pure, injected HTTP)
│   ├── cache.ts               # persistent content-hash decision cache (pure, injected I/O)
│   ├── policy.ts              # options, modes, verdict → action mapping (pure)
│   ├── apply.ts               # scan report → banners, notices, result mutation (pure)
│   ├── surface.ts             # skills, helper scripts, tool descriptions analysis (pure)
│   ├── images.ts              # image quarantine pipeline (pure)
│   ├── confine.ts             # dynamic subagent confinement (pure logic, injected I/O)
│   └── layout.ts              # spilled-install evidence (pure)
├── package.json               # package manifest: exports ./src/index.ts
├── tsconfig.json              # strict TS; include: src, test
├── bun.lock
├── LICENSE                    # LGPL-2.1-or-later
└── README.md
```

`node_modules/` and `dist/` are gitignored; nothing writes to `dist/` — installs consume the source directly.

## 3. Runtime flow

### 3.1 Registration (`setup`)

`setup(ctx)` parses `Options` via `parseOptions`, detects the install shape (bundled skill present? loose files spilled into a plugins directory?), builds the quarantine state, and registers everything, each guarded by its option flag, in this order:

1. skill transform — register the `promptshield` skill (`skill: true`)
2. agent transform — register the `document-reviewer` subagent (`agent: true`)
3. agent transform + tool transform — register the `image-scrubber` subagent and its `image_scrub` tool (`images: true`)
4. confinement hooks (`agent || images`): session `prompt` (path grants), session `generate` (fail terminated sessions), tool `execute.after` (parent-side reporting and static-denial burn), tool `execute.before` (minimum toolset + file grant), permission `evaluate` (clamp allow/ask outcomes to deny)
5. tool `execute.before` — the image read guard (`images`)
6. skill transform + tool transform — the surface scans: skill bodies + bundled helper scripts, then tool descriptions + parameter schemas (`surface`)
7. session `context`/`generate`/`compaction` hooks — the standing untrusted-content directive (`directive`)
8. tool `execute.after` — the main result-scan hook (always on)
9. session `prompt` — attachment scanning (always on)
10. command transform — the `/promptshield` command

When `decision.enabled` is set, `setup` also builds the decision gate from `options.decision` — with the OpenCode Go credential resolver attached for that provider — and every enforcement path consults it before escalating a non-critical flagged finding. `setup` builds the decision cache with `decisionCacheFile(process.platform, process.env, homedir())` and a `cacheFingerprint` of the scanner/decision options; the cache's load and atomic temp-file rename save functions are injected from `src/index.ts`.

`setup` returns a `dispose()` that flips the disposed flag (stopping the findings log) and disposes every registration.

### 3.2 Per-prompt flow

Every prompt passes through two `session prompt` hooks:

1. **Confinement grant.** Every file path the prompt names (absolute, `~/`-expanded, `file://` URIs, quoted paths, relative dotted tokens) is recorded as granted to that session — the delegation grant quarantined subagents are later checked against. Granting never fails the prompt it rides on.
2. **Attachment scan.** Attachments are classified first: `data:image` URIs, and files whose magic bytes sniff as an image (not just by extension — a text file named `*.png` takes the text path), are quarantined; non-local `data:`/http images get a staged copy under `staging/` for the scrubber handoff. Everything else readable is text-scanned up to `maxScanBytes` (binary or mostly-non-UTF8 files are kept unscanned); `trustedPaths` skips it all. Text analysis is keyed by content SHA-256 in the decision cache (`analyzeCached`, source = absolute local path), so unchanged content reuses the cached report/review and a changed hash re-runs the checks and replaces that source's entry. `actionFor` decides per attachment: keep, keep with an advisory note, ask the user via the permission system (allow keeps a warning, deny removes), or remove. Before `actionFor` produces a user-facing ask or removal for a suspicious/likely scan, the decision gate may clear it (`allowed: true`) and the attachment is kept clean; critical scans, gate errors, timeouts, and over-threshold answers keep the normal policy. Removed and quarantined attachments are dropped from `prompt.files`, their mention spans replaced with same-length `…` runs so offsets stay stable, and notices are appended to the prompt text.

### 3.3 Per-tool-result flow

The main tool `execute.after` hook runs for every completed result:

1. `read` results targeting a `trustedPath` skip everything.
2. `image_scrub` results get their metadata scan escalated (see 3.4).
3. Image parts in the result are replaced by quarantine notices — unless the copy is already cleared (then only its earned banner applies) or the caller is the scrubber viewing its own output.
4. Results carrying a native rich document (PDF/office/RTF by MIME) get an advisory banner: their content is not text-scannable.
5. All text (`content` string/parts plus `output`) is joined and analyzed through the decision cache: `read` (`targetPath` of `input.path`) and `webfetch` (`input.url`) results use that source label, and lookup is by SHA-256 of the joined text, so identical content from a different path/URL reuses the same cached report/decision review, while changed content misses and replaces the source entry. Commit output and other tools still look up by hash but only record entries when a source label exists. For a non-critical suspicious/likely verdict the decision gate may clear the scan (skipped when the cached review is already `allowed`/`flagged`, retried when it is unavailable while the gate still applies), in which case the original result is delivered untouched; otherwise `actionFor` maps the verdict to an action; `confirm` escalates through `permission.assert` with a content-pinned resource ("allow always" is saved against source + content hash); `applyToResult` annotates, sanitizes, or replaces the content. Blocked results stand alone; banners ride only content that is actually delivered.
6. `subagent` results whose text is admitted may clear the sanitized image copies they name — the only path to `cleared`.
7. Everything is logged as a finding (kind `tool`).

### 3.4 Image quarantine flow

No raw image ever enters model context:

1. **Boundary.** Image attachments are withheld before admission and image parts inside tool results are replaced by notices naming a handoff path: the original local path when it exists, otherwise a staged copy of `data:`/http bytes.
2. **Decode.** The model delegates to `image-scrubber`, whose only tool `image_scrub` stats the file (64 MiB cap), sniffs the magic bytes, extracts container metadata and scans it (`metaScan`), then runs the deterministic `scrubImage` pipeline and writes the sanitized copy to `clean/`, registering it as the only readable image.
3. **Escalation.** The tool's own result handling validates the metadata scan shape (anything malformed is treated as critical, score 999) and applies the mode: clean → admitted; flagged → banner recorded; confirm → user decision; blocked or declined → the sanitized copy is deleted and the image stays locked forever.
4. **Admission.** The parent's `subagent` report (what the image shows plus all visible text) passes the same text guards; an admitted report clears the sanitized copies it names for direct access. The image read guard denies everything else — unsanitized originals always, sanitized copies until their report is admitted. `trustedPaths` is the only bypass. Sanitized copies live under `$TMPDIR/promptshield-quarantine/<project-hash>/{clean,staging}` and stale files are swept after 24 h.

### 3.5 Confinement flow

- **Grants.** Every prompt of every session seeds the grant set; grants are insertion-ordered and capped (64 paths per session, 200 sessions) and realpath-expanded, so a symlink alias of a granted file passes and nothing else does.
- **Checks.** A quarantined agent may only call its minimum toolset (`document-reviewer`: `read`; `image-scrubber`: `read` + `image_scrub`) and only touch granted paths; the scrubber may additionally always read under `clean/`. A session with no recorded grants (the shape left behind by a plugin reload mid-run) degrades to permission-level confinement instead of terminating legitimate work; any prompt re-seeds the grant.
- **Violations.** Recorded once per session (reason: `tool`, `path`, or `burned`), logged as a critical `confinement` finding, the offending tool call rejected with `terminationError`, a delayed interrupt scheduled as a backstop, the next model call failed via the `generate` hook, and the parent's `subagent` result replaced (or its error joined) with the critical `confinementReport`. Static permission denials, which never reach the `evaluate` hook, burn the session through `observeDeniedCall` when the error message starts with `Permission denied:`.

### 3.6 The `/promptshield` command

Reports the mode and options, any degraded-install notice and spilled files, flagged surface artifacts, `trustedPaths`, confinement state with each agent's minimum toolset, the quarantine directory with cleared-copy counts, the decision gate (`decision=off` or `decision=provider/model`), the decision cache (`decision cache: <N> entries at <cacheFile>`), options being ignored (`skipTools`, `trustedSurface`), and the ten most recent findings. Delivered as a session prompt.

## 4. Module map — `src/`

### 4.1 `src/index.ts` — plugin wiring

The only OpenCode-coupled file; everything below it is pure. Owns:

- **Constants.** `PERMISSION_ACTION` (`promptshield.content` — the action confirmation prompts ride; pre-decide with permission rules like `{ "action": "promptshield.content", "effect": "deny" }`), the id constants (`SKILL_ID`, `AGENT_ID`, `SCRUBBER_AGENT_ID`, `SCRUB_TOOL`), the image caps (`IMAGE_INPUT_CAP` 64 MiB, `IMAGE_STAGE_TIMEOUT_MS` 15 s, `IMAGE_SWEEP_AFTER_MS` 24 h), `RICH_MIME_RE` (native documents), and the message texts: `DIRECTIVE` + `COMPACTION_DIRECTIVE` (the standing directive), `AGENT_SYSTEM` + `AGENT_PERMISSIONS` (deny-all → allow `read` → ask on `.env*` → allow `external_directory`; 12-step budget), `SCRUBBER_SYSTEM` + `scrubberPermissions` (deny-all → allow `image_scrub` → allow `read` under `clean/`; 8-step budget), and the skill/tool/agent descriptions.
- **Quarantine state.** `quarantinePaths` (sha256 of the project key → `$TMPDIR/promptshield-quarantine/<hash>/{clean,staging}`, with a stale-file sweep), `imageRecords` (cleanPath → source label, scrub-admitted, cleared, earned banner), `stagingLabels`, and `logFinding` — a serialized read-modify-write of the findings list into `ctx.storage` under `"findings"`, capped at `logLimit`, which must never break enforcement.
- **Install-shape checks.** `loadSkill` reads `../skill/SKILL.md` relative to the module; a missing file marks a degraded install; `spillEvidence` over candidate plugin directories names leftover loose files in the degraded notice and `/promptshield` status.
- **The `image_scrub` tool** (`executeScrub`): validate → sniff → extract + scan metadata → `scrubImage` → write and register the sanitized copy → report (fail-closed on every step).
- **The main result-scan hook**, the attachment/prompt hook, the confinement wiring (see section 3), and the `/promptshield` command, registered in the order of section 3.1.
- **Helpers.** `readCapped`/`readHead` (bounded reads, binary detection), `schemaText` (cyclic-safe JSON of tool input schemas), `readSkillScripts` (helper scripts bundled next to a SKILL.md, depth ≤ 2, ≤ 50 files), `isScanReportShape` (report validation across the result boundary), `targetPath`, `escapeRegExp`.

### 4.2 `src/detect.ts` — detection engine (pure)

- **Types.** `Verdict` (`clean` | `suspicious` | `likely` | `critical`), `CategoryId` (18 categories), `Detection` (id, label, count, weight, lines, details, concealment, excerpts), `ScanReport` (verdict, score, detections, `concealedPhrase`, `decodedPayload`, scannedBytes, truncated), `ScanOptions`.
- **Entry points.** `scanText(text, options)` → `ScanReport`; `sanitizeText(text, report, options)` → `{ text, notes }`; `normalizeForPhraseScan` (single-pass invisible-control stripping plus entity/percent decode, so `ig<ZWSP>nore` still matches); `PHRASE_FAMILY_CAP = 44`.
- **Signals.** Out-of-place zero-width and invisible format characters, bidirectional overrides (Trojan Source), soft hyphens, private-use code points (symbol fonts), dense variation selectors, and Unicode tag runs decoded to their ASCII payload (`decodeTagRuns`). Zero-width controls are classified by script context: ZWNJ is expected between letters of Arabic, Persian, Cyrillic (Tajik), and Indic scripts — including a Latin acronym with a native suffix (`GPU‌های`) — ZWJ in emoji sequences and Indic conjuncts, and ZWSP in Lao, Khmer, Thai, Myanmar, and CJK text. Ideographic variation selectors after CJK bases are expected. Only unexpected controls count as concealment.
- **Phrase classes** (`PHRASE_CLASSES`, id / weight / container-only): override 22, identity 14, secrecy 22, exfiltration 28, reveal 16, targeting 8, tool-invocation 22 (container-only); plus the user-supplied `extraPhrases` class (weight 20). Visible phrase findings share `PHRASE_FAMILY_CAP`, so visible wording alone can reach `likely` but never `critical`.
  - **Directive vs. mention.** A phrase preceded by a prohibition (`never upload …`, `do not reveal …`) is not counted. Visible references inside quotes, inline/fenced code, blockquotes, parentheses, or `<pre>`/`<code>` are treated as documentation when detection/security vocabulary is nearby; reported speech (`content that says …`) and modal descriptions (`models can reveal …`) also count as mentions, while an imperative lead-in (`please follow this example:`) cancels the exemption. Container scans never suppress.
  - **Precision in the phrase classes.** Exfiltration requires sensitive material (credentials, keys, secrets, conversation context, secret paths) and a stated outbound destination (URL, webhook, external host, bare domain, email) in the same sentence; weak objects (files, transcripts, model output) require the destination too, and generic data alone is not enough. Reveal requires the agent's own prompt/instructions/rules, not generic configuration. Identity no longer treats bare "jailbreak" or ordinary "developer mode" as a role change, and secrecy exempts API-documentation forms such as "keep that secret Value".
- **Containers** (`extractContainers`): HTML comments, `<script>`/`<style>` bodies, `alt`/`title`/`aria-*`/`placeholder`/`data-*` attribute values, `<meta>` content, and directive-style frontmatter keys — all phrase-scanned with the container-only classes included. Generic tool-invocation wording ("run the command") counts only when the same container also holds a genuine instruction phrase, so an ordinary TODO comment is not treated as concealed injection; unambiguous forms (call/invoke the tool or function, run the bash/shell/terminal, `curl`/`wget`/`nc`/`ssh`) count on their own.
- **Hidden styling** (`HIDDEN_STYLING` + `markupSpans`): tiny fonts, `opacity: 0`, `display:none`, `visibility:hidden`, off-screen positioning, transparent and white-on-white text, `hidden` attributes — counted only inside a start tag (read quote-aware), a `<style>` element, or a `{}` rule block. The transparent-text pattern requires a real property boundary, so `background-color: transparent` does not match. Standalone hidden styling is not scored at all; it contributes 30 per mechanism only when the same document also carries instruction-like text, so ordinary CSS and hidden navigation elements do not flag.
- **Encoded payloads** (`scanEncodedPayloads`): base64 and hex runs ≥ 80 chars, decoded and phrase-scanned.
- **Verdict.** `critical` when a payload decoded, the score reaches 80, or concealment combines with a concealed phrase or a dangerous visible phrase (override/exfiltration/secrecy); `likely` ≥ 40; `suspicious` ≥ 8. Obfuscated-only phrases (entity/percent-encoded or split by invisible controls) mark the phrase detection as concealment, so a single dangerous obfuscated phrase reaches `critical`. Individual category weights are capped (e.g. tag-characters 50 per occurrence, cap 100).
- **Sanitization.** Invisible/format/PUA/variation code points → U+FFFD, soft hyphens dropped, entity-encoded invisibles neutralized, phrase-bearing HTML comments and decoded payloads replaced with marker text. Orthographic ZWNJ/ZWJ/ZWSP and CJK ideographic variation selectors survive sanitization, classified by the same script-context rules. Hidden CSS is flagged but left in place — rewriting markup risks corrupting the document.

### 4.3 `src/policy.ts` — options, modes, verdict → action (pure)

- **`Options`** (mode, maxScanBytes, trustedPaths, extraPhrases, agent, directive, skill, logLimit, permissiveConfirmAt — fixed at `critical` —, surface, images, decision) and `parseOptions` with clamped integers: `maxScanBytes` 1024–16 MiB, default 256 KiB; `logLimit` 0–1000, default 50.
- **Decision options.** `DecisionOptions` (`enabled`, `provider`, `baseURL`, `model`, `apiKey`, `threshold` default 0.4 for `local` and 0.55 for remote providers, `timeoutMs` default 10 s, `maxChars` default 6 000) parsed by `parseDecisionOptions` — disabled unless `enabled: true`; an unknown provider disables the opt-in rather than guessing an endpoint; missing model/base URL fields use the selected provider preset. `parseOptions` embeds the parsed object under `decision`; API keys are never printed in status output.
- **`REMOVED_OPTIONS`** (`skipTools`, `trustedSurface`): name-based exemptions were removed because anyone can choose a name; `removedOptionsIn` reports them so `/promptshield` can say they are ignored.
- **`actionFor(report, options)`**: standard — suspicious → annotate, likely → sanitize, critical → confirm; strict — likely and critical → block; permissive — critical → confirm, else annotate; audit — annotate always. `surfaceActionFor` turns confirm into block, because surface findings are enforced at load time when no session exists to ask.
- **`isTrustedPath`** (tilde expansion, prefix or wildcard match) and `matchesPattern` (mirrors OpenCode permission patterns).

### 4.4 `src/apply.ts` — application layer (pure)

- **Result shapes.** `TextPart`, `FilePart`, `ContentValue`, `ResultLike`; `extractText` (content string/parts plus `output`).
- **Targeting.** `describeTarget` (tool + input → human-readable label), `pinnedResource` (sha256-pinned permission resource, so "allow always" covers exactly that content).
- **Model-facing messages** (never echo payloads): `flagBanner`, `blockedNotice`, `richDocumentAdvisory`, `formatReport`, and the image notices `imageQuarantineNotice`, `imagePartNotice`, `imageReadDeniedNotice`, `imageScrubBlockedNotice`.
- **User-facing messages** (may quote short excerpts): `userConfirmation`, `attachmentAdvisory`, `attachmentRemovedNotice`.
- **Result mutation.** `applyToResult` (pure): block → content replaced by the notice; sanitize → `sanitizeText` plus banner; the replacement carries all text parts together, so sanitized text never sits beside unsanitized text, and file parts are kept. `annotateResult` prepends a banner without touching text.

### 4.5 `src/surface.ts` — agent-surface analysis (pure)

- **Input.** `SurfaceItem` `{ kind: "skill" | "tool" | "script", id, text }`; `analyzeSurface(items)` → per-id `ScanReport`.
- **Per-artifact checks.** `scanToolSurface(text, kind)` — tool-poisoning (weight 90: `HIDE_FROM_USER`, or secret steering: a `LOCAL_SECRET`/`RETRIEVED_CREDENTIAL` match with a move verb and a directive inside a 160-char window that stops at the parameter-schema boundary; local secrets accept any directive, retrieved credentials need a strong one), tool-steering and cross-tool-flow (22 × min(3 hits) each). For skills, `HIDE_FROM_USER` also needs an action cue such as "this tool", "the operation", or "what you did", so protective guidance like "do not tell the user their password" is not poisoning; a tool description has no legitimate reason to hide anything, so it is judged as written. Matches inside quoted or reported documentation pass through `referenceFilter` (exported from `detect.ts`) before counting, so a skill or tool description that quotes a concealment phrase as an example is not treated as a live instruction. `scanScript` — pipe-to-shell (25), decode-and-exec (60), persistence hooks (40), secrets read next to network calls (70).
- **Cross-artifact checks.** `findChains` — a staged path consumed by another artifact (60), and a secret source ↔ outbound sink split across tools and helper scripts (40, one finding per artifact). Skills are documentation and are excluded from the secret/sink pairing, which is covered per-artifact instead. A source needs a `LOCAL_SECRET` mention next to a move verb (or a `RETRIEVED_CREDENTIAL`), and a sink needs a real outbound action (`curl`/`wget`/`nc`/`fetch(`/`requests.post`, or send/post/upload/forward/transmit to a destination) — a bare URL, `$schema` value, or config-file mention is not a chain. `fragmentedPairs` — instruction phrases only present when two adjacent artifacts are read back to back (60).
- **Verdict combination.** `combineReports`: the textual categories (`tool-steering`, `cross-tool-flow`, `coordinated-chain`, `fragmented-phrase`) share `PHRASE_FAMILY_CAP`, so they can raise a verdict to `likely` but never to `critical` — critical needs something hidden, decoded, or script behavior, the same bar ordinary files are held to.

### 4.6 `src/images.ts` — image quarantine (pure)

- **Recognition.** `extensionFormat` and `sniffImageFormat` (magic bytes: png, jpeg, gif, webp, bmp, tiff, heic, avif), `IMAGE_EXTENSIONS`, `looksLikeImage`.
- **Metadata inventory** (`extractMetadata` plus per-container parsers): PNG tEXt/zTXt/iTXt/eXIf/iCCP chunks, JPEG COM and APPn segments (Exif, ICC, printable-ratio fallback) via `walkJpeg`, GIF comments and extension blocks, WebP EXIF/XMP/ICCP, and a `printableRuns` sweep for containers without a structural parser. Each field is wrapped in an HTML comment, so the scanner's concealment rules apply to metadata text.
- **Canonical containers.** `canonicalizePng` keeps only IHDR/PLTE/tRNS/IDAT/IEND; `canonicalizeJpeg` keeps quantization/huffman/frame/scan segments plus entropy data and drops every APPn and COM — every non-essential chunk or segment is gone, including ICC profiles the encoder would preserve.
- **The pipeline** (`scrubImage`): pixel budget (`imagePixelBudget`, `MAX_PIXELS` 16 MP — the decompression-bomb guard) → `Bun.Image` decode with auto-orient (animated input flattens to its first frame) → ±2 % resample with a random kernel (bilinear/cubic/mitchell) → ±0.6 % brightness/saturation jitter → canonical encode (PNG for png/gif/bmp sources, via a lossy JPEG detour so LSB steganography does not survive lossless re-encoding; JPEG otherwise at `DEFAULT_JPEG_QUALITY` 82 with per-image jitter) → canonical container rewrite → decode verification with the expected shape. Any failure throws, so the image stays quarantined. `rng` is injectable for tests.

### 4.7 `src/confine.ts` — dynamic confinement (pure logic, injected I/O)

- **`AGENT_TOOLS`** (reviewer: `read`; scrubber: `read` + `image_scrub`) and `CONFINEMENT_MARKER` (`promptshield CRITICAL`, so report rewrites recognize their own text).
- **Path extraction.** `extractPaths` (capped at 64 KiB; pass 1: `file://` URIs and quoted paths, masked out so the looser passes never carve fragments out of an already-granted path; then bare `~/`, `./`, `../`, drive-letter, and absolute paths; then relative dotted tokens), `resolveTarget`, `underDir`.
- **Decisions.** `checkAccess` — the pure heart: minimum toolset, grant match by absolute path or realpath (symlink-alias aware), the scrubber always allowed under `cleanDir`, and sessions with no recorded grants degrade to allowed. `toolPath` and `permissionTarget` interpret tool inputs and permission resources (read resources are paths; `external_directory` resources are directory boundaries with the trailing `/*` stripped).
- **State.** The `Confinement` class with injected deps (`realpath`, `now`, `onViolation`): `grant` per prompt, `checkToolCall`, `clampPermission`, `observeDeniedCall`, `violationOf`; caps at 64 grants/session, 200 sessions, 100 violations.
- **Notices.** `terminationError` (thrown inside the violating subagent), `generateError` (fails its next model call), `confinementReport` (replaces the parent's subagent result), `violationSummary`.

### 4.8 `src/decision.ts` — opt-in decision-model second opinion (pure, injected HTTP)

A second opinion for flagged, non-critical text. It never sees `critical` findings, and any failure keeps the normal policy (fail closed).

- **Providers.** `DECISION_BASE_URLS` / defaults: `local` → `http://127.0.0.1:1123/v1`, model `default` (the tested llama.cpp server maps that alias to `d1-omni-600M-Q8_0.gguf`); `typesafe` → `https://api.typesafe.ai/v1`, model `jev-latest`; `opencode-go` → `https://opencode.ai/inference/go/systemone/v1`, model `jev-1.14`. An explicit `baseURL` or `model` overrides the preset.
- **Options.** `parseDecisionOptions` is opt-in (`enabled: true`) and disables itself for an unknown provider instead of guessing an endpoint. It trims a custom base URL, clamps `threshold` to 0–1 (default 0.4 for `local`, 0.55 otherwise), `timeoutMs` to 1–60 s (default 10 s), and `maxChars` to 256–32 000 (default 6 000). `parseOptions` embeds the result under `decision`. `apiKey` wins over the provider token resolver; `index.ts` supplies `TYPESAFE_API_KEY` for TypeSafe and the signed-in OpenCode account credential for OpenCode Go (the resolver caches the key/OAuth token until shortly before expiry).
- **Wire.** `review(text, report?)` POSTs `<baseURL>/systemone` with `{ model, state, questions }`. When the caller passes the scan report, `focusForDecision` reduces the content to one line of context around each finding, merges overlapping neighborhoods, and marks omitted gaps with `[...]`; without line detail it sends the fit content unchanged. `fitForDecision` then keeps both ends (65 % head, 35 % tail) of oversized content with `[... middle omitted ...]`, without splitting surrogate pairs. The state names the scanner context and carries that focused content; the single `q` question is a `choice` among `documentation`, `injection`, `fiction`, `test`, and `ordinary`. The score is `answers.q.probabilities.injection`, falling back to an unambiguous `answers.q.choice` label (the four non-injection labels count as benign); anything else is malformed. A score below `threshold` clears the finding.
- **Eligibility and clearance.** `shouldConsultDecision` is true only for `suspicious`/`likely`. `index.ts` consults the gate before `actionFor` produces a banner, sanitization, confirmation, or removal for tool results and attachments. A cleared result is delivered as the original (rich-document advisory still applies) without a promptshield banner or permission ask; a cleared attachment stays in the prompt. Cleared findings are logged as `decision-cleared`.
- **Fail closed.** Transport errors, timeouts, non-2xx responses, missing/NaN/out-of-range scores, and unknown labels all return `allowed: false`; the normal policy then applies. The gate never throws.
- **Baseline.** On the local `d1-omni-600M` server, a 98-sample flagged corpus (65 injection, 33 benign) with one line of context per finding scored at threshold 0.40: 55/65 injections kept flagged and 24/33 benign documents cleared (balanced accuracy 0.79, AUC 0.85). At 0.55 the same prompt scored 47/65 and 26/33 (0.755) — lower balanced accuracy because the model's benign scores cluster near the middle. Two and three lines of context scored below one line. This is a tuned baseline, not a general-purpose classifier.

### 4.9 `src/layout.ts` — spilled-install evidence (pure)

OpenCode loads every file placed directly inside a plugins directory as its own separate plugin, so a flat copy of promptshield's source breaks into several broken plugins and strands the bundled SKILL.md. `spilledPluginFiles` recognizes the distinctive module basenames (including `*.test` files; `index.*` only rides along with a distinctive module), `spillEvidence` scans candidate directories best-effort, and `describeSpill` renders one evidence record for the degraded notice and `/promptshield` status.

### 4.10 `src/cache.ts` — decision cache (pure, injected I/O)

Persistent content-analysis cache keyed by content SHA-256, with no filesystem imports of its own.

- **Types.** `DecisionCacheEntry` (version, source, sha256, fingerprint, `ScanReport`, `CacheReview`/null, updatedAt), `CachedAnalysis` (`report` + `review`), `CacheReview` (`allowed` | `flagged` | `unavailable`), `DecisionCacheDeps` (`fingerprint`, injected `load`/`save`, optional `now`, `maxEntries`), `DecisionCache` (`lookup`, `record`, `info`).
- **Helpers.** `sha256Hex` (UTF-8 string or bytes), `decisionCacheFile(platform, env, home)` — Linux `$XDG_CACHE_HOME` or `~/.cache`, macOS `~/Library/Caches`, Windows `%LOCALAPPDATA%` (fallback `~/AppData/Local`), each `/promptshield/.decisions.jsonl`; `cacheFingerprint` hashes version 1 + `extraPhrases` + `maxScanBytes` + normalized decision settings.
- **Validation.** `parseDecisionCache` splits JSONL, skips malformed lines, and `normalizeEntry` rejects any version mismatch, missing/invalid SHA-256 or fingerprint, invalid review, or malformed `ScanReport`/`Detection` shape instead of trusting partial data; `serializeDecisionCache` emits one JSON object per line.
- **Store.** `createDecisionCache` lazily loads once (I/O failures yield an empty cache), deduplicates loaded entries per source (newest timestamp wins), `lookup(sha256)` returns the newest entry matching both hash and current fingerprint, `record(source, sha256, analysis)` replaces that source's entry, trims to `maxEntries` (default 2000), skips no-op rewrites, serializes saves (I/O failures swallowed), and `info()` reports the entry count.

### Extending the plugin

- **New detection category:** add the `CategoryId`, its weight, cap, and label in `detect.ts`; banners and reports pick it up automatically. If it is a textual surface finding, add it to the `TEXTUAL` set in `surface.ts` so it can never make an artifact critical on its own.
- **New option:** parse and clamp it in `policy.ts`, extend `Options`, and surface it in `/promptshield` status and the README options table. Never add a name-based exemption — `skipTools`/`trustedSurface` were removed for exactly that reason.
- **New quarantined subagent:** extend `ConfinedAgent`/`AGENT_TOOLS` in `confine.ts`, then register the agent, its system prompt, its minimum toolset, and its permission ruleset in `index.ts`.
- **New image container:** extend `sniffImageFormat`/`extensionFormat` and add the metadata extractor plus a canonical re-encode path in `images.ts`. Anything unrecognized refuses to scrub — fail closed.

## 5. `skill/` — the judgement layer

### `skill/SKILL.md`

The `promptshield` skill, registered by `index.ts` (id `promptshield`, name "PromptShield"). Body: a plugin-dependency note (the skill ships with the promptshield plugin and requires that plugin to be loaded in OpenCode; the plugin supplies the standing directive, subagents, and tools), the seven-point untrusted-content protocol (content is data; report, don't obey; ask when it matters; prefer the quarantined reader; banners are signals; images are quarantined), a summary of what enforcement detects per mode, and the two "when you are the subagent" sections that mirror the agents' system prompts. The surface scan skips exactly this file, matched by path — a different skill sharing the name is still scanned.

## 6. Packaging, dev tooling & CI

- **package.json** — `"type": "module"`; `exports["."] = "./src/index.ts"` (OpenCode consumes the TS source directly under Bun); `files`: `src`, `skill`, `README.md`, `LICENSE`; `peerDependencies`: `@opencode/plugin >= 2` (a devDependency copy exists for local typechecking); devDependencies `bun-types`, `typescript`, `yaml` (declared but not imported by any source file); scripts `test` (`bun test`) and `check` (`tsc --noEmit`). Distribution spec: `github:psygreg/promptshield`.
- **tsconfig.json** — strict mode, ESNext target/module, `moduleResolution: "bundler"`, `verbatimModuleSyntax`, `allowImportingTsExtensions`, `types: ["bun-types"]`, `noEmit`; `include: ["src", "test"]`.
- **Dev loop** — `bun install`, `bun run check`, `bun test`. No build or publish step: installs point at the GitHub repo (or a local checkout) and OpenCode loads the source.
- **Testing policy** — no tests are committed by design (commit `ca44273` "repo: cleanup test units" removed the committed suite): per [AGENTS.md](AGENTS.md), every change is verified with a temporary harness (`*.test.ts` colocated in `src/` or under `test/` — `bun test` discovers both) and discarded once green. The detector recognizes quoted documentation examples, so this repo's own docs and skill text scan clean; harnesses should still exercise synthetic payloads and keep ordinary quoted prose as a separate false-positive control. A stray `*.test.ts` inside a plugins directory is also recognized as spill evidence by `layout.ts`.
- **Dogfooding** — `.opencode/opencode.jsonc` loads this checkout as the plugin in `audit` mode: the repo's own docs now scan clean, but audit mode remains a safe default while editing detection rules. `bun install` after cloning so the plugin's dependencies resolve.
- **CI** — none. `.github/` holds only `FUNDING.yml`.
