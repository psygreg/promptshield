# PromptShield — Architecture

promptshield is an OpenCode plugin that guards the model against prompt injection
and image-borne steganographic payloads. Untrusted content entering agent context is
scanned, and anything flagged is annotated, sanitized, confirmed with the user, or
blocked — fail-closed: undecodable or unrecognized input is refused, never guessed at.

## Module map

Only [src/index.ts](src/index.ts) imports `@opencode/plugin`; everything else is a
pure module with I/O injected as dependencies, so the core stays unit-testable
without OpenCode.

| Module | Responsibility |
| --- | --- |
| [src/index.ts](src/index.ts) | Plugin wiring: hooks (chat prompt scan, tool-result sweep, read guard), the `image_scrub` tool, escalation/permission flow, quarantine directory management, and confined-subagent registration. |
| [src/detect.ts](src/detect.ts) | Heuristic scanner: normalization, phrase/category detection (`scanText`), verdicts (`clean`/`suspicious`/`likely`/`critical`), and text sanitization (`sanitizeText`). |
| [src/policy.ts](src/policy.ts) | Options parsing and enforcement decisions (`actionFor`, `surfaceActionFor`), trusted-path matching. |
| [src/apply.ts](src/apply.ts) | Pure formatters for model/user-facing text: banners, blocked/withheld notices, reports. Never echoes attacker payloads into model context. |
| [src/surface.ts](src/surface.ts) | Agent-surface scanning: tool/skill descriptions and scripts, cross-item chain and fragmented-pair analysis. |
| [src/images.ts](src/images.ts) | Pure image logic: magic-byte format sniffing, extension maps (`EXT_TO_FORMAT`, `FORMAT_TO_EXT`), decoding, sanitization (`scrubImage`), steganographic-transform application, data-URI parsing, and sanitized-copy access decisions (`imageAccessState`). |
| [src/confine.ts](src/confine.ts) | Confinement of the `document-reviewer` and `image-scrubber` subagents: grants, path extraction, access checks, violation reporting. |
| [src/decision.ts](src/decision.ts) | Optional decision-model second opinion that may clear *flagged* (non-critical) content; every failure returns "not cleared". |
| [src/cache.ts](src/cache.ts) | Persistent content-hash decision cache (pure, injected I/O): SHA-256-keyed lookup, per-OS hidden JSONL store, option-fingerprint invalidation, shape-validated entries. |
| [src/layout.ts](src/layout.ts) | Detection of spilled plugin files. |

## Decision cache

Text analysis results for `read`, `webfetch`, and local text prompt attachments
are cached by the SHA-256 of the scanned content, so unchanged content is not
re-scanned (and a cached `allowed`/`flagged` decision-model answer is reused)
even when accessed through another path or URL; changed content misses and
re-runs the checks. Entries live in `.decisions.jsonl` under the per-user cache
directory (`$XDG_CACHE_HOME` or `~/.cache`, `~/Library/Caches`, or
`%LOCALAPPDATA%`, all with a `promptshield` subdirectory), deduplicated per
source and capped at 2000. The fingerprint covers `extraPhrases`,
`maxScanBytes`, and the decision configuration, so changing any of them
invalidates cached decisions. Malformed lines and I/O errors are ignored without
breaking enforcement, images are never cached, and `/promptshield` reports the
entry count and cache file path.

## Image quarantine access lifecycle

Images are the one medium where the model must never see raw bytes directly
(decoders are attack surface, and pixels can carry hidden instructions). The
lifecycle is:

1. **Staging.** Image parts in chat input or tool results are extracted into a
   per-session staging directory under `/tmp/promptshield-quarantine/`; the
   model sees a notice instead of the image.
2. **Scrubbing.** The `image_scrub` tool decodes inside the quarantine, strips
   all metadata, flattens animation, re-encodes canonically, and applies
   randomized transforms against steganographic payloads. It writes a sanitized
   copy (e.g. `scrub-<hex>.png` in the session's `clean/` directory) and returns
   a report including what metadata was found (`metaScan`) plus the copy path.
3. **Admission.** The result sweep processes the scrub tool result at the
   result boundary: the `metaScan` report inside it is shape-validated and
   scanned like any other report. A clean scan admits the copy immediately;
   flagged findings escalate to a user permission prompt (confirm/deny); a
   denied or critical-unadmitted copy has its bytes unlinked — nothing
   readable is left behind. Malformed metadata is treated as critical.
4. **Access.** The read guard (`tool.execute.before` on `read`) and the result
   sweep decide per copy via `imageAccessState`:
   - `unsanitized` — no record: an original image; denied with the delegation
     protocol (use the `image-scrubber` subagent).
   - `withheld` — record exists but not admitted: the copy is locked; the
     scrubber agent itself may still read it (it is the quarantined decoder).
   - `open` — admitted (`scrubAdmitted`: clean scan or user-confirmed findings)
     or report-cleared (`cleared`: an admitted scrubber report processed at a
     result boundary): readable by any agent. Admitted copies keep any earned
     findings banner when they pass through subagent results.

Fail-closed invariants: metadata-stripped transport (a scrub result whose
metadata was lost) leaves the copy withheld until the escalation sees the
report; a "clean" claim in malformed metadata is never trusted; and
non-image files are not gated this way — only images have locked copies.

## Testing

[Bun](https://bun.sh) is both runtime and test runner (`bun test`). Changes are
verified with temporary harnesses (kept out of commits once green) and
`bun run check` (`tsc --noEmit`) must stay clean under the repo's strict
`tsconfig.json`.
