/**
 * Persistent decision cache for promptshield: records scan reports keyed by
 * content hash, so an already-analyzed file or URL can reuse its verdict.
 * All disk I/O is injected; the module only parses, serializes, fingerprints
 * and caches entries in memory. Cache failures degrade to uncached behavior.
 */

import { createHash } from "node:crypto"
import { posix, win32 } from "node:path"
import type { ScanReport } from "./detect.js"

export const DECISION_CACHE_VERSION = 1
export const DECISION_CACHE_FILENAME = ".decisions.jsonl"

export type CacheReview = "allowed" | "flagged" | "unavailable"

export interface CachedAnalysis {
  report: ScanReport
  review: CacheReview | null
}

export interface DecisionCacheEntry {
  version: 1
  source: string
  sha256: string
  fingerprint: string
  report: ScanReport
  review: CacheReview | null
  updatedAt: number
}

export interface DecisionCacheDeps {
  fingerprint: string
  load: () => Promise<string | null>
  save: (text: string) => Promise<void>
  now?: () => number
  maxEntries?: number
}

export interface DecisionCache {
  lookup(sha256: string): Promise<CachedAnalysis | undefined>
  record(source: string, sha256: string, analysis: CachedAnalysis): Promise<void>
  info(): Promise<{ entries: number }>
}

export interface CacheFingerprintInput {
  extraPhrases: readonly string[]
  maxScanBytes: number
  decision?: {
    enabled: boolean
    provider: string
    model: string
    baseURL: string
    threshold: number
    maxChars: number
  }
}

const SHA256_RE = /^[0-9a-f]{64}$/
const REVIEW_VALUES = new Set<string>(["allowed", "flagged", "unavailable"])

export function sha256Hex(content: string | Uint8Array): string {
  const hash = createHash("sha256")
  if (typeof content === "string") hash.update(content, "utf8")
  else hash.update(content)
  return hash.digest("hex")
}

/**
 * Hidden JSONL file under the standard per-user cache directory: XDG on
 * Linux, Library/Caches on macOS, and LOCALAPPDATA on Windows.
 */
export function decisionCacheFile(
  platform: string,
  env: Readonly<Record<string, string | undefined>>,
  home: string,
): string {
  if (platform === "win32") {
    const local = env.LOCALAPPDATA?.trim()
    const base = local ? local : win32.join(home, "AppData", "Local")
    return win32.join(base, "promptshield", DECISION_CACHE_FILENAME)
  }
  if (platform === "darwin") {
    return posix.join(home, "Library", "Caches", "promptshield", DECISION_CACHE_FILENAME)
  }
  const xdg = env.XDG_CACHE_HOME?.trim()
  const base = xdg ? xdg : posix.join(home, ".cache")
  return posix.join(base, "promptshield", DECISION_CACHE_FILENAME)
}

export function cacheFingerprint(input: CacheFingerprintInput): string {
  const decision =
    input.decision === undefined
      ? null
      : {
          enabled: input.decision.enabled,
          provider: input.decision.provider,
          model: input.decision.model,
          baseURL: input.decision.baseURL,
          threshold: input.decision.threshold,
          maxChars: input.decision.maxChars,
        }
  const payload = {
    version: DECISION_CACHE_VERSION,
    extraPhrases: [...input.extraPhrases],
    maxScanBytes: input.maxScanBytes,
    decision,
  }
  return sha256Hex(JSON.stringify(payload))
}

export function parseDecisionCache(text: string): DecisionCacheEntry[] {
  const entries: DecisionCacheEntry[] = []
  for (const line of text.split("\n")) {
    const trimmed = line.trim()
    if (trimmed.length === 0) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      continue // one corrupt line must not poison the rest of the cache
    }
    const entry = normalizeEntry(parsed)
    if (entry) entries.push(entry)
  }
  return entries
}

export function serializeDecisionCache(entries: readonly DecisionCacheEntry[]): string {
  if (entries.length === 0) return ""
  return entries.map((entry) => JSON.stringify(entry)).join("\n") + "\n"
}

export function createDecisionCache(deps: DecisionCacheDeps): DecisionCache {
  const maxEntries = Math.max(1, Math.floor(deps.maxEntries ?? 2000))
  const now = deps.now ?? (() => Date.now())
  let entries: DecisionCacheEntry[] | null = null
  let loading: Promise<DecisionCacheEntry[]> | null = null
  let saveQueue: Promise<void> = Promise.resolve()

  const loadEntries = (): Promise<DecisionCacheEntry[]> => {
    if (entries !== null) return Promise.resolve(entries)
    if (loading === null) {
      loading = (async () => {
        try {
          const text = await deps.load()
          if (text === null) return []
          const bySource = new Map<string, DecisionCacheEntry>()
          for (const entry of parseDecisionCache(text)) {
            const existing = bySource.get(entry.source)
            if (existing === undefined || entry.updatedAt >= existing.updatedAt) bySource.set(entry.source, entry)
          }
          return [...bySource.values()].sort((a, b) => a.updatedAt - b.updatedAt)
        } catch {
          // An unreadable cache is empty; scanning proceeds uncached.
          return []
        }
      })().then((loaded) => {
        entries = loaded
        return loaded
      })
    }
    return loading
  }

  return {
    async lookup(sha256: string): Promise<CachedAnalysis | undefined> {
      const loaded = await loadEntries()
      let best: DecisionCacheEntry | undefined
      for (const entry of loaded) {
        if (entry.sha256 !== sha256 || entry.fingerprint !== deps.fingerprint) continue
        if (best === undefined || entry.updatedAt >= best.updatedAt) best = entry
      }
      if (best === undefined) return undefined
      return { report: best.report, review: best.review }
    },

    async record(source: string, sha256: string, analysis: CachedAnalysis): Promise<void> {
      await loadEntries()
      const current = entries ?? []
      const entry: DecisionCacheEntry = {
        version: DECISION_CACHE_VERSION,
        source,
        sha256,
        fingerprint: deps.fingerprint,
        report: analysis.report,
        review: analysis.review,
        updatedAt: now(),
      }
      const replaced = current.findIndex((candidate) => candidate.source === source)
      const previous = replaced === -1 ? undefined : current[replaced]
      if (
        previous !== undefined &&
        previous.sha256 === sha256 &&
        previous.fingerprint === deps.fingerprint &&
        previous.review === analysis.review &&
        JSON.stringify(previous.report) === JSON.stringify(analysis.report)
      ) {
        return // identical decision already stored; skip the write
      }
      const kept = replaced === -1 ? current.slice() : current.filter((_, index) => index !== replaced)
      const next = [...kept, entry].slice(-maxEntries)
      entries = next
      const text = serializeDecisionCache(next)
      saveQueue = saveQueue.then(async () => {
        try {
          await deps.save(text)
        } catch {
          // Cache failures must never break enforcement.
        }
      })
      await saveQueue
    },

    async info(): Promise<{ entries: number }> {
      const loaded = await loadEntries()
      return { entries: loaded.length }
    },
  }
}

function isVerdict(value: unknown): value is ScanReport["verdict"] {
  return value === "clean" || value === "suspicious" || value === "likely" || value === "critical"
}

function parseReview(value: unknown): CacheReview | null | undefined {
  if (value === null) return null
  if (typeof value === "string" && REVIEW_VALUES.has(value)) return value as CacheReview
  return undefined
}

/**
 * Validate one raw JSON line. Any deviation from a version-1 entry with a
 * full ScanReport is dropped, so malformed cache content is never trusted.
 */
function normalizeEntry(value: unknown): DecisionCacheEntry | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null
  const entry = value as Partial<DecisionCacheEntry>
  if (entry.version !== DECISION_CACHE_VERSION) return null
  if (typeof entry.source !== "string" || entry.source.length === 0) return null
  if (typeof entry.sha256 !== "string" || !SHA256_RE.test(entry.sha256)) return null
  if (typeof entry.fingerprint !== "string" || entry.fingerprint.length === 0) return null
  if (typeof entry.updatedAt !== "number" || !Number.isFinite(entry.updatedAt)) return null
  const review = parseReview(entry.review)
  if (review === undefined) return null
  const report = normalizeReport(entry.report)
  if (report === null) return null
  return {
    version: DECISION_CACHE_VERSION,
    source: entry.source,
    sha256: entry.sha256,
    fingerprint: entry.fingerprint,
    report,
    review,
    updatedAt: entry.updatedAt,
  }
}

function normalizeReport(value: unknown): ScanReport | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null
  const report = value as Partial<ScanReport>
  if (!isVerdict(report.verdict)) return null
  if (typeof report.score !== "number" || !Number.isFinite(report.score)) return null
  if (typeof report.concealedPhrase !== "boolean") return null
  if (typeof report.decodedPayload !== "boolean") return null
  if (typeof report.scannedBytes !== "number" || !Number.isFinite(report.scannedBytes) || report.scannedBytes < 0) {
    return null
  }
  if (typeof report.truncated !== "boolean") return null
  if (!Array.isArray(report.detections)) return null
  const detections: ScanReport["detections"] = []
  for (const raw of report.detections) {
    const detection = normalizeDetection(raw)
    if (detection === null) return null
    detections.push(detection)
  }
  return {
    verdict: report.verdict,
    score: report.score,
    detections,
    concealedPhrase: report.concealedPhrase,
    decodedPayload: report.decodedPayload,
    scannedBytes: report.scannedBytes,
    truncated: report.truncated,
  }
}

function normalizeDetection(value: unknown): ScanReport["detections"][number] | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null
  const detection = value as Partial<ScanReport["detections"][number]>
  if (typeof detection.id !== "string" || detection.id.length === 0) return null
  if (typeof detection.label !== "string") return null
  if (typeof detection.count !== "number" || !Number.isFinite(detection.count)) return null
  if (typeof detection.weight !== "number" || !Number.isFinite(detection.weight)) return null
  if (
    !Array.isArray(detection.lines) ||
    !detection.lines.every((line) => typeof line === "number" && Number.isFinite(line))
  ) {
    return null
  }
  if (!Array.isArray(detection.details) || !detection.details.every((detail) => typeof detail === "string")) return null
  if (typeof detection.concealment !== "boolean") return null
  if (!Array.isArray(detection.excerpts) || !detection.excerpts.every((excerpt) => typeof excerpt === "string")) {
    return null
  }
  return {
    id: detection.id,
    label: detection.label,
    count: detection.count,
    weight: detection.weight,
    lines: [...detection.lines],
    details: [...detection.details],
    concealment: detection.concealment,
    excerpts: [...detection.excerpts],
  }
}
