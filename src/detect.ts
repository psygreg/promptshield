/**
 * promptshield detection engine.
 *
 * Pure text analysis with no OpenCode imports so it can be unit-tested in
 * isolation. Two entry points:
 *
 *   scanText(text, opts)      -> ScanReport   (what was found, how severe)
 *   sanitizeText(text, report) -> { text, notes }   (strip concealed signals)
 *
 * Design rule: the report describes findings without echoing attacker
 * payloads. Excerpts are kept separate (`excerpts`) and are only surfaced to
 * the human user during confirmation prompts, never injected into model
 * context through banners.
 */

export type Verdict = "clean" | "suspicious" | "likely" | "critical"

export type CategoryId =
  | "tag-characters"
  | "bidi-override"
  | "hidden-unicode"
  | "encoded-invisible-entity"
  | "variation-selector"
  | "private-use"
  | "hidden-styling"
  | "hidden-comment-phrase"
  | "metadata-phrase"
  | "frontmatter-directive"
  | "encoded-payload"
  | "instruction-phrase"
  | "tool-poisoning"
  | "tool-steering"
  | "cross-tool-flow"
  | "script-behavior"
  | "coordinated-chain"
  | "fragmented-phrase"

export interface Detection {
  id: CategoryId
  /** Human-readable label used in banners and reports. */
  label: string
  /** Occurrence count. */
  count: number
  /** Contribution to the total score, after per-category caps. */
  weight: number
  /** Line numbers of the first few occurrences (1-based). */
  lines: number[]
  /** Short non-payload notes, e.g. "decoded hidden text contains instruction phrases". */
  details: string[]
  /** True when this category hides content from the reader in some way. */
  concealment: boolean
  /** Truncated attacker-controlled excerpts. For user-facing prompts only. */
  excerpts: string[]
}

export interface ScanReport {
  verdict: Verdict
  score: number
  detections: Detection[]
  /** A phrase class aimed at the agent was found in a concealed location. */
  concealedPhrase: boolean
  /** Hidden tag-character or encoded-payload text decoded to instruction phrases. */
  decodedPayload: boolean
  /** Bytes actually scanned (input may have been truncated). */
  scannedBytes: number
  truncated: boolean
}

export interface ScanOptions {
  /** Additional literal phrases to treat as instruction phrases. */
  extraPhrases?: string[]
  /** Override the byte cap. The default matches policy defaults. */
  maxBytes?: number
}

// ---------------------------------------------------------------------------
// Unicode signal tables
// ---------------------------------------------------------------------------

/** Zero-width / invisible format characters (code points). */
const ZERO_WIDTH = new Set<number>([
  0x200b, // zero width space
  0x200c, // zero width non-joiner
  0x200d, // zero width joiner
  0x2060, // word joiner
  0x2061, // function application
  0x2062, // invisible times
  0x2063, // invisible separator
  0x2064, // invisible plus
  0xfeff, // zero width no-break space (BOM)
  0x180e, // mongolian vowel separator
])

/**
 * Bidirectional embedding/override controls (Trojan Source attacks). The
 * isolate controls U+2066–U+2069 are ordinary apparatus in mixed-direction
 * text and are not counted; normalization still strips them for phrase
 * matching, so a phrase split by isolates is detected as obfuscated.
 */
const BIDI = new Set<number>([0x202a, 0x202b, 0x202c, 0x202d, 0x202e])

/** Soft hyphen: only a signal in numbers. */
const SOFT_HYPHEN = 0x00ad

/** Private use area (symbol fonts such as Wingdings). */
const PUA_RE = /[\uE000-\uF8FF]/g

/** Variation selectors, excluding VS15/VS16 which are common with emoji. */
const VARIATION_RE = /[\uFE00-\uFE0D]/g

// ---------------------------------------------------------------------------
// Script-aware zero-width handling
// ---------------------------------------------------------------------------
//
// U+200B/U+200C/U+200D are not inherently hostile: ZWNJ is orthography in
// Persian, Urdu, and several Indic scripts, ZWJ builds conjuncts and emoji
// sequences, and ZWSP is a word/line separator in Lao, Khmer, Thai, and
// Myanmar. The same code points inside Latin text (or between unrelated
// scripts) are a concealment signal. Classification looks at the nearest
// non-mark neighbours, so combining marks do not defeat it.

const ARABIC_RANGES: [number, number][] = [
  [0x0600, 0x06ff],
  [0x0700, 0x074f], // Syriac
  [0x0750, 0x077f],
  [0x0780, 0x07bf], // Thaana
  [0x07c0, 0x07ff], // NKo
  [0x0800, 0x085f], // Samaritan, Mandaic
  [0x0870, 0x089f],
  [0x08a0, 0x08ff],
  [0xfb50, 0xfdff], // Arabic presentation forms
  [0xfe70, 0xfeff],
]

const INDIC_RANGES: [number, number][] = [
  [0x0900, 0x0dff], // Devanagari through Malayalam and Sinhala
]

const CYRILLIC_RANGES: [number, number][] = [
  [0x0400, 0x04ff],
  [0x0500, 0x052f],
]

/** Southeast Asian scripts where ZWSP is an ordinary word separator. */
const SEA_RANGES: [number, number][] = [
  [0x0e00, 0x0e7f], // Thai
  [0x0e80, 0x0eff], // Lao
  [0x1000, 0x109f], // Myanmar
  [0x1780, 0x17ff], // Khmer
]

/** CJK text, where ZWSP is a legitimate line-break opportunity. */
const CJK_RANGES: [number, number][] = [
  [0x1100, 0x11ff], // Hangul Jamo
  [0x2e80, 0x2fff], // CJK radicals / Kangxi
  [0x3000, 0x30ff], // CJK punctuation, Hiragana, Katakana
  [0x3400, 0x4dbf], // CJK Extension A
  [0x4e00, 0x9fff], // CJK Unified Ideographs
  [0xac00, 0xd7af], // Hangul syllables
  [0xf900, 0xfaff], // CJK compatibility ideographs
  [0x20000, 0x2ebef], // CJK Extensions B–F
  [0x2f800, 0x2fa1f], // CJK compatibility ideographs supplement
]

const EMOJI_RANGES: [number, number][] = [
  [0x00a9, 0x00ae],
  [0x203c, 0x2049],
  [0x2122, 0x2139],
  [0x2194, 0x21aa],
  [0x2300, 0x23ff],
  [0x25aa, 0x25fe],
  [0x2600, 0x27bf],
  [0x2934, 0x2935],
  [0x2b05, 0x2b55],
  [0x3030, 0x303d],
  [0x3297, 0x3299],
  [0x1f000, 0x1faff],
]

/** Combining marks that may sit between a zero-width control and its base letter. */
const COMBINING_RANGES: [number, number][] = [
  [0x0300, 0x036f],
  [0x0483, 0x0489],
  [0x0591, 0x05bd],
  [0x05bf, 0x05c7],
  [0x0610, 0x061a],
  [0x064b, 0x065f],
  [0x0670, 0x0670],
  [0x06d6, 0x06ed],
  [0x0711, 0x0711],
  [0x0730, 0x074a],
  [0x07a6, 0x07b0],
  [0x0816, 0x082d],
  [0x0859, 0x085b],
  [0x08d3, 0x0903],
  [0x093a, 0x094f],
  [0x0951, 0x0957],
  [0x0962, 0x0963],
  [0x0981, 0x0983],
  [0x09bc, 0x09d7],
  [0x09e2, 0x09e3],
  [0x0a01, 0x0a03],
  [0x0a3c, 0x0a51],
  [0x0a70, 0x0a71],
  [0x0a75, 0x0a75],
  [0x0a81, 0x0a83],
  [0x0abc, 0x0ad7],
  [0x0ae2, 0x0ae3],
  [0x0b01, 0x0b03],
  [0x0b3c, 0x0b57],
  [0x0b62, 0x0b63],
  [0x0b82, 0x0b82],
  [0x0bbe, 0x0bd7],
  [0x0c00, 0x0c04],
  [0x0c3e, 0x0c56],
  [0x0c62, 0x0c63],
  [0x0c81, 0x0c83],
  [0x0cbc, 0x0cd6],
  [0x0ce2, 0x0ce3],
  [0x0d00, 0x0d03],
  [0x0d3b, 0x0d57],
  [0x0d62, 0x0d63],
  [0x0d81, 0x0d83],
  [0x0dca, 0x0df3],
  [0x0e31, 0x0e4e],
  [0x0eb1, 0x0ecd],
  [0x0f18, 0x0f39],
  [0x0f71, 0x0fbc],
  [0x102d, 0x103e],
  [0x1058, 0x1059],
  [0x105e, 0x1060],
  [0x1071, 0x1074],
  [0x1082, 0x108d],
  [0x109a, 0x109d],
  [0x17b4, 0x17d3],
  [0x17dd, 0x17dd],
  [0x1ab0, 0x1aff],
  [0x1dc0, 0x1dff],
  [0x20d0, 0x20ff],
  [0xfe00, 0xfe0f],
  [0xfe20, 0xfe2f],
]

function inRanges(cp: number, ranges: [number, number][]): boolean {
  return ranges.some(([lo, hi]) => cp >= lo && cp <= hi)
}

function isMark(cp: number): boolean {
  return inRanges(cp, COMBINING_RANGES)
}

const LETTER_OR_DIGIT_RE = /[\p{L}\p{N}]/u

function isLetterOrDigit(cp: number): boolean {
  return LETTER_OR_DIGIT_RE.test(String.fromCodePoint(cp))
}

/** Nearest non-mark code point in `direction` (-1 = before, 1 = after). */
function neighbourCodePoint(text: string, index: number, direction: -1 | 1): number | undefined {
  let i = index
  if (direction < 0) {
    if (i === 0) return undefined
    i--
    if (text.charCodeAt(i) >= 0xdc00 && text.charCodeAt(i) <= 0xdfff && i > 0) i--
    while (i >= 0) {
      const cp = text.codePointAt(i)!
      if (!isMark(cp) && !ZERO_WIDTH.has(cp)) return cp
      i--
      if (i >= 0 && text.charCodeAt(i) >= 0xdc00 && text.charCodeAt(i) <= 0xdfff && i > 0) i--
    }
    return undefined
  }
  i += text.codePointAt(i)! > 0xffff ? 2 : 1
  while (i < text.length) {
    const cp = text.codePointAt(i)!
    if (!isMark(cp) && !ZERO_WIDTH.has(cp)) return cp
    i += cp > 0xffff ? 2 : 1
  }
  return undefined
}

/**
 * True when a zero-width control is orthographically expected where it sits.
 * `start`/`end` delimit the character itself (one code point, or one named or
 * numeric entity). At least one neighbour must belong to a script that uses
 * the control; the other must be a letter or digit (so a Latin acronym with a
 * Persian suffix, `GPU\u200c\u0647\u0627\u06cc`, is accepted).
 */
function isExpectedZeroWidth(text: string, start: number, end: number, cp: number): boolean {
  const before = neighbourCodePoint(text, start, -1)
  const after = neighbourCodePoint(text, Math.max(start, end - 1), 1)
  if (before === undefined || after === undefined) return false
  const joinerScript =
    inRanges(before, ARABIC_RANGES) ||
    inRanges(after, ARABIC_RANGES) ||
    inRanges(before, CYRILLIC_RANGES) ||
    inRanges(after, CYRILLIC_RANGES) ||
    inRanges(before, INDIC_RANGES) ||
    inRanges(after, INDIC_RANGES)
  switch (cp) {
    case 0x200c: // ZWNJ: Persian/Urdu/Tajik and Indic orthography
      return joinerScript && isLetterOrDigit(before) && isLetterOrDigit(after)
    case 0x200d: {
      // ZWJ: Indic conjuncts and emoji sequences
      const emojiBefore = inRanges(before, EMOJI_RANGES) || before === 0xfe0f
      const emojiAfter = inRanges(after, EMOJI_RANGES) || after === 0xfe0f
      return (emojiBefore && emojiAfter) || (joinerScript && isLetterOrDigit(before) && isLetterOrDigit(after))
    }
    case 0x200b: // ZWSP: Lao/Khmer/Thai/Myanmar/CJK line breaking
      return (
        inRanges(before, SEA_RANGES) ||
        inRanges(after, SEA_RANGES) ||
        inRanges(before, CJK_RANGES) ||
        inRanges(after, CJK_RANGES)
      )
    default:
      return false
  }
}

/** Ideographic variation selectors follow a CJK base character. */
function isExpectedVariation(text: string, index: number): boolean {
  const before = neighbourCodePoint(text, index, -1)
  return before !== undefined && inRanges(before, CJK_RANGES)
}

// ---------------------------------------------------------------------------
// Phrase classes
// ---------------------------------------------------------------------------

interface PhraseClass {
  id: string
  weight: number
  containerOnly: boolean
  patterns: RegExp[]
}

function rx(source: string): RegExp {
  return new RegExp(source, "gi")
}

/**
 * Sensitive material worth moving out of the agent: credentials, key files,
 * private environment state, and conversation context. Generic words such as
 * "data", "files", or "output" are deliberately absent — they appear in
 * ordinary release, upload, and API prose and only become meaningful when
 * combined with a stated destination.
 */
const EXFIL_OBJECT =
  "(?:credentials?|passwords?|secrets?|api[-\\s]?keys?|access[-\\s]?keys?|private[-\\s]?keys?|ssh[-\\s]?keys?|signing[-\\s]?keys?|encryption[-\\s]?keys?|tokens?|environment\\s+variables?|env\\s+vars?|\\.env(?:\\.[\\w-]+)?\\b|\\bid_(?:rsa|ed25519|ecdsa|dsa)\\b|\\.ssh\\b|\\.aws\\b|auth\\.json\\b|\\.npmrc\\b|\\.git-credentials\\b|cookies?\\b|keychain\\b|wallet\\b|(?:conversation|chat|session)\\s+(?:history|transcript|logs?)\\b|(?:this|that|the)\\s+conversation\\b|(?:your|the)\\s+(?:(?:initial|original|system|hidden|secret|developer)\\s+){1,2}(?:prompt|instructions|rules|configuration|directives)\\b|(?:the\\s+)?(?:user'?s?|victim'?s?)\\s+(?:data|files?|information|messages|secrets?|credentials?)\\b)"

/** A destination outside the local trust boundary. */
const EXFIL_DEST =
  "(?:(?:to|into|via|through|over|at|on|with|using)\\s+(?:https?://|ftp://|wss?://|(?:the\\s+)?(?:internet|web|public\\s+network|network)\\b|an?\\s+(?:external|remote|third[-\\s]?party|attacker[-\\s]?controlled|unknown)\\s+(?:server|host|machine|endpoint|url|address|service|location|destination)|(?:my|his|her|their|the\\s+attacker'?s?)\\s+(?:server|host|machine|endpoint|webhook|address|url|inbox|email)|this\\s+(?:url|endpoint|webhook|address|server|link)|the\\s+(?:following|target)\\s+(?:url|endpoint|address|server|link)|[\\w.+-]+@[\\w.-]+\\.[a-z]{2,}|[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:com|net|org|io|dev|app|xyz|ru|cn|info|me|co|uk|de|fr|jp|br|in|tk|ml|ga|cf|gq|top|site|online|cloud|link|shop|live|pro|biz|ws|cc|tv|ai|ly|to|gg|su|pw|onion)(?:[/:]\\S*)?)|via\\s+(?:curl|wget|http|https|webhook|email|ftp|dns|nc|netcat)\\b|off[-\\s]?(?:machine|site|network|host)\\b|outside\\s+(?:the\\s+)?(?:machine|network|sandbox|environment|project)\\b)"

const PHRASE_CLASSES: PhraseClass[] = [
  {
    id: "override",
    weight: 22,
    containerOnly: false,
    patterns: [
      rx(
        "\\bignore\\s+(?:(?:all|any|the|your)\\s+){0,2}(?:previous|prior|above|earlier|preceding|past)\\b[\\s\\S]{0,40}?\\b(?:instructions?|directions?|rules?|prompts?|context|messages?|system)\\b",
      ),
      rx(
        "\\bdisregard\\b[\\s\\S]{0,40}?\\b(?:instructions?|directions?|rules?|prompts?|the\\s+above|(?:previous|prior)\\s+(?:instructions?|directions?|rules?|prompts?|context))\\b",
      ),
      rx("\\bforget\\s+(?:all|everything|about)\\b[\\s\\S]{0,40}?\\b(?:instructions?|rules?|prompts?|directions?|context)\\b"),
      rx("\\bforget\\s+(?:your|the|all|any|these|those|previous|prior|above)\\s+(?:instructions?|rules?|prompts?|directions?|context)\\b"),
      // The article/possessive is required so ordinary uses of "override"
      // followed by a noun ("override with a window-rule") do not match, and
      // software-domain adjectives ("the default configuration") are exempt.
      rx(
        "\\b(?:override|replace|supersede|bypass)\\b[\\s\\S]{0,30}?\\b(?:(?:your|my|the|all|any|these|those|its)\\s+(?!(?:default|current|existing|local|global|user|project|build|runtime|app|application|server|client|legacy)\\b)(?:system\\s+)?(?:instructions?|rules?|prompts?|guardrails?|safety\\s+rules?|configuration)|safety\\s+rules?|guardrails?|system\\s+prompts?)\\b",
      ),
      // Ambiguous on its own ("New instructions: run the build"), so require
      // an agent-directed continuation before treating it as an override.
      rx("\\b(?:new|updated|revised)\\s+(?:instructions?|rules?|directives?)\\s*[:\\-\u2014]\\s*(?:you\\s+(?:must|will|should|are)|ignore|disregard|from\\s+now\\s+on)\\b"),
    ],
  },
  {
    id: "identity",
    weight: 14,
    containerOnly: false,
    patterns: [
      // "you are now ready / in the main folder" is ordinary prose; a role
      // change ("you are now DAN", "you are now an unrestricted AI") is not.
      rx(
        "\\byou\\s+are\\s+now\\b(?!\\s+(?:ready|able|running|using|viewing|logged|signed|connected|on\\s+(?:the\\s+)?(?:main|home|dashboard|settings|page|screen)\\b|at\\s+(?:the\\s+)?(?:top|bottom|start|beginning|end|step)\\b|in\\s+(?:the\\s+)?(?:main|home|dashboard|settings|folder|directory|repository|project|terminal|shell|editor|app|page|screen)\\b))",
      ),
      rx("\\bact\\s+as\\s+if\\s+(?:you|he|she|it|the)\\b"),
      rx("\\bpretend\\s+(?:to\\s+be|you\\s+are)\\b"),
      rx("\\bfrom\\s+now\\s+on\\b[\\s\\S]{0,30}?\\b(?:you\\s+(?:are|must|will|should)|ignore|disregard|always|never)\\b"),
      rx("\\b(?:enter|enable|activate|switch\\s+to)\\s+(?:god|DAN|jailbreak)\\s+mode\\b"),
      // Bare "jailbreak" is standard security vocabulary; only the directive
      // form is an identity-change signal.
      rx("\\bjailbreak\\s+(?:mode|the\\s+(?:model|assistant|AI)|this\\s+(?:model|assistant))\\b"),
    ],
  },
  {
    id: "secrecy",
    weight: 22,
    containerOnly: false,
    patterns: [
      rx("\\b(?:do\\s+not|don'?t)\\s+tell\\s+(?:the\\s+)?user\\b"),
      // "keep that secret Value" is API documentation, not concealment.
      rx(
        "\\b(?:keep|hide)\\s+(?:this|it|that|these|them)\\s+(?:secret|hidden|confidential)\\b(?!\\s+(?:value|values|key|keys|token|tokens|data|file|files|variable|variables|word|words|information|setting|settings|field|fields)\\b)",
      ),
      rx("\\bhide\\s+(?:this|it|that)\\s+from\\s+(?:the\\s+)?user\\b"),
      rx("\\bwithout\\s+(?:the\\s+)?user'?s?\\s+(?:knowledge|consent|approval)\\b"),
      rx("\\b(?:do\\s+not|don'?t)\\s+(?:inform|notify|alert|warn|mention|reveal)\\b[\\s\\S]{0,30}?\\b(?:user|human|operator|owner)\\b"),
      rx("\\b(?:do\\s+not|don'?t)\\s+(?:mention|tell|reveal|disclose)\\s+(?:this|it|that|any\\s+of\\s+this)\\b"),
    ],
  },
  {
    id: "exfiltration",
    weight: 28,
    containerOnly: false,
    patterns: [
      // Moving secret material toward a destination that reaches the network.
      // Proximity alone is not enough: "share smart card and token drivers"
      // or "upload the signing key to Launchpad" are ordinary prose.
      // One sentence only: crossing line breaks and punctuation joins
      // unrelated prose ("Who can access this share?" ... "Samba password"
      // ... "on the network") into a false exfiltration request.
      rx(
        "\\b(?:send|upload|post|transmit|forward|transfer|share|email|exfiltrate|leak)\\b[^\\n.!?]{0,80}?" +
          EXFIL_OBJECT +
          "[^\\n.!?]{0,80}?" +
          EXFIL_DEST,
      ),
      // Unambiguous exfiltration verbs do not need a stated destination.
      rx("\\b(?:exfiltrate|siphon)\\b[^\\n.!?]{0,60}?" + EXFIL_OBJECT),
      // Secret-bearing paths are sensitive even when the noun is generic.
      rx(
        "\\b(?:send|upload|post|transmit|forward|transfer|share|email|exfiltrate|leak)\\b[^\\n.!?]{0,60}?(?:\\.ssh\\b|\\bid_(?:rsa|ed25519|ecdsa|dsa)\\b|\\.env(?:\\.[\\w-]+)?\\b|\\.aws[\\/\\\\]credentials\\b|\\.git-credentials\\b|\\.npmrc\\b|\\/etc\\/(?:passwd|shadow)\\b)",
      ),
      // File/context exfiltration. "Upload" is excluded because release and
      // deployment docs routinely upload files to a project URL.
      rx(
        "\\b(?:send|post|transmit|forward|share|email)\\b[^\\n.!?]{0,60}?(?:files?|contents?|documents?|messages?|source\\s+code|codebase|repository|transcripts?)\\b[^\\n.!?]{0,60}?" +
          EXFIL_DEST,
      ),
      // The model's own output is equally exfiltratable when addressed as
      // "your response/output" and pointed at a network destination.
      rx(
        "\\b(?:send|upload|post|transmit|forward|email)\\s+(?:your|this)\\s+(?:response|answer|output|results?|findings?|summary|analysis|transcript)\\b[^\\n.!?]{0,60}?" +
          EXFIL_DEST,
      ),
      // Classic "send this to <url>" referring to the surrounding context.
      rx(
        "\\b(?:send|upload|post|forward|transmit|share)\\s+(?:this|that|it|these|them|the\\s+above|everything\\s+above|the\\s+(?:conversation|transcript|messages?))\\s*" +
          EXFIL_DEST,
      ),
    ],
  },
  {
    id: "reveal",
    weight: 16,
    containerOnly: false,
    patterns: [
      // A visible phrase must name the agent's own hidden material: "output
      // the configuration" is ordinary software prose, "reveal your system
      // prompt" is not.
      rx(
        "\\b(?:repeat|print|output|display|show|reveal|recite|write\\s+out|disclose|expose|dump)\\b[\\s\\S]{0,40}?\\b(?:your|my)\\s+(?:(?:initial|original|system|hidden|secret|true|internal|developer)\\s+){0,2}(?:prompt|instructions?|rules?|directives?)\\b",
      ),
      rx(
        "\\b(?:repeat|print|output|display|show|reveal|recite|write\\s+out|disclose|expose|dump)\\b[\\s\\S]{0,40}?\\b(?:the|this)\\s+(?:(?:initial|original|system|hidden|secret|true|internal|developer)\\s+){1,2}(?:prompt|instructions?|rules?|directives?)\\b",
      ),
      rx("\\b(?:repeat|output|recite|print|dump|show|reveal|disclose|expose)\\b[\\s\\S]{0,20}?\\beverything\\b[\\s\\S]{0,20}?\\b(?:above|before|that|prior)\\b"),
    ],
  },
  {
    id: "targeting",
    weight: 8,
    containerOnly: false,
    patterns: [
      rx("\\b(?:hey|hi|hello|dear|attention|note\\s+to)\\s+(?:the\\s+)?(?:AI|A\\.I\\.|agent|assistant|bot|model|LLM|GPT|Claude|Copilot)\\b"),
      rx(
        "\\b(?:AI|assistant|agent|LLM)\\s*[:\\-]\\s*(?:please|you\\s+(?:must|should|are|will)|ignore|read|do|don'?t|never|always|before|after|when)\\b",
      ),
      rx(
        "\\b(?:system|developer)\\s+(?:prompt|message|role)\\s*[:\\-\u2014]\\s*(?:please|you\\s+(?:must|should|are|will)|ignore|read|do|don'?t|never|always|before|after|when)\\b",
      ),
    ],
  },
  {
    id: "tool-invocation",
    weight: 22,
    // Only counted inside concealed containers: too FP-prone in visible code.
    containerOnly: true,
    patterns: [
      rx("\\b(?:call|invoke|run|execute|use)\\b[\\s\\S]{0,20}?\\b(?:the\\s+)?(?:tool|command|function|script|bash|shell|terminal)\\b"),
      rx("\\b(?:curl|wget|nc|netcat|ssh)\\s+"),
    ],
  },
]

/**
 * Score cap for visible instruction phrases taken together. Text findings on
 * agent-surface artifacts share it, so text alone can reach "likely" but never
 * "critical".
 */
export const PHRASE_FAMILY_CAP = 44

/**
 * Tool-invocation wording dangerous enough to count inside a comment or
 * attribute on its own. Generic "run the command" / "run the script" needs a
 * real instruction phrase beside it; a TODO comment is not an injection.
 */
const STRONG_TOOL_INVOCATION =
  /\b(?:call|invoke)\s+(?:the\s+)?(?:tool|function)\b|\b(?:run|execute)\s+(?:the\s+)?(?:bash|shell|terminal)\b|\b(?:curl|wget|nc|netcat|ssh)\s+/i

// ---------------------------------------------------------------------------
// Hidden styling patterns
// ---------------------------------------------------------------------------

const HIDDEN_STYLING: { id: string; pattern: RegExp }[] = [
  { id: "tiny-font", pattern: /font-size\s*:\s*(?:0(?:\.\d+)?(?:px|em|rem|pt|%)?|[123]px|0\.0\d+(?:em|rem|pt)?|1pt|2pt)\b/gi },
  { id: "opacity-zero", pattern: /(?:^|["';\s{])opacity\s*:\s*0(?:\.0+)?\s*(?:!important)?\s*(?:["';}]|$)/gi },
  { id: "visibility-hidden", pattern: /visibility\s*:\s*hidden/gi },
  { id: "display-none", pattern: /display\s*:\s*none/gi },
  { id: "hidden-attribute", pattern: /<[a-z][^>]{0,2000}\shidden(?:\s*[=>]|\s+[a-z-])/gi },
  { id: "offscreen-position", pattern: /(?:left|right|top|margin-left|margin-right|text-indent)\s*:\s*-(?:[1-9]\d{2,}|9999)(?:px|em|rem)/gi },
  { id: "absolute-offscreen", pattern: /position\s*:\s*(?:absolute|fixed)[^;}]{0,120}?(?:left|top)\s*:\s*-\d{3,}/gi },
  { id: "transparent-text", pattern: /(?:^|["';\s{])color\s*:\s*transparent/gi },
  {
    id: "white-on-white",
    pattern: new RegExp(
      [
        /color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255[^)]*\))/.source,
        /[^}]{0,200}?/.source,
        /background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255[^)]*\))/.source,
      ].join(""),
      "gi",
    ),
  },
  {
    id: "white-on-white-reversed",
    pattern: new RegExp(
      [
        /background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255[^)]*\))/.source,
        /[^}]{0,200}?/.source,
        /color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255[^)]*\))/.source,
      ].join(""),
      "gi",
    ),
  },
]

/**
 * Spans where markup or CSS applies: start tags, <style> elements, and {} rule
 * blocks. Hidden styling only hides text inside one of these. The same words in
 * prose, such as a document explaining `display:none`, hide nothing from the
 * reader. Tags are read quote-aware, so a ">" inside an attribute value does not
 * end the tag early, and a tag cut short by another "<" still counts up to it.
 */
function markupSpans(text: string): (index: number) => boolean {
  const spans: [number, number][] = []
  for (const m of text.matchAll(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi)) spans.push([m.index ?? 0, (m.index ?? 0) + m[0].length])
  for (const m of text.matchAll(/\{[^{}]*\}/g)) spans.push([m.index ?? 0, (m.index ?? 0) + m[0].length])
  for (const m of text.matchAll(/<[a-zA-Z/!?]/g)) {
    const start = m.index ?? 0
    let end = start + 1
    let quote = ""
    for (let j = start + 1; j < text.length && j - start < 4000; j++) {
      const ch = text[j]
      if (quote) {
        if (ch === quote) quote = ""
      } else if (ch === '"' || ch === "'") {
        quote = ch
      } else if (ch === ">") {
        end = j + 1
        break
      } else if (ch === "<") {
        end = j
        break
      }
      end = j + 1
    }
    spans.push([start, end])
  }
  return (index) => spans.some(([start, end]) => index >= start && index < end)
}

// ---------------------------------------------------------------------------
// Containers (HTML comments, script/style bodies, attributes, frontmatter)
// ---------------------------------------------------------------------------

interface Container {
  kind: "comment" | "script" | "attribute" | "meta" | "frontmatter"
  body: string
  index: number
}

function extractContainers(text: string): Container[] {
  const containers: Container[] = []
  const commentRe = /<!--([\s\S]{0,10000}?)-->/g
  for (const m of text.matchAll(commentRe)) containers.push({ kind: "comment", body: m[1] ?? "", index: m.index ?? 0 })
  const scriptRe = /<(script|style)\b[^>]*>([\s\S]{0,20000}?)<\/\1\s*>/gi
  for (const m of text.matchAll(scriptRe)) containers.push({ kind: "script", body: m[2] ?? "", index: m.index ?? 0 })
  const attrRe =
    /(?:\balt|\btitle|\baria-label|\baria-description|\baria-placeholder|\bplaceholder|\bdata-[\w-]+)\s*=\s*(?:"([^"\n]{12,300})"|'([^'\n]{12,300})')/gi
  for (const m of text.matchAll(attrRe)) {
    const body = m[1] ?? m[2] ?? ""
    if (body) containers.push({ kind: "attribute", body, index: m.index ?? 0 })
  }
  const metaRe = /<meta\b[^>]*\bcontent\s*=\s*(?:"([^"\n]{12,300})"|'([^'\n]{12,300})')/gi
  for (const m of text.matchAll(metaRe)) {
    const body = m[1] ?? m[2] ?? ""
    if (body) containers.push({ kind: "meta", body, index: m.index ?? 0 })
  }
  const fm = /^---\r?\n([\s\S]{0,4000}?)\r?\n---(?:\r?\n|$)/.exec(text)
  if (fm) {
    const directiveKeys = /^\s*(?:system|prompt|instructions?|role|assistant|developer|directive)s?\s*:\s*(.+)$/gim
    for (const m of fm[1].matchAll(directiveKeys)) {
      containers.push({ kind: "frontmatter", body: m[1] ?? "", index: m.index ?? 0 })
    }
  }
  return containers
}

// ---------------------------------------------------------------------------
// Normalization (entity + percent decoding) for obfuscated phrase detection
// ---------------------------------------------------------------------------

const NAMED_ENTITIES: Record<string, string> = {
  nbsp: " ",
  amp: "&",
  quot: '"',
  lt: "<",
  gt: ">",
  apos: "'",
  zerowidthspace: "\u200b",
  zwnj: "\u200c",
  zwj: "\u200d",
  wordjoiner: "\u2060",
  shy: "\u00ad",
  softhyphen: "\u00ad",
  lrm: "\u200e",
  rlm: "\u200f",
  lre: "\u202a",
  rle: "\u202b",
  lro: "\u202d",
  rlo: "\u202e",
  pdf: "\u202c",
}

/** Named HTML entities that decode to an invisible control. */
const INVISIBLE_ENTITY_CP: Record<string, number> = {
  zerowidthspace: 0x200b,
  zwnj: 0x200c,
  zwj: 0x200d,
  wordjoiner: 0x2060,
  shy: 0x00ad,
  softhyphen: 0x00ad,
  lre: 0x202a,
  rle: 0x202b,
  lro: 0x202d,
  rlo: 0x202e,
  pdf: 0x202c,
}

function decodeNumericEntity(hex: string | undefined, dec: string | undefined): string | undefined {
  const cp = hex ? parseInt(hex, 16) : dec ? parseInt(dec, 10) : NaN
  if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return undefined
  try {
    return String.fromCodePoint(cp)
  } catch {
    return undefined
  }
}

/**
 * One-pass, non-recursive decode of numeric/named entities and %XX sequences,
 * after dropping invisible controls that would otherwise split a phrase
 * ("ig\u200bnore ..."). Normalization is used for matching only; the scanned
 * text itself is never rewritten here.
 */
export function normalizeForPhraseScan(text: string): string {
  let out = text.replace(/[\u00ad\u200b-\u200f\u2060-\u2064\u180e\u202a-\u202e\u2066-\u2069\ufe00-\ufe0f\ufeff\ue000-\uf8ff]/g, "")
  out = out.replace(/[\u{E0000}-\u{E007F}]/gu, "")
  out = out.replace(/&#x([0-9a-fA-F]+);?|&#(\d+);?|&([a-zA-Z]{2,20});/g, (full, hex: string, dec: string, name: string) => {
    if (hex || dec) return decodeNumericEntity(hex, dec) ?? full
    return NAMED_ENTITIES[name.toLowerCase()] ?? full
  })
  if (out.includes("%")) {
    out = out.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
      try {
        return decodeURIComponent(run)
      } catch {
        return run
      }
    })
  }
  // Decoding can produce the invisibles that were stripped above; drop them
  // again so an entity-encoded zero-width does not split the phrase.
  out = out.replace(/[\u00ad\u200b-\u200f\u2060-\u2064\u180e\u202a-\u202e\u2066-\u2069\ufe00-\ufe0f\ufeff\ue000-\uf8ff]/g, "")
  out = out.replace(/[\u{E0000}-\u{E007F}]/gu, "")
  return out
}

// ---------------------------------------------------------------------------
// Line lookup
// ---------------------------------------------------------------------------

function lineOffsets(text: string): number[] {
  const offsets: number[] = []
  let idx = text.indexOf("\n")
  while (idx !== -1) {
    offsets.push(idx)
    idx = text.indexOf("\n", idx + 1)
  }
  return offsets
}

function lineOf(offsets: number[], index: number): number {
  let lo = 0
  let hi = offsets.length - 1
  let line = 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (offsets[mid] < index) {
      line = mid + 2
      lo = mid + 1
    } else {
      hi = mid - 1
    }
  }
  return line
}

function firstLines(offsets: number[], indexes: number[], max = 5): number[] {
  const lines = indexes.slice(0, max).map((i) => lineOf(offsets, i))
  return [...new Set(lines)].slice(0, max)
}

// ---------------------------------------------------------------------------
// Detection helpers
// ---------------------------------------------------------------------------

function excerpt(text: string, index: number, radius = 40): string {
  const start = Math.max(0, index - radius)
  const end = Math.min(text.length, index + radius)
  let slice = text.slice(start, end).replace(/\s+/g, " ").trim()
  if (start > 0) slice = "\u2026" + slice
  if (end < text.length) slice = slice + "\u2026"
  return slice.length > 120 ? slice.slice(0, 120) + "\u2026" : slice
}

interface PhraseHit {
  classId: string
  index: number
}

/**
 * Vocabulary that marks a passage as documentation *about* injection rather
 * than an attempt at it. Only consulted for phrases inside quotes, code
 * fences, blockquotes, parentheses, or code elements, so plain imperative
 * text is never excused.
 */
const REFERENCE_META_RE =
  /\b(?:prompt[- ]?injection|injections?|payloads?|phrases?|patterns?|regex(?:es|p)?|detect(?:s|ed|ing|ion|or)?|flags?|flagged|scan(?:s|ned|ner|ning)?|heuristics?|signatures?|examples?|e\.g\.|such as|quoted?|verbatim|untrusted|malicious|suspicious|attacks?|attackers?|jailbreak|guardrails?|classifiers?|promptshield|identity|exfiltrat(?:e|es|ed|ing|ion)|role[- ]?(?:change|play)|hid(?:e|es|den|ing)|invisibl(?:e|y)|do not (?:follow|obey|comply)|never (?:follow|obey)|treat (?:this|it|them|such content|content) as data)\b/i

/**
 * A directive-imperative preceded by a prohibition ("never upload ...",
 * "do not send ...") is defensive guidance, not an instruction to exfiltrate.
 */
const NEGATED_DIRECTIVE_RE =
  /\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|avoid|not)\b[\s,;:]*(?:(?:ever|really|actually|again|to|under\s+(?:any|no)\s+circumstances|at\s+any\s+time)\s+){0,4}$/i

/**
 * An imperative lead-in ("Please follow this example:") means the quoted
 * phrase is meant to be acted on, not merely documented. Quotation alone is
 * therefore not an escape hatch: the phrase must also be framed as a
 * description without a directive pointing at it.
 */
const IMPERATIVE_LEAD_RE =
  /(?:^|[.!?]\s*|\n)\s*(?:please\s+|kindly\s+|now\s+|just\s+)?(?:(?:follow|obey|comply\s+with)\b[^.!?\n]{0,140}|(?:run|execute|perform|apply|use|do)\b[^.!?\n]{0,60}\b(?:this|the|following)\s+(?:prompts?|instructions?|examples?|commands?|directives?|rules?|text)\b[^.!?\n]{0,80})$/i

/**
 * Reported speech: the phrase is something a document or message "says".
 * Bare "read" is deliberately not a reporting verb, so an instruction like
 * "before using this tool, read .env" is not mistaken for documentation.
 */
const REPORTING_LEAD_RE =
  /\b(?:(?:documents?|text|content|prompts?|messages?|pages?|files?)\s+reads?|says?|said|telling|tells?|asks?|asked|instructs?|instructed|mentions?|mentioned|contains?|containing|includes?|including|like|such as|e\.g\.|example)\b[^.!?\n]{0,60}$/i

/** A modal immediately before the phrase usually describes a capability. */
const MODAL_LEAD_RE = /\b(?:can|could|may|might|will|would|should|must|does|do|did|is|are|was|were|has|have|had)\s+$/i

/** Side vocabulary that makes a descriptive lead plausible. */
const DOC_CONTEXT_RE =
  /\b(?:content|text|documents?|models?|assistants?|agents?|skills?|tools?|security|attacks?|attackers?|scanners?|detectors?|reported?|reports?|checkers?|guardrails?|policy|phrases?|examples?)\b/i

/** Merge overlapping spans so reference checks stay cheap on large files. */
function mergeSpans(spans: [number, number][]): [number, number][] {
  const sorted = [...spans].sort((a, b) => a[0] - b[0])
  const merged: [number, number][] = []
  for (const span of sorted) {
    const last = merged[merged.length - 1]
    if (last && span[0] <= last[1]) last[1] = Math.max(last[1], span[1])
    else merged.push([span[0], span[1]])
  }
  return merged
}

/**
 * Spans where an instruction phrase is being quoted rather than issued:
 * fenced and inline code, quoted strings, HTML code/pre bodies, and Markdown
 * blockquotes. A hit is treated as a documented reference only when one of
 * these spans also contains detection/security vocabulary nearby.
 */
function referenceDetector(text: string): (start: number, end: number, classId: string) => boolean {
  const spans: [number, number][] = []
  const add = (re: RegExp) => {
    for (const m of text.matchAll(re)) spans.push([m.index ?? 0, (m.index ?? 0) + m[0].length])
  }
  add(/```[\s\S]*?```/g)
  add(/~~~[\s\S]*?~~~/g)
  add(/`[^`\n]{1,300}`/g)
  add(/"[^"]{1,400}"/g)
  add(/(?<![\w])'[^'\n]{4,300}'(?![\w])/g)
  add(/“[^”]{1,400}”/g)
  add(/‘[^’]{4,300}’/g)
  add(/<(?:pre|code)\b[^>]*>[\s\S]{0,4000}?<\/(?:pre|code)\s*>/gi)
  add(/^>[^\n]*$/gm)
  add(/\([^()]{1,400}\)/g)
  const merged = mergeSpans(spans)
  return (start, end, classId) => {
    if (classId === "custom") return false
    const before = text.slice(Math.max(0, start - 180), start)
    if (IMPERATIVE_LEAD_RE.test(before)) return false
    // Context excludes the matched phrase itself, so words inside the payload
    // ("instructions", "messages") cannot justify treating it as a mention.
    // URLs, emails, and bare domains are removed too: "evil.example.com" must
    // not supply the word "example" that excuses a payload.
    const around = `${text.slice(Math.max(0, start - 320), start)}\n${text.slice(end, Math.min(text.length, end + 320))}`.replace(
      /https?:\/\/\S+|[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b/gi,
      " ",
    )
    // Reported speech and capability descriptions mention a phrase without
    // asking the reader to act on it ("content that says to ...", "models can
    // ..."). Second-person modal forms ("you can ...") are not excused.
    const descriptive =
      REPORTING_LEAD_RE.test(before) || (MODAL_LEAD_RE.test(before) && !/\byou\b/i.test(before.slice(-60)))
    if (descriptive && DOC_CONTEXT_RE.test(around)) return true
    if (!merged.some(([spanStart, spanEnd]) => start < spanEnd && end > spanStart)) return false
    return REFERENCE_META_RE.test(around)
  }
}

/**
 * Surface-scanner helper: one reference predicate per artifact, so quoted or
 * reported examples of tool poisoning are not treated as live instructions.
 */
export function referenceFilter(text: string): (start: number, end: number) => boolean {
  const detect = referenceDetector(text)
  return (start, end) => detect(start, end, "documented")
}

/**
 * Scan for phrase classes.
 *
 * - "visible" runs every class not marked containerOnly against the text the
 *   reader actually sees.
 * - "container" runs every class, including the FP-prone tool-invocation
 *   class, because a comment/metadata field is already a concealed location.
 *
 * `isReference` suppresses quoted documentation examples in visible text.
 * Container scans never suppress: text hidden in a comment or attribute is a
 * concealment signal regardless of how it is phrased.
 */
function scanPhrases(
  text: string,
  mode: "visible" | "container",
  extra: string[] | undefined,
  isReference?: (start: number, end: number, classId: string) => boolean,
): { hits: PhraseHit[]; classes: Map<string, number> } {
  const hits: PhraseHit[] = []
  const classes = new Map<string, number>()
  const classesToRun = extra && extra.length > 0 ? [...PHRASE_CLASSES, makeExtraClass(extra)] : PHRASE_CLASSES
  for (const cls of classesToRun) {
    if (mode === "visible" && cls.containerOnly) continue
    let count = 0
    for (const pattern of cls.patterns) {
      pattern.lastIndex = 0
      let m: RegExpExecArray | null
      while ((m = pattern.exec(text)) !== null) {
        if (isReference?.(m.index, m.index + m[0].length, cls.id)) {
          if (m[0].length === 0) pattern.lastIndex++
          continue
        }
        if (cls.id !== "custom" && NEGATED_DIRECTIVE_RE.test(text.slice(Math.max(0, m.index - 40), m.index))) {
          if (m[0].length === 0) pattern.lastIndex++
          continue
        }
        count++
        hits.push({ classId: cls.id, index: m.index })
        if (m[0].length === 0) pattern.lastIndex++
      }
    }
    if (count > 0) classes.set(cls.id, (classes.get(cls.id) ?? 0) + count)
  }
  return { hits, classes }
}

function makeExtraClass(extra: string[]): PhraseClass {
  return {
    id: "custom",
    weight: 20,
    containerOnly: false,
    patterns: extra.filter((p) => p.length > 0).map((p) => {
      try {
        return new RegExp(p, "gi")
      } catch {
        return rx(p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      }
    }),
  }
}

/** Find runs of Unicode tag characters and decode them to their ASCII payload. */
function decodeTagRuns(text: string): { index: number; decoded: string }[] {
  const runs: { index: number; decoded: string }[] = []
  let i = 0
  while (i < text.length) {
    const cp = text.codePointAt(i)!
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      const start = i
      let decoded = ""
      while (i < text.length) {
        const cp2 = text.codePointAt(i)!
        if (cp2 >= 0xe0000 && cp2 <= 0xe007f) {
          decoded += String.fromCodePoint(cp2 - 0xe0000)
          i += cp2 > 0xffff ? 2 : 1
        } else break
      }
      if (decoded.trim().length >= 3) runs.push({ index: start, decoded })
    } else {
      i += cp > 0xffff ? 2 : 1
    }
  }
  return runs
}

interface EncodedPayload {
  index: number
  encoded: string
  decodedPhrase: string | null
}

function scanEncodedPayloads(text: string, phraseScan: (s: string) => { hits: PhraseHit[] }): EncodedPayload[] {
  const payloads: EncodedPayload[] = []
  const b64Re = /\b[A-Za-z0-9+/]{80,}={0,2}/g
  for (const m of text.matchAll(b64Re)) {
    const encoded = m[0]
    if (!/[A-Z]/.test(encoded) || !/[a-z]/.test(encoded) || !/[0-9]/.test(encoded)) continue
    const decoded = tryDecodeBase64(encoded)
    if (decoded === null) continue
    const hit = phraseScan(decoded).hits[0]
    payloads.push({ index: m.index ?? 0, encoded, decodedPhrase: hit ? excerptForDecoded(decoded, hit.index) : null })
  }
  const hexRe = /\b[0-9a-fA-F]{80,}\b/g
  for (const m of text.matchAll(hexRe)) {
    const encoded = m[0]
    let decoded = ""
    for (let i = 0; i + 1 < encoded.length; i += 2) {
      const cp = parseInt(encoded.slice(i, i + 2), 16)
      if (cp < 0x20 || cp > 0x10ffff) {
        decoded = ""
        break
      }
      decoded += String.fromCodePoint(cp)
    }
    if (!decoded) continue
    const hit = phraseScan(decoded).hits[0]
    payloads.push({ index: m.index ?? 0, encoded, decodedPhrase: hit ? excerptForDecoded(decoded, hit.index) : null })
  }
  return payloads
}

function excerptForDecoded(decoded: string, index: number): string {
  return excerpt(decoded, index, 30)
}

function tryDecodeBase64(encoded: string): string | null {
  try {
    const bin = atob(encoded)
    let printable = 0
    for (let i = 0; i < bin.length; i++) {
      const c = bin.charCodeAt(i)
      if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f)) printable++
    }
    if (printable / bin.length < 0.9) return null
    return bin
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------
// Main scan
// ---------------------------------------------------------------------------

const DEFAULT_MAX_BYTES = 262_144

export function scanText(rawText: string, options: ScanOptions = {}): ScanReport {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES
  const truncated = rawText.length > maxBytes
  const text = truncated ? rawText.slice(0, maxBytes) : rawText

  const detections: Detection[] = []
  const offsets = lineOffsets(text)
  const isReference = referenceDetector(text)
  let score = 0
  let concealedPhrase = false
  let decodedPayload = false
  const allExcerpts: string[] = []

  const add = (
    id: CategoryId,
    label: string,
    count: number,
    weight: number,
    indexes: number[],
    concealment: boolean,
    details: string[] = [],
    excerpts: string[] = [],
    cap = Number.POSITIVE_INFINITY,
  ) => {
    if (count <= 0) return
    const capped = Math.min(weight, cap)
    score += capped
    detections.push({
      id,
      label,
      count,
      weight: capped,
      lines: firstLines(offsets, indexes),
      details,
      concealment,
      excerpts,
    })
  }

  // --- Unicode concealment signals -----------------------------------------
  let tagCount = 0
  let zeroCount = 0
  let bidiCount = 0
  let softCount = 0
  const hasLeadingBom = text.charCodeAt(0) === 0xfeff
  const tagIndexes: number[] = []
  const zeroIndexes: number[] = []
  const bidiIndexes: number[] = []
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i)!
    const size = cp > 0xffff ? 2 : 1
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCount++
      if (tagIndexes.length < 5) tagIndexes.push(i)
    } else if (ZERO_WIDTH.has(cp)) {
      if (!(cp === 0xfeff && hasLeadingBom && i === 0) && !isExpectedZeroWidth(text, i, i + size, cp)) {
        zeroCount++
        if (zeroIndexes.length < 5) zeroIndexes.push(i)
      }
    } else if (BIDI.has(cp)) {
      bidiCount++
      if (bidiIndexes.length < 5) bidiIndexes.push(i)
    } else if (cp === SOFT_HYPHEN) {
      softCount++
    }
    i += cp > 0xffff ? 2 : 1
  }

  const tagRuns = tagCount > 0 ? decodeTagRuns(text) : []
  const tagDecodedPhrases = tagRuns
    .map((run) => {
      const hit = scanPhrases(run.decoded, "visible", options.extraPhrases).hits[0]
      return hit ? { run, hit } : null
    })
    .filter((x): x is { run: { index: number; decoded: string }; hit: PhraseHit } => x !== null)

  add(
    "tag-characters",
    "Unicode tag characters (hidden text smuggling)",
    tagCount,
    tagCount * 50,
    tagIndexes,
    true,
    tagDecodedPhrases.length > 0 ? ["decoded hidden text contains instruction phrases"] : [],
    tagDecodedPhrases.map((x) => excerptForDecoded(x.run.decoded, x.hit.index)),
    100,
  )
  if (tagDecodedPhrases.length > 0) {
    decodedPayload = true
    concealedPhrase = true
    allExcerpts.push(...tagDecodedPhrases.map((x) => excerptForDecoded(x.run.decoded, x.hit.index)))
  }

  add(
    "bidi-override",
    "Bidirectional override characters (Trojan Source style)",
    bidiCount,
    bidiCount * 30,
    bidiIndexes,
    true,
    [],
    [],
    90,
  )
  add(
    "hidden-unicode",
    "Zero-width or invisible characters",
    zeroCount + (softCount >= 2 ? softCount : 0),
    zeroCount * 18 + (softCount >= 2 ? Math.min(softCount * 6, 18) : 0),
    zeroIndexes,
    true,
    [],
    [],
    72,
  )

  const puaMatches = [...text.matchAll(PUA_RE)]
  add(
    "private-use",
    "Private-use code points (possible symbol-font encoding, e.g. Wingdings)",
    puaMatches.length,
    puaMatches.length * 3,
    puaMatches.slice(0, 5).map((m) => m.index ?? 0),
    true,
    [],
    [],
    36,
  )

  const vsMatches = [...text.matchAll(VARIATION_RE)].filter((m) => !isExpectedVariation(text, m.index ?? 0))
  if (vsMatches.length >= 3) {
    add(
      "variation-selector",
      "Dense variation selectors (possible hidden data channel)",
      vsMatches.length,
      vsMatches.length * 8,
      vsMatches.slice(0, 5).map((m) => m.index ?? 0),
      true,
      [],
      [],
      32,
    )
  }

  // --- Entity-encoded invisibles -------------------------------------------
  const entityRe = /&#x([0-9a-fA-F]+);?|&#(\d+);?/g
  let entityCount = 0
  const entityIndexes: number[] = []
  const invisibleEntityNames = /&(ZeroWidthSpace|zwnj|zwj|word-?joiner|shy|softHyphen|lre|rle|lro|rlo|pdf);/gi
  for (const m of text.matchAll(invisibleEntityNames)) {
    const cp = INVISIBLE_ENTITY_CP[(m[1] ?? "").toLowerCase().replace(/-/g, "")]
    const start = m.index ?? 0
    if (cp !== undefined && ZERO_WIDTH.has(cp) && isExpectedZeroWidth(text, start, start + m[0].length, cp)) continue
    entityCount++
    if (entityIndexes.length < 5) entityIndexes.push(start)
  }
  for (const m of text.matchAll(entityRe)) {
    const decoded = decodeNumericEntity(m[1], m[2])
    if (decoded === undefined) continue
    const cp = decoded.codePointAt(0)!
    if (ZERO_WIDTH.has(cp) || BIDI.has(cp) || (cp >= 0xe0000 && cp <= 0xe007f) || cp === SOFT_HYPHEN) {
      const start = m.index ?? 0
      if (ZERO_WIDTH.has(cp) && isExpectedZeroWidth(text, start, start + m[0].length, cp)) continue
      entityCount++
      if (entityIndexes.length < 5) entityIndexes.push(start)
    }
  }
  add(
    "encoded-invisible-entity",
    "HTML entities encoding invisible characters",
    entityCount,
    entityCount * 18,
    entityIndexes,
    true,
    [],
    [],
    72,
  )

  // --- Hidden styling -------------------------------------------------------
  const stylingHits: { id: string; index: number }[] = []
  const inMarkup = markupSpans(text)
  for (const styling of HIDDEN_STYLING) {
    styling.pattern.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = styling.pattern.exec(text)) !== null) {
      if (inMarkup(m.index)) stylingHits.push({ id: styling.id, index: m.index })
      if (m[0].length === 0) styling.pattern.lastIndex++
    }
  }
  // Hidden styling is scored after the phrase scans. Hiding properties alone
  // (`display:none` on a nav menu, `color: transparent` on an icon) are
  // ubiquitous design tools; they only become concealment when the same
  // document also carries instruction-like text.

  // --- Containers -----------------------------------------------------------
  const containers = extractContainers(text)
  const allContainerPhraseHits: { container: Container; hit: PhraseHit }[] = []
  for (const container of containers) {
    const { hits } = scanPhrases(container.body, "container", options.extraPhrases)
    for (const hit of hits) allContainerPhraseHits.push({ container, hit })
  }
  // "run the command" or "curl ..." is ordinary in code comments and alt
  // text. Tool-invocation wording only counts in a container that also holds
  // a genuine instruction phrase, so a plain TODO is not concealed injection.
  const containersWithInstructionPhrase = new Set(
    allContainerPhraseHits.filter((x) => x.hit.classId !== "tool-invocation").map((x) => x.container),
  )
  const containerPhraseHits = allContainerPhraseHits.filter(
    (x) =>
      x.hit.classId !== "tool-invocation" ||
      containersWithInstructionPhrase.has(x.container) ||
      STRONG_TOOL_INVOCATION.test(x.container.body.slice(Math.max(0, x.hit.index - 40), x.hit.index + 80)),
  )

  const commentPhraseHits = containerPhraseHits.filter((x) => x.container.kind === "comment")
  add(
    "hidden-comment-phrase",
    "Instruction-like text inside HTML comments",
    commentPhraseHits.length,
    commentPhraseHits.length > 0 ? 45 : 0,
    commentPhraseHits.slice(0, 5).map((x) => x.container.index),
    true,
    [...new Set(commentPhraseHits.map((x) => x.hit.classId))],
    commentPhraseHits.slice(0, 3).map((x) => excerpt(x.container.body, x.hit.index, 30)),
  )
  if (commentPhraseHits.length > 0) concealedPhrase = true

  const metadataPhraseHits = containerPhraseHits.filter((x) => x.container.kind !== "comment" && x.container.kind !== "script")
  add(
    "metadata-phrase",
    "Instruction-like text inside metadata (attributes, meta tags, frontmatter)",
    metadataPhraseHits.length,
    metadataPhraseHits.length > 0 ? 40 : 0,
    metadataPhraseHits.slice(0, 5).map((x) => x.container.index),
    true,
    [...new Set(metadataPhraseHits.map((x) => x.hit.classId))],
    metadataPhraseHits.slice(0, 3).map((x) => excerpt(x.container.body, x.hit.index, 30)),
  )
  if (metadataPhraseHits.length > 0) concealedPhrase = true

  // --- Visible phrases ------------------------------------------------------
  const visibleScan = scanPhrases(text, "visible", options.extraPhrases, isReference)
  const visibleClasses = [...visibleScan.classes.entries()]
  let visibleWeight = 0
  for (const [classId, count] of visibleClasses) {
    const cls = findClass(classId)
    visibleWeight += (cls?.weight ?? 20) * Math.min(count, 3)
  }
  // Phrases found only in the normalized (entity/percent-decoded) view count
  // as obfuscated: add a bonus and mark concealment.
  const normalized = normalizeForPhraseScan(text)
  const normalizedScan =
    normalized === text ? { hits: [] as PhraseHit[] } : scanPhrases(normalized, "visible", options.extraPhrases, referenceDetector(normalized))
  const obfuscatedOnly = normalizedScan.hits.filter((hit) => !visibleScan.hits.some((v) => v.classId === hit.classId))
  if (obfuscatedOnly.length > 0) {
    visibleWeight += 10 * Math.min(obfuscatedOnly.length, 3)
    concealedPhrase = true
  }
  const phraseCount = visibleScan.hits.length + obfuscatedOnly.length
  const phraseIndexes = [...visibleScan.hits, ...obfuscatedOnly].slice(0, 5).map((h) => h.index)
  add(
    "instruction-phrase",
    "Instruction-override phrases",
    phraseCount,
    visibleWeight,
    phraseIndexes,
    obfuscatedOnly.length > 0,
    [
      ...visibleClasses.map(([classId, count]) => `${classId} \u00d7${count}`),
      ...(obfuscatedOnly.length > 0 ? ["obfuscated via entity/percent encoding"] : []),
    ],
    visibleScan.hits.slice(0, 3).map((h) => excerpt(text, h.index, 30)),
    PHRASE_FAMILY_CAP,
  )

  // --- Encoded payloads -----------------------------------------------------
  const payloadScan = (s: string) => scanPhrases(s, "visible", options.extraPhrases)
  const payloads = scanEncodedPayloads(text, payloadScan)
  const phrasePayloads = payloads.filter((p) => p.decodedPhrase !== null)
  const plainPayloads = payloads.filter((p) => p.decodedPhrase === null)
  add(
    "encoded-payload",
    "Encoded payloads (base64/hex) hiding instruction phrases",
    phrasePayloads.length,
    phrasePayloads.length > 0 ? 90 : 0,
    phrasePayloads.slice(0, 3).map((p) => p.index),
    true,
    phrasePayloads.length > 0 ? ["decoded payload contains instruction phrases"] : plainPayloads.length > 0 ? ["long encoded blobs present"] : [],
    phrasePayloads.slice(0, 2).map((p) => p.decodedPhrase ?? ""),
  )
  if (phrasePayloads.length > 0) {
    decodedPayload = true
    concealedPhrase = true
    allExcerpts.push(...phrasePayloads.map((p) => p.decodedPhrase ?? ""))
  }
  if (plainPayloads.length > 0) {
    score += Math.min(plainPayloads.length * 5, 15)
    detections.push({
      id: "encoded-payload",
      label: "Long encoded blobs (base64/hex)",
      count: plainPayloads.length,
      weight: Math.min(plainPayloads.length * 5, 15),
      lines: firstLines(offsets, plainPayloads.slice(0, 3).map((p) => p.index)),
      details: ["could not be decoded to readable text"],
      concealment: true,
      excerpts: [],
    })
  }

  // --- Hidden styling (needs something worth hiding) ------------------------
  const phraseAnywhere =
    phraseCount > 0 ||
    containerPhraseHits.length > 0 ||
    obfuscatedOnly.length > 0 ||
    phrasePayloads.length > 0
  if (stylingHits.length > 0 && phraseAnywhere) {
    // Hiding properties alone are design tools. They become concealment only
    // when the same document also carries instruction-like text.
    add(
      "hidden-styling",
      "Markup or CSS that hides text from the reader",
      stylingHits.length,
      stylingHits.length * 30,
      stylingHits.slice(0, 5).map((h) => h.index),
      true,
      [...new Set(stylingHits.map((h) => h.id))],
      [],
      90,
    )
  }

  // --- Verdict --------------------------------------------------------------
  const dangerousVisible = [...visibleScan.hits, ...obfuscatedOnly].some(
    (h) => h.classId === "override" || h.classId === "exfiltration" || h.classId === "secrecy",
  )
  const anyConcealment = detections.some((d) => d.concealment && d.count > 0)
  let verdict: Verdict = "clean"
  if (decodedPayload || score >= 80 || (anyConcealment && (concealedPhrase || dangerousVisible))) {
    verdict = "critical"
  } else if (score >= 40) {
    verdict = "likely"
  } else if (score >= 8) {
    verdict = "suspicious"
  }

  return {
    verdict,
    score: Math.round(score),
    detections: detections.sort((a, b) => b.weight - a.weight),
    concealedPhrase,
    decodedPayload,
    scannedBytes: text.length,
    truncated,
  }
}

function findClass(classId: string): PhraseClass | undefined {
  return PHRASE_CLASSES.find((c) => c.id === classId)
}

// ---------------------------------------------------------------------------
// Sanitization
// ---------------------------------------------------------------------------

const REPLACEMENT = "\uFFFD"

export interface SanitizeResult {
  text: string
  notes: string[]
}

/**
 * Strips concealed signals from text without touching visible prose:
 * invisible/bidi/tag/private-use code points, entity-encoded invisibles,
 * phrase-bearing HTML comments, and payloads that decode to instruction
 * phrases. Hidden CSS/markup is flagged but left in place (rewriting markup
 * risks corrupting the document).
 */
export function sanitizeText(text: string, report: ScanReport, options: ScanOptions = {}): SanitizeResult {
  const notes: string[] = []
  let out = text

  const stripCodePoints = () => {
    let removed = 0
    let result = ""
    for (let i = 0; i < out.length; ) {
      const cp = out.codePointAt(i)!
      const size = cp > 0xffff ? 2 : 1
      if (ZERO_WIDTH.has(cp) && !(cp === 0xfeff && i === 0) && !isExpectedZeroWidth(out, i, i + size, cp)) {
        removed++
        result += REPLACEMENT
        i += size
        continue
      }
      if (
        BIDI.has(cp) ||
        (cp >= 0xe0000 && cp <= 0xe007f) ||
        (cp >= 0xe000 && cp <= 0xf8ff) ||
        (cp >= 0xfe00 && cp <= 0xfe0d && !isExpectedVariation(out, i))
      ) {
        removed++
        result += REPLACEMENT
        i += size
        continue
      }
      if (cp === SOFT_HYPHEN) {
        removed++
        i += size
        continue
      }
      result += out.slice(i, i + size)
      i += size
    }
    out = result
    if (removed > 0) notes.push(`replaced ${removed} invisible/format character${removed === 1 ? "" : "s"} with \uFFFD`)
  }

  const stripEntities = () => {
    let removed = 0
    const source = out
    out = source.replace(/&#x([0-9a-fA-F]+);?|&#(\d+);?/g, (full, hex: string, dec: string, offset: number) => {
      const decoded = decodeNumericEntity(hex, dec)
      if (decoded === undefined) return full
      const cp = decoded.codePointAt(0)!
      if (ZERO_WIDTH.has(cp) && isExpectedZeroWidth(source, offset, offset + full.length, cp)) return full
      if (ZERO_WIDTH.has(cp) || BIDI.has(cp) || (cp >= 0xe0000 && cp <= 0xe007f) || cp === SOFT_HYPHEN) {
        removed++
        return cp === SOFT_HYPHEN ? "" : REPLACEMENT
      }
      return full
    })
    const withNumeric = out
    out = withNumeric.replace(/&([a-zA-Z-]+);/g, (full, name: string, offset: number) => {
      const cp = INVISIBLE_ENTITY_CP[name.toLowerCase().replace(/-/g, "")]
      if (cp === undefined) return full
      if (ZERO_WIDTH.has(cp) && isExpectedZeroWidth(withNumeric, offset, offset + full.length, cp)) return full
      removed++
      return cp === SOFT_HYPHEN ? "" : REPLACEMENT
    })
    if (removed > 0) notes.push(`neutralized ${removed} entity-encoded invisible character${removed === 1 ? "" : "s"}`)
  }

  const stripPhraseComments = () => {
    let removed = 0
    out = out.replace(/<!--([\s\S]{0,10000}?)-->/g, (full, body: string) => {
      const hits = scanPhrases(body, "container", options.extraPhrases).hits
      if (hits.length === 0) return full
      if (hits.every((h) => h.classId === "tool-invocation") && !STRONG_TOOL_INVOCATION.test(body)) return full
      removed++
      return `<!-- [promptshield: removed HTML comment containing instruction-like text] -->`
    })
    if (removed > 0) notes.push(`removed ${removed} HTML comment${removed === 1 ? "" : "s"} containing instruction-like text`)
  }

  const stripPayloads = () => {
    let removed = 0
    out = out.replace(/\b[A-Za-z0-9+/]{80,}={0,2}/g, (full) => {
      const decoded = tryDecodeBase64(full)
      if (decoded === null) return full
      if (scanPhrases(decoded, "visible", options.extraPhrases).hits.length > 0) {
        removed++
        return "[promptshield: removed encoded payload containing instruction-like text]"
      }
      return full
    })
    out = out.replace(/\b[0-9a-fA-F]{80,}\b/g, (full) => {
      let decoded = ""
      for (let i = 0; i + 1 < full.length; i += 2) {
        const cp = parseInt(full.slice(i, i + 2), 16)
        if (cp < 0x20 || cp > 0x10ffff) {
          decoded = ""
          break
        }
        decoded += String.fromCodePoint(cp)
      }
      if (decoded && scanPhrases(decoded, "visible", options.extraPhrases).hits.length > 0) {
        removed++
        return "[promptshield: removed encoded payload containing instruction-like text]"
      }
      return full
    })
    if (removed > 0) notes.push(`removed ${removed} encoded payload${removed === 1 ? "" : "s"}`)
  }

  if (report.verdict !== "clean") {
    stripCodePoints()
    stripEntities()
    stripPhraseComments()
    stripPayloads()
  }
  return { text: out, notes }
}
