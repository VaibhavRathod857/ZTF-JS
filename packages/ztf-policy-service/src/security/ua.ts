/**
 * Zero-dependency User-Agent metadata parser.
 * Strictly descriptive metadata for monitoring/display — NEVER used as device identity or trust proof.
 */
export interface ParsedUserAgent {
  os: string | null;
  browser: string | null;
}

// eslint-disable-next-line no-control-regex
const CTRL_RE = /[\u0000-\u001f\u007f]/g;

const OS_RULES: readonly [string, RegExp][] = [
  ["ChromeOS", /\bCrOS\b/i],
  ["Android", /\bAndroid\b/i],
  ["iOS", /\b(?:iPhone|iPad|iPod)\b/i],
  ["Windows", /\bWindows(?:\s+NT)?\b/i],
  ["macOS", /\b(?:Mac OS X|Macintosh|macOS)\b/i],
  ["Linux", /\bLinux\b/i]
];

// Order matters: Edge and Opera include "Chrome"/"Safari", and Chrome includes "Safari".
const BROWSER_RULES: readonly [string, RegExp][] = [
  ["Edge", /\b(?:Edg|EdgA|EdgiOS|Edge)\//i],
  ["Opera", /\b(?:OPR|Opera)\//i],
  ["Firefox", /\bFirefox\//i],
  ["Chrome", /\b(?:Chrome|CriOS|HeadlessChrome)\//i],
  ["Safari", /\bSafari\//i],
  ["curl", /\bcurl\//i],
  ["Node", /^(?:node|undici)\b|\bnode(?:\.js)?\//i]
];

export function parseUserAgent(ua: string | undefined): ParsedUserAgent {
  if (typeof ua !== "string") return { os: null, browser: null };
  const cleaned = ua.slice(0, 200).replace(CTRL_RE, " ").trim();
  if (!cleaned) return { os: null, browser: null };
  const os = OS_RULES.find(([, re]) => re.test(cleaned))?.[0] ?? null;
  const browser = BROWSER_RULES.find(([, re]) => re.test(cleaned))?.[0] ?? null;
  return { os, browser };
}
