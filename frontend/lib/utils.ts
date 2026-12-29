import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function severityColor(severity: string | null | undefined): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "severity-critical";
    case "high": return "severity-high";
    case "medium": return "severity-medium";
    case "low": return "severity-low";
    default: return "text-slate-400";
  }
}

export function severityBg(severity: string | null | undefined): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "severity-bg-critical";
    case "high": return "severity-bg-high";
    case "medium": return "severity-bg-medium";
    case "low": return "severity-bg-low";
    default: return "bg-slate-800/50 border-slate-700";
  }
}

export function relativeTime(date: string | Date | null | undefined): string {
  if (!date) return "unknown";
  const d = typeof date === "string" ? new Date(date) : date;
  const diff = Date.now() - d.getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

export function truncate(str: string, n: number): string {
  return str.length > n ? str.slice(0, n - 1) + "…" : str;
}

/** A link target only if it is an absolute https URL. Anything else (javascript:, data:, http:, urn:) is dropped. */
export function safeHref(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && !parsed.username && !parsed.password ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}

/** Indicator values shown so they cannot be clicked or auto-linked: hxxp://evil[.]example */
export function defang(value: string): string {
  return value
    .replace(/^http(s?):\/\//i, (_, s: string) => `hxxp${s}://`)
    .replace(/^ftp:\/\//i, "fxp://")
    .replace(/(?<!\[)\.(?!\])/g, "[.]"); // leaves an already defanged "[.]" alone
}

/** Undo defang() for copying into a tool that needs the real value. */
export function refang(value: string): string {
  return value.replace(/\[\.\]/g, ".").replace(/^hxxp/i, "http").replace(/^fxp/i, "ftp");
}
