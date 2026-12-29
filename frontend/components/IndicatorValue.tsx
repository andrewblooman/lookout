"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { cn, defang } from "@/lib/utils";

// Indicators are shown defanged and never as links. Copy puts the real value on the clipboard.
export function IndicatorValue({ value, className, copy = true }: { value: string; className?: string; copy?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className={cn("inline-flex items-start gap-1 font-mono break-all", className)}>
      <span translate="no">{defang(value)}</span>
      {copy && (
        <button
          type="button"
          className="shrink-0 text-slate-500 hover:text-cyan-400 cursor-pointer"
          aria-label="Copy value"
          title="Copy the real (refanged) value"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            navigator.clipboard?.writeText(value).then(() => {
              setCopied(true);
              setTimeout(() => setCopied(false), 1200);
            });
          }}
        >
          {copied ? <Check className="w-3 h-3" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
        </button>
      )}
    </span>
  );
}
