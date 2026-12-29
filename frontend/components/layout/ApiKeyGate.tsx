"use client";

import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { AUTH_REQUIRED_EVENT, getApiKey, setApiKey } from "@/lib/api";

// Asks for an API key the first time the API answers 401.
export function ApiKeyGate() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState("");

  useEffect(() => {
    const show = () => setOpen(true);
    window.addEventListener(AUTH_REQUIRED_EVENT, show);
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, show);
  }, []);

  if (!open) return null;

  const save = (e: React.FormEvent) => {
    e.preventDefault();
    setApiKey(value.trim() || null);
    setValue("");
    setOpen(false);
    qc.invalidateQueries();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <form onSubmit={save} className="cyber-card w-full max-w-md space-y-4 p-6">
        <div className="flex items-center gap-2 text-slate-100">
          <KeyRound className="h-4 w-4 text-cyan-400" />
          <h2 className="font-semibold">API key required</h2>
        </div>
        <p className="text-sm text-slate-400">
          {getApiKey() ? "This key was refused or lacks the role for that action. " : ""}
          Paste a key issued with <code className="font-mono">python -m app.keys create</code>. It is kept for this
          browser session only.
        </p>
        <input
          type="password"
          autoFocus
          autoComplete="off"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="lk_…"
          className="w-full rounded border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-sm text-slate-100"
        />
        <div className="flex justify-end gap-2">
          <button type="button" onClick={() => setOpen(false)} className="px-3 py-1.5 text-sm text-slate-400">
            Cancel
          </button>
          <button type="submit" className="rounded bg-cyan-500/20 px-3 py-1.5 text-sm text-cyan-300">
            Save key
          </button>
        </div>
      </form>
    </div>
  );
}
