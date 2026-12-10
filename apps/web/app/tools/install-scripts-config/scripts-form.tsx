"use client";

import { useId, useState } from "react";
import { CopyBlock } from "@/components/copy-button";
import { ciCommandFor, configFor, isPackageName, MANAGERS, type ManagerId } from "./managers";

/** The install-script lockdown form and copyable config + CI command blocks. Renders block-all defaults on the server. */
export function ScriptsForm() {
  const [picked, setPicked] = useState<readonly ManagerId[]>(MANAGERS.map((m) => m.id));
  const [allowedText, setAllowedText] = useState("");
  const allowedId = useId();

  const entries = allowedText
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const allowed = [...new Set(entries.filter(isPackageName))];
  const skipped = entries.filter((e) => !isPackageName(e));

  function toggle(id: ManagerId) {
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : MANAGERS.map((m) => m.id).filter((x) => x === id || p.includes(x))));
  }

  return (
    <div className="grid gap-8 md:grid-cols-[260px_1fr]">
      <form className="flex flex-col gap-6" onSubmit={(e) => e.preventDefault()}>
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 text-sm font-medium">Package managers</legend>
          {MANAGERS.map((m) => (
            <label key={m.id} className="flex items-center gap-2.5 text-[15px]">
              <input type="checkbox" className="size-4 accent-foreground" checked={picked.includes(m.id)} onChange={() => toggle(m.id)} />
              {m.name}
            </label>
          ))}
        </fieldset>

        <div className="flex flex-col gap-2">
          <label htmlFor={allowedId} className="text-sm font-medium">
            Packages allowed to run scripts
          </label>
          <textarea
            id={allowedId}
            rows={4}
            value={allowedText}
            onChange={(e) => setAllowedText(e.target.value)}
            placeholder="esbuild, sharp, @parcel/watcher"
            className="rounded-lg border bg-background px-3 py-2 font-mono text-[14px]"
          />
          <p className="text-[13px] text-muted-foreground">
            Leave empty to block all install scripts. Enter package names separated by commas or spaces to allow only those packages to run build scripts.
          </p>
          {skipped.length > 0 && (
            <p className="text-[13px] text-warn" role="status">
              Left out, not a package name this tool supports: {skipped.join(", ")}
            </p>
          )}
        </div>
      </form>

      <div className="flex min-w-0 flex-col gap-8" aria-live="polite">
        {picked.length === 0 && <p className="text-muted-foreground">Pick at least one package manager.</p>}
        {MANAGERS.filter((m) => picked.includes(m.id)).map((m) => {
          const snippets = configFor(m.id, allowed);
          const ciCmd = ciCommandFor(m.id, allowed);

          return (
            <div key={m.id} className="flex min-w-0 flex-col gap-4 border-t pt-6 first:border-t-0 first:pt-0">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="text-base font-medium">{m.name}</h3>
                <span className="text-[13px] text-muted-foreground">
                  {allowed.length === 0
                    ? m.id === "yarn"
                      ? "Skip all in CI · third-party off"
                      : m.id === "npm"
                        ? "Skip install scripts"
                        : "Block all scripts"
                    : `Allow ${allowed.length} ${allowed.length === 1 ? "package" : "packages"}`}
                </span>
              </div>
              {snippets.map((s) => (
                <CopyBlock
                  key={`${m.id}-${s.file}`}
                  label={`Copy the ${m.name} ${s.file} config`}
                  caption={
                    <>
                      <span className="font-mono text-foreground">{s.file}</span>
                      {s.hint && <> · {s.hint}</>}
                    </>
                  }
                  text={s.text}
                />
              ))}
              <CopyBlock
                label={`Copy the ${m.name} CI command`}
                caption={
                  <>
                    <span className="font-medium text-foreground">CI command</span> ·{" "}
                    {m.id === "yarn" && allowed.length === 0 ? "Yarn 3+ (Yarn 2: --skip-builds)" : "run after committing config and lockfile"}
                  </>
                }
                text={ciCmd}
              />
            </div>
          );
        })}
      </div>
    </div>
  );
}
