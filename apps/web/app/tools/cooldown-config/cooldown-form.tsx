"use client";

import { useId, useState } from "react";
import { CopyBlock } from "@/components/copy-button";
import { configFor, isPackageName, MANAGERS, type ManagerId } from "./managers";

const MIN_DAYS = 1;
const MAX_DAYS = 30;

/** The settings form and one copyable block per picked package manager. Renders the defaults on the server. */
export function CooldownForm({ initialDays }: { initialDays: number }) {
  const [picked, setPicked] = useState<readonly ManagerId[]>(MANAGERS.map((m) => m.id));
  const [daysText, setDaysText] = useState(String(initialDays));
  const [exemptText, setExemptText] = useState("");
  const daysId = useId();
  const exemptId = useId();

  const days = /^\d+$/.test(daysText.trim()) ? Number(daysText.trim()) : Number.NaN;
  const daysValid = Number.isInteger(days) && days >= MIN_DAYS && days <= MAX_DAYS;
  const daysHintId = `${daysId}-hint`;

  const entries = exemptText
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const exempt = [...new Set(entries.filter(isPackageName))];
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
          <label htmlFor={daysId} className="text-sm font-medium">
            Cooldown in days
          </label>
          <input
            id={daysId}
            type="number"
            inputMode="numeric"
            min={MIN_DAYS}
            max={MAX_DAYS}
            value={daysText}
            step={1}
            aria-invalid={!daysValid}
            aria-describedby={daysHintId}
            onChange={(e) => setDaysText(e.target.value)}
            className="h-10 w-28 rounded-lg border bg-background px-3 font-mono text-[15px]"
          />
          <p id={daysHintId} className={daysValid ? "text-[13px] text-muted-foreground" : "text-[13px] text-warn"}>
            {daysValid ? `A whole number from ${MIN_DAYS} to ${MAX_DAYS}.` : `Enter a whole number of days from ${MIN_DAYS} to ${MAX_DAYS}.`} Versions newer than this are left out when the
            manager picks a version. What happens when none is old enough, or a lockfile already has a newer one, depends on the manager.
          </p>
        </div>
        <div className="flex flex-col gap-2">
          <label htmlFor={exemptId} className="text-sm font-medium">
            Packages that skip the cooldown
          </label>
          <textarea
            id={exemptId}
            rows={3}
            value={exemptText}
            onChange={(e) => setExemptText(e.target.value)}
            placeholder="@your-org/ui, typescript"
            className="rounded-lg border bg-background px-3 py-2 font-mono text-[14px]"
          />
          <p className="text-[13px] text-muted-foreground">Package names, separated by commas or spaces. Use it for your own packages. Old names with characters such as ! are not supported here: add those by hand.</p>
          {skipped.length > 0 && (
            <p className="text-[13px] text-warn" role="status">
              Left out, not a name this tool supports: {skipped.join(", ")}
            </p>
          )}
        </div>
      </form>

      <div className="flex min-w-0 flex-col gap-6" aria-live="polite">
        {picked.length === 0 && <p className="text-muted-foreground">Pick at least one package manager.</p>}
        {!daysValid && picked.length > 0 && <p className="text-muted-foreground">Fix the number of days to see the config.</p>}
        {daysValid && MANAGERS.filter((m) => picked.includes(m.id)).map((m) => (
          <CopyBlock
            key={m.id}
            label={`Copy the ${m.name} config`}
            caption={
              <>
                <span className="font-medium text-foreground">{m.name}</span> · <span className="font-mono">{m.file}</span> · {m.name} {exempt.length > 0 && m.excludeSince ? m.excludeSince : m.since} or later
              </>
            }
            text={configFor(m.id, days, exempt)}
          />
        ))}
      </div>
    </div>
  );
}
