import { pageMetadata } from "@/lib/agent/seo";
import { siteUrl } from "@/lib/agent/site";
import { CooldownForm } from "./cooldown-form";
import { FETCHED, MANAGERS } from "./managers";

const PATH = "/tools/cooldown-config";

const TITLE = "Minimum release age config for npm, pnpm, Yarn and Bun";

const DESCRIPTION =
  "Copy a release cooldown for npm (min-release-age), pnpm (minimumReleaseAge), Yarn (npmMinimalAgeGate) and Bun, with the unit and first version each one needs.";

export const metadata = pageMetadata({ title: TITLE, description: DESCRIPTION, path: PATH });

const UNIT_WORD = { days: "days", minutes: "minutes", seconds: "seconds" } as const;

const FAQ = [
  {
    q: "Does npm have a minimum release age setting?",
    a: "Yes. Since npm 11.10.0, `min-release-age=<days>` in .npmrc makes npm pick only versions published more than that many days ago when it resolves a version. A version already in package-lock.json still installs with `npm ci`. Since npm 11.17.0, `min-release-age-exclude[]=<name>` lets named packages skip it.",
  },
  {
    q: "What unit does each package manager use?",
    a: "npm takes days, pnpm and Yarn take minutes, and Bun takes seconds. Seven days is 7 for npm, 10080 for pnpm and Yarn, and 604800 for Bun.",
  },
  {
    q: "How do I let my own packages skip the cooldown?",
    a: "List them: `min-release-age-exclude[]` in npm, `minimumReleaseAgeExclude` in pnpm, `npmPreapprovedPackages` in Yarn and `minimumReleaseAgeExcludes` in Bun. The generator above writes the list for each.",
  },
  {
    q: "Does a cooldown stop every malicious package?",
    a: "No. It only waits. A bad version that nobody notices within the cooldown still installs once it is old enough, and a cooldown says nothing about what an older version's code does.",
  },
] as const;

/** `code` spans inside answer text. */
function Code({ text }: { text: string }) {
  return (
    <>
      {text.split(/(`[^`]+`)/).map((part, i) =>
        part.startsWith("`") && part.endsWith("`") ? (
          <code key={i} className="rounded-md bg-surface px-1.5 py-px font-mono text-[0.88em] text-foreground">
            {part.slice(1, -1)}
          </code>
        ) : (
          part
        ),
      )}
    </>
  );
}

const plain = (text: string) => text.replace(/`/g, "");

const jsonLd = [
  {
    "@context": "https://schema.org",
    "@type": "WebApplication",
    name: "Release cooldown config generator",
    url: siteUrl(PATH),
    description: DESCRIPTION,
    applicationCategory: "DeveloperApplication",
    operatingSystem: "Any",
    isAccessibleForFree: true,
    offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
    publisher: { "@type": "Organization", name: "apm", url: siteUrl("/") },
  },
  {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: FAQ.map((f) => ({ "@type": "Question", name: f.q, acceptedAnswer: { "@type": "Answer", text: plain(f.a) } })),
  },
];

export default function CooldownConfig() {
  return (
    <div className="flex flex-col items-center">
      {jsonLd.map((d, i) => (
        <script key={i} type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(d).replace(/</g, "\\u003c") }} />
      ))}

      <header className="flex max-w-2xl flex-col items-center pt-4 text-center sm:pt-10">
        <h1 className="text-[34px] leading-[1.15] font-medium tracking-[-0.02em] text-balance sm:text-5xl sm:leading-[1.12]">Release cooldown config for npm, pnpm, Yarn and Bun.</h1>
        <p className="mt-5 text-lg leading-8 text-pretty text-muted-foreground">
          A cooldown, or minimum release age, makes your package manager leave out versions published less than a set time ago when it picks which version to install. Pick your package managers and a number of days, then copy the config.
        </p>
        <p className="mt-3 text-[15px] text-muted-foreground">
          A free tool from apm, a registry that checks npm packages before you install them.{" "}
          <a href="/compare" className="text-foreground underline underline-offset-4">
            How apm compares to npm
          </a>
        </p>
      </header>

      <section aria-label="Generator" className="mt-14 w-full max-w-5xl rounded-2xl border p-5 sm:mt-20 sm:p-8">
        <CooldownForm initialDays={3} />
      </section>

      <section aria-labelledby="support" className="mt-20 w-full max-w-5xl sm:mt-28">
        <h2 id="support" className="mb-3 text-center text-[28px] leading-tight font-medium tracking-[-0.02em] sm:text-4xl">
          What each one calls it.
        </h2>
        <p className="mb-8 text-center text-muted-foreground">Read from the official docs of each project on {FETCHED}.</p>
        <div className="overflow-x-auto rounded-2xl border">
          <table className="w-full min-w-[720px] text-left text-[15px] leading-6">
            <thead className="border-b text-sm text-muted-foreground">
              <tr>
                <th className="px-5 py-3 font-normal">Manager</th>
                <th className="px-5 py-3 font-normal">File and key</th>
                <th className="px-5 py-3 font-normal">Unit</th>
                <th className="px-5 py-3 font-normal">Since</th>
                <th className="px-5 py-3 font-normal">Skip list</th>
              </tr>
            </thead>
            <tbody>
              {MANAGERS.map((m) => (
                <tr key={m.id} className="border-b align-top last:border-b-0">
                  <td className="px-5 py-4 font-medium">{m.name}</td>
                  <td className="px-5 py-4">
                    <span className="font-mono text-[14px]">{m.file}</span>
                    <br />
                    <span className="font-mono text-[14px] text-muted-foreground">{m.key}</span>
                  </td>
                  <td className="px-5 py-4">{UNIT_WORD[m.unit]}</td>
                  <td className="px-5 py-4">{m.since}</td>
                  <td className="px-5 py-4">
                    <span className="font-mono text-[14px]">{m.excludeKey}</span>
                    {m.excludeSince && <span className="text-muted-foreground"> ({m.excludeSince})</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ul className="mt-8 grid gap-4 text-[15px] leading-6 text-muted-foreground sm:grid-cols-2">
          {MANAGERS.map((m) => (
            <li key={m.id} className="border-t pt-4">
              <span className="font-medium text-foreground">{m.name}.</span> <Code text={m.note} />{" "}
              <a href={m.source.href} className="text-foreground underline underline-offset-4">
                {m.source.label}
              </a>
            </li>
          ))}
        </ul>
      </section>

      <section aria-labelledby="apm" className="mt-20 w-full max-w-3xl sm:mt-28">
        <h2 id="apm" className="text-center text-[28px] leading-tight font-medium tracking-[-0.02em] sm:text-4xl">
          Where apm fits.
        </h2>
        <div className="mt-8 flex flex-col gap-4 text-[17px] leading-7 text-pretty text-muted-foreground">
          <p>
            apm is a registry in front of npm. <Code text="Its CLI has a 24-hour cooldown by default: `apm add` warns about a version under a day old, in the package or in its dependency tree, and `apm add --strict` refuses it. `--cooldown <duration>` sets a different window for one add, and `--no-cooldown` turns it off." /> The opt-in{" "}
            <a href="https://docs.apmjs.dev/guides/safe-view" className="text-foreground underline underline-offset-4">
              ~safe registry view
            </a>{" "}
            leaves versions under 24 hours old out for any client, along with versions that score under 40; its 24 hours are fixed.
          </p>
          <p>
            To make your package manager itself wait, use the setting above; it works alongside apm. A cooldown only waits: apm also scores every version from its tarball, its package.json and its publish history, with the file and line behind every lost point. See{" "}
            <a href="/compare" className="text-foreground underline underline-offset-4">
              npm vs apm
            </a>{" "}
            or the{" "}
            <a href="https://docs.apmjs.dev/quickstart" className="text-foreground underline underline-offset-4">
              apm setup guide
            </a>
            .
          </p>
        </div>
      </section>

      <section aria-labelledby="faq" className="mt-20 w-full max-w-3xl sm:mt-28">
        <h2 id="faq" className="text-center text-[28px] leading-tight font-medium tracking-[-0.02em] sm:text-4xl">
          Questions.
        </h2>
        <div className="mt-8">
          {FAQ.map((f) => (
            <div key={f.q} className="border-t py-6">
              <h3 className="text-lg font-medium">{f.q}</h3>
              <p className="mt-1 text-[17px] leading-7 text-pretty text-muted-foreground">
                <Code text={f.a} />
              </p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
