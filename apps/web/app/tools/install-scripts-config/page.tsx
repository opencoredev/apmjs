import { pageMetadata } from "@/lib/agent/seo";
import { siteUrl } from "@/lib/agent/site";
import { FETCHED, MANAGERS } from "./managers";
import { ScriptsForm } from "./scripts-form";

const PATH = "/tools/install-scripts-config";

const TITLE = "Block npm install scripts: npm, pnpm, Yarn and Bun";

const DESCRIPTION =
  "Generate install-script lockdown configs for npm (ignore-scripts, allowScripts), pnpm (allowBuilds), Yarn (enableScripts) and Bun (trustedDependencies).";

export const metadata = pageMetadata({ title: TITLE, description: DESCRIPTION, path: PATH });

const FAQ = [
  {
    q: "How do I stop npm install scripts from running malicious code?",
    a: "Put `ignore-scripts=true` in `.npmrc` and pass `--ignore-scripts` in CI (`npm ci --ignore-scripts`) to skip `preinstall`, `install` and `postinstall` hooks (npm 11 also skips `prepare` on registry installs; older npm and git dependencies can still run `prepare`). On npm 11.16.0+ and npm 12, if some dependencies need build steps, omit `ignore-scripts` and set `allowScripts` in `package.json` alongside `strict-allow-scripts=true` in `.npmrc`.",
  },
  {
    q: "How do I allow only specific packages like esbuild or sharp to run install scripts?",
    a: "List only those packages in your manager\u2019s allowlist: `allowScripts` in `package.json` for npm 11.16.0+ and npm 12, `allowBuilds` in `pnpm-workspace.yaml` for pnpm 10.26.0 and 11+, `dependenciesMeta` with `built: true` (plus `enableScripts: false`) for Yarn Berry, and `trustedDependencies` in `package.json` for Bun.",
  },
  {
    q: "What replaced onlyBuiltDependencies in pnpm 11?",
    a: "pnpm 11 removed `onlyBuiltDependencies`, `ignoredBuiltDependencies` and `neverBuiltDependencies` and replaced them with the `allowBuilds` map in `pnpm-workspace.yaml` (first added in pnpm 10.26.0). pnpm 11 also sets `strictDepBuilds: true` by default so unreviewed builds fail the install.",
  },
  {
    q: "Does Bun run postinstall scripts by default?",
    a: "Bun blocks arbitrary dependency lifecycle scripts by default, except for a built-in allowlist of popular npm packages. Setting `trustedDependencies` in `package.json` replaces that built-in list: on Bun 1.4.4+, `[]` blocks all dependency scripts (older Bun releases can re-enable default-trusted scripts on later installs, including `bun ci`, so use `[install] ignoreScripts = true` or `--ignore-scripts` there), and a list allows only the packages you name.",
  },
  {
    q: "Does blocking install scripts stop every malicious npm package?",
    a: "No. Disabling lifecycle scripts stops `preinstall`, `install` and `postinstall` hooks from running during installation, but malicious code inside a package\u2019s modules still runs when your app, tests or build tools import it.",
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
    name: "Install script lockdown config generator",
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

export default function InstallScriptsConfig() {
  return (
    <div className="flex flex-col items-center">
      {jsonLd.map((d, i) => (
        <script key={i} type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(d).replace(/</g, "\\u003c") }} />
      ))}

      <header className="flex max-w-2xl flex-col items-center pt-4 text-center sm:pt-10">
        <h1 className="text-[34px] leading-[1.15] font-medium tracking-[-0.02em] text-balance sm:text-5xl sm:leading-[1.12]">
          Block npm install scripts in npm, pnpm, Yarn and Bun.
        </h1>
        <p className="mt-5 text-lg leading-8 text-pretty text-muted-foreground">
          Stop malicious preinstall and postinstall hooks by disabling dependency lifecycle scripts by default and allowlisting only packages that need native build steps. Pick your package managers below, then copy the config and CI command.
        </p>
        <p className="mt-3 text-[15px] text-muted-foreground">
          A free tool from apm, a registry that inspects npm packages before install.{" "}
          <a href="/compare" className="text-foreground underline underline-offset-4">
            Compare npm and apm
          </a>{" "}
          or{" "}
          <a href="/docs" className="text-foreground underline underline-offset-4">
            read how apm works
          </a>
          .
        </p>
      </header>

      <section aria-label="Generator" className="mt-14 w-full max-w-5xl rounded-2xl border p-5 sm:mt-20 sm:p-8">
        <ScriptsForm />
      </section>

      <section aria-labelledby="support" className="mt-20 w-full max-w-5xl sm:mt-28">
        <h2 id="support" className="mb-3 text-center text-[28px] leading-tight font-medium tracking-[-0.02em] sm:text-4xl">
          What each package manager calls it.
        </h2>
        <p className="mb-8 text-center text-muted-foreground">Read from the official docs of each project on {FETCHED}.</p>
        <div className="overflow-x-auto rounded-2xl border">
          <table className="w-full min-w-[720px] text-left text-[15px] leading-6">
            <thead className="border-b text-sm text-muted-foreground">
              <tr>
                <th className="px-5 py-3 font-normal">Manager</th>
                <th className="px-5 py-3 font-normal">Block scripts</th>
                <th className="px-5 py-3 font-normal">Per-package allowlist</th>
                <th className="px-5 py-3 font-normal">Default behavior</th>
              </tr>
            </thead>
            <tbody>
              {MANAGERS.map((m) => (
                <tr key={m.id} className="border-b align-top last:border-b-0">
                  <td className="px-5 py-4 font-medium">{m.name}</td>
                  <td className="px-5 py-4">
                    <span className="font-mono text-[14px]">{m.blockAll.file}</span>
                    <br />
                    <span className="font-mono text-[14px] text-muted-foreground">{m.blockAll.key}</span>
                  </td>
                  <td className="px-5 py-4">
                    <span className="font-mono text-[14px]">{m.allowlist.file}</span>
                    <br />
                    <span className="font-mono text-[14px] text-muted-foreground">{m.allowlist.key}</span>
                  </td>
                  <td className="px-5 py-4 text-muted-foreground">{m.defaultBehavior}</td>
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
            apm is a registry in front of npm that scores every version from 0 to 100 using its tarball, <code className="rounded-md bg-surface px-1.5 py-px font-mono text-[0.88em] text-foreground">package.json</code> and publish history, citing the file and line behind every lost point. An install hook (<code className="rounded-md bg-surface px-1.5 py-px font-mono text-[0.88em] text-foreground">preinstall</code>, <code className="rounded-md bg-surface px-1.5 py-px font-mono text-[0.88em] text-foreground">install</code>, <code className="rounded-md bg-surface px-1.5 py-px font-mono text-[0.88em] text-foreground">postinstall</code> or <code className="rounded-md bg-surface px-1.5 py-px font-mono text-[0.88em] text-foreground">binding.gyp</code>) costs 10 points on its own, and install-time network calls (-25), shell processes (-15) or dynamic code execution (-15) cost more.
          </p>
          <p>
            <Code text="A score informs and does not block by default: `apm add` warns below 40 and installs, while `apm add --strict`, `APM_STRICT=1` and the `~safe` registry view refuse versions under 40." /> Locking down install scripts in your package manager works alongside apm and a{" "}
            <a href="/tools/cooldown-config" className="text-foreground underline underline-offset-4">
              release cooldown config
            </a>
            . See{" "}
            <a href="https://docs.apmjs.dev/concepts/capabilities" className="text-foreground underline underline-offset-4">
              how apm lists install capabilities
            </a>
            ,{" "}
            <a href="https://docs.apmjs.dev/concepts/score" className="text-foreground underline underline-offset-4">
              what the score deducts for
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
