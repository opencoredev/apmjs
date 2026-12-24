// How each package manager blocks dependency install scripts and allows named packages, read from each project's
// official docs on 2026-12-10. The table, FAQ, JSON-LD and generator all read this one list so they never disagree.

export type ManagerId = "npm" | "pnpm" | "yarn" | "bun";

export type ConfigSnippet = {
  /** File path or short label shown in the copy block caption. */
  readonly file: string;
  /** Exact config text ready to paste. */
  readonly text: string;
  /** Short optional note shown beside the filename. */
  readonly hint?: string;
};

export type Manager = {
  readonly id: ManagerId;
  readonly name: string;
  /** File and key that blocks install scripts. */
  readonly blockAll: { readonly file: string; readonly key: string };
  /** File and key for a per-package allowlist. */
  readonly allowlist: { readonly file: string; readonly key: string };
  /** Default behavior on current releases. */
  readonly defaultBehavior: string;
  /** Official docs page the facts were read from. */
  readonly source: { readonly href: string; readonly label: string };
  /** One short note on version differences and caveats. */
  readonly note: string;
};

export const FETCHED = "2026-12-10";

export const MANAGERS: readonly Manager[] = [
  {
    id: "npm",
    name: "npm",
    blockAll: { file: ".npmrc", key: "ignore-scripts=true" },
    allowlist: { file: "package.json", key: "allowScripts (npm 11.16.0+ and 12)" },
    defaultBehavior: "npm 12 blocks unreviewed dependency scripts by default; npm 11.16.0+ runs them with a notice unless strict-allow-scripts=true or ignore-scripts=true is set",
    source: { href: "https://docs.npmjs.com/cli/v12/using-npm/config", label: "npm config docs" },
    note: "`ignore-scripts=true` skips `preinstall`, `install` and `postinstall` hooks (npm 11 also skips `prepare` on registry installs; older npm and git dependencies can still run `prepare` when building or computing a lockfile). `npm run` and `npm test` still run their named script without `pre*` or `post*` hooks. For a per-package allowlist on npm 11.16.0+ and npm 12, put `allowScripts` in `package.json` (or run `npm approve-scripts <pkg>` to write version-pinned entries) and set `strict-allow-scripts=true` in `.npmrc` to fail on unreviewed scripts (npm 11.0\u201311.15 does not recognize `strict-allow-scripts`). Keep `ignore-scripts` unset when using `allowScripts`, because `ignore-scripts=true` overrides it.",
  },
  {
    id: "pnpm",
    name: "pnpm",
    blockAll: { file: "pnpm-workspace.yaml", key: "ignoreScripts: true" },
    allowlist: { file: "pnpm-workspace.yaml", key: "allowBuilds" },
    defaultBehavior: "pnpm 10 and 11 block dependency install scripts by default; pnpm 11 defaults strictDepBuilds to true",
    source: { href: "https://pnpm.io/settings/build", label: "pnpm build settings" },
    note: "`allowBuilds` (added in pnpm 10.26.0) replaced `onlyBuiltDependencies`, `ignoredBuiltDependencies` and `neverBuiltDependencies`, which pnpm 11 removed. `strictDepBuilds: true` (added in pnpm 10.3.0; default `true` in pnpm 11) fails the install with `ERR_PNPM_IGNORED_BUILDS` on any unreviewed dependency build. `ignoreScripts: true` skips all scripts in `package.json` and dependencies (it does not prevent `.pnpmfile.mjs`).",
  },
  {
    id: "yarn",
    name: "Yarn (Berry)",
    blockAll: { file: ".yarnrc.yml / CLI", key: "enableScripts: false (third-party) \u00b7 --mode=skip-build (Yarn 3+) / --skip-builds (Yarn 2)" },
    allowlist: { file: "package.json", key: "dependenciesMeta.<pkg>.built" },
    defaultBehavior: "enableScripts: false skips unapproved third-party build scripts; workspace scripts and built: true entries still run",
    source: { href: "https://yarnpkg.com/configuration/yarnrc", label: "Yarn yarnrc docs" },
    note: "`enableScripts: false` in `.yarnrc.yml` stops unapproved third-party package scripts while workspace scripts and existing `dependenciesMeta.<pkg>.built: true` entries still run. To skip every build script in CI, including root, workspace and approved dependency hooks, pass `yarn install --immutable --mode=skip-build` on Yarn 3+ (or `yarn install --immutable --skip-builds` on Yarn 2). With `enableScripts: false`, `dependenciesMeta` in the root `package.json` acts as an allowlist: only packages with `built: true` run their build scripts. Yarn 1 (classic) does not read `.yarnrc.yml`; use `yarn install --frozen-lockfile --ignore-scripts` or `--ignore-scripts true` in `.yarnrc`.",
  },
  {
    id: "bun",
    name: "Bun",
    blockAll: { file: "bunfig.toml", key: "[install] ignoreScripts = true" },
    allowlist: { file: "package.json", key: "trustedDependencies" },
    defaultBehavior: "Runs lifecycle scripts only for Bun\u2019s built-in default allowlist of npm packages",
    source: { href: "https://bun.com/docs/pm/lifecycle", label: "Bun lifecycle docs" },
    note: "Defining `trustedDependencies` in `package.json` replaces Bun\u2019s built-in default allowlist rather than extending it: on Bun 1.4.4+, `[]` blocks all dependency scripts including the default list (older Bun releases can re-enable default-trusted scripts on later installs, including `bun ci`, so use `[install] ignoreScripts = true` or `--ignore-scripts` there), and a list allows only those packages (include default-list packages you still need, such as `esbuild` or `sharp`). `bun.lock` records the list. `[install] ignoreScripts = true` in `bunfig.toml` (or `--ignore-scripts`, or `NPM_CONFIG_IGNORE_SCRIPTS=true`) skips every lifecycle script, including `trustedDependencies` and your root `package.json`.",
  },
] as const;

/**
 * A package name that can be on the npm registry, scoped or not. Capital letters are allowed for legacy packages
 * such as JSONStream; reserved names are excluded. Invalid tokens are omitted from generated config.
 */
const PACKAGE_NAME = /^(@[a-zA-Z0-9-~][a-zA-Z0-9-._~]*\/)?[a-zA-Z0-9-~][a-zA-Z0-9-._~]*$/;

const RESERVED = new Set(["node_modules", "favicon.ico"]);

export function isPackageName(text: string): boolean {
  return text.length <= 214 && PACKAGE_NAME.test(text) && !RESERVED.has(text.toLowerCase());
}

/** Validated, deduplicated package names in input order. */
function validNames(allowed: readonly string[]): readonly string[] {
  return [...new Set(allowed.filter(isPackageName))];
}

/** Config file snippet(s) for one package manager. YAML quotes every key so scoped names starting with `@` are valid. */
export function configFor(id: ManagerId, allowed: readonly string[]): readonly ConfigSnippet[] {
  const names = validNames(allowed);

  switch (id) {
    case "npm":
      if (names.length === 0) {
        return [{ file: ".npmrc", text: "ignore-scripts=true", hint: "skips preinstall, install and postinstall" }];
      }

      return [
        { file: ".npmrc", text: "strict-allow-scripts=true", hint: "npm 11.16.0+ and 12; leave ignore-scripts unset" },
        {
          file: "package.json",
          text: JSON.stringify({ allowScripts: Object.fromEntries(names.map((n) => [n, true])) }, null, 2),
          hint: "merge into package.json",
        },
      ];

    case "pnpm":
      if (names.length === 0) {
        return [{ file: "pnpm-workspace.yaml", text: "ignoreScripts: true", hint: "blocks all lifecycle scripts" }];
      }

      return [
        {
          file: "pnpm-workspace.yaml",
          text: ["strictDepBuilds: true", "allowBuilds:", ...names.map((n) => `  "${n}": true`)].join("\n"),
          hint: "pnpm 10.26.0 and 11+",
        },
      ];

    case "yarn":
      if (names.length === 0) {
        return [
          {
            file: ".yarnrc.yml",
            text: "enableScripts: false",
            hint: "unapproved third-party scripts; workspaces and built: true still run",
          },
        ];
      }

      return [
        { file: ".yarnrc.yml", text: "enableScripts: false", hint: "Yarn Berry (v2+)" },
        {
          file: "package.json",
          text: JSON.stringify({ dependenciesMeta: Object.fromEntries(names.map((n) => [n, { built: true }])) }, null, 2),
          hint: "merge into root package.json",
        },
      ];

    case "bun":
      if (names.length === 0) {
        return [
          { file: "bunfig.toml", text: "[install]\nignoreScripts = true", hint: "skips all scripts, root included" },
          { file: "package.json", text: JSON.stringify({ trustedDependencies: [] }, null, 2), hint: "Bun 1.4.4+ dependency-only alternative; older Bun needs ignoreScripts" },
        ];
      }

      return [
        {
          file: "package.json",
          text: JSON.stringify({ trustedDependencies: names }, null, 2),
          hint: "replaces Bun\u2019s default allowlist; leave ignoreScripts unset",
        },
      ];

    default: {
      const _exhaustive: never = id;

      return _exhaustive;
    }
  }
}

/** Recommended CI install command matching the generated policy. */
export function ciCommandFor(id: ManagerId, allowed: readonly string[]): string {
  const names = validNames(allowed);

  switch (id) {
    case "npm":
      return names.length === 0 ? "npm ci --ignore-scripts" : "npm ci";
    case "pnpm":
      return names.length === 0 ? "pnpm install --frozen-lockfile --ignore-scripts" : "pnpm install --frozen-lockfile";
    case "yarn":
      return names.length === 0 ? "yarn install --immutable --mode=skip-build" : "yarn install --immutable";
    case "bun":
      return names.length === 0 ? "bun install --frozen-lockfile --ignore-scripts" : "bun install --frozen-lockfile";
    default: {
      const _exhaustive: never = id;

      return _exhaustive;
    }
  }
}
