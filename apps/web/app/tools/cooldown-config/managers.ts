// What each package manager calls its release cooldown, read from its own docs on 2026-12-03. The page's table, its
// FAQ, its JSON-LD and the generator all read this one list, so they never disagree.

export type ManagerId = "npm" | "pnpm" | "yarn" | "bun";

export type Manager = {
  id: ManagerId;
  name: string;
  /** The file the setting goes in. */
  file: string;
  /** The setting's key. */
  key: string;
  /** The unit the generated value is in. */
  unit: "days" | "minutes" | "seconds";
  /** The first version that reads the setting. */
  since: string;
  /** The key for packages that skip the cooldown. */
  excludeKey: string;
  /** The first version that reads the exclude key, when it differs from `since`. */
  excludeSince?: string;
  /** The page the facts were read from. */
  source: { href: string; label: string };
  /** One line on what to know beyond the key. */
  note: string;
};

export const FETCHED = "2026-12-03";

export const MANAGERS: readonly Manager[] = [
  {
    id: "npm",
    name: "npm",
    file: ".npmrc",
    key: "min-release-age",
    unit: "days",
    since: "11.10.0",
    excludeKey: "min-release-age-exclude[]",
    excludeSince: "11.17.0",
    source: { href: "https://docs.npmjs.com/cli/v11/using-npm/config", label: "npm config docs" },
    note: "The exclude list takes package names or minimatch globs and can be set more than once. When no version in your range is old enough, the install fails. Since npm 11.15.0, `before` (a fixed date) can sit beside it; when both are in the same file, `before` wins.",
  },
  {
    id: "pnpm",
    name: "pnpm",
    file: "pnpm-workspace.yaml",
    key: "minimumReleaseAge",
    unit: "minutes",
    since: "10.16",
    excludeKey: "minimumReleaseAgeExclude",
    source: { href: "https://pnpm.io/settings/dependency-resolution#minimumreleaseage", label: "pnpm settings" },
    note: "pnpm 11 defaults to 1440 (one day) and pnpm 10 to 0 (off). Since pnpm 11.0.4, setting it explicitly also turns on `minimumReleaseAgeStrict` unless you set that yourself.",
  },
  {
    id: "yarn",
    name: "Yarn (Berry)",
    file: ".yarnrc.yml",
    key: "npmMinimalAgeGate",
    unit: "minutes",
    since: "4.10.0",
    excludeKey: "npmPreapprovedPackages",
    source: { href: "https://yarnpkg.com/configuration/yarnrc", label: "Yarn yarnrc docs" },
    note: "The preapproved list takes package descriptors or name globs and skips every package gate. Yarn 1 (classic) has no cooldown setting.",
  },
  {
    id: "bun",
    name: "Bun",
    file: "bunfig.toml",
    key: "minimumReleaseAge",
    unit: "seconds",
    since: "1.3",
    excludeKey: "minimumReleaseAgeExcludes",
    source: { href: "https://bun.com/docs/pm/cli/install", label: "Bun install docs" },
    note: "Goes under `[install]`: if your bunfig.toml already has that table, add the two keys to it instead of a second one. Versions already in bun.lock stay as they are (Bun 1.4.4 fixed a case where `bun ci` applied the cooldown to one). A bare name exempts every version of that package; since Bun 1.4.4 an entry like `typescript@5.4.5` exempts only that version, and the value may also be a quoted string such as `\"3d\"` or `\"12 hours\"`.",
  },
];

/** The number a manager wants for a cooldown of `days` days. */
export function valueFor(unit: Manager["unit"], days: number): number {
  if (unit === "days") return days;

  if (unit === "minutes") return days * 24 * 60;

  return days * 24 * 60 * 60;
}

/**
 * A name that can be on the npm registry, scoped or not. Capital letters are allowed, since older packages such as
 * JSONStream have them; names npm reserves are not. Anything else is left out of the generated files.
 */
const PACKAGE_NAME = /^(@[a-zA-Z0-9-~][a-zA-Z0-9-._~]*\/)?[a-zA-Z0-9-~][a-zA-Z0-9-._~]*$/;

const RESERVED = new Set(["node_modules", "favicon.ico"]);

export function isPackageName(text: string): boolean {
  return text.length <= 214 && PACKAGE_NAME.test(text) && !RESERVED.has(text.toLowerCase());
}

/** The config text for one manager. YAML quotes every name, since a scoped name starts with `@`. */
export function configFor(id: ManagerId, days: number, exempt: readonly string[]): string {
  const m = MANAGERS.find((x) => x.id === id);

  if (!m) return "";
  const value = valueFor(m.unit, days);

  switch (id) {
    case "npm":
      return [`min-release-age=${value}`, ...exempt.map((n) => `min-release-age-exclude[]=${n}`)].join("\n");
    case "pnpm":
      return [`minimumReleaseAge: ${value}`, ...(exempt.length ? ["minimumReleaseAgeExclude:", ...exempt.map((n) => `  - "${n}"`)] : [])].join("\n");
    case "yarn":
      return [`npmMinimalAgeGate: ${value}`, ...(exempt.length ? ["npmPreapprovedPackages:", ...exempt.map((n) => `  - "${n}"`)] : [])].join("\n");
    case "bun":
      return ["[install]", `minimumReleaseAge = ${value}`, ...(exempt.length ? [`minimumReleaseAgeExcludes = [${exempt.map((n) => `"${n}"`).join(", ")}]`] : [])].join("\n");
  }
}
