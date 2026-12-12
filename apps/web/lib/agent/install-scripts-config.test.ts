import { describe, expect, test } from "bun:test";
import { ciCommandFor, configFor, isPackageName, MANAGERS } from "../../app/tools/install-scripts-config/managers";

describe("install-scripts-config managers", () => {
  test("validates scoped and unscoped npm package names and rejects reserved or malformed inputs", () => {
    expect(isPackageName("esbuild")).toBe(true);
    expect(isPackageName("@parcel/watcher")).toBe(true);
    expect(isPackageName("JSONStream")).toBe(true);
    expect(isPackageName("node_modules")).toBe(false);
    expect(isPackageName("favicon.ico")).toBe(false);
    expect(isPackageName("bad pkg")).toBe(false);
    expect(isPackageName("esbuild;rm -rf /")).toBe(false);
    expect(isPackageName("")).toBe(false);
  });

  test("generates block-all configs and CI commands when allowlist is empty", () => {
    expect(configFor("npm", [])).toEqual([{ file: ".npmrc", text: "ignore-scripts=true", hint: "skips preinstall, install and postinstall" }]);
    expect(ciCommandFor("npm", [])).toBe("npm ci --ignore-scripts");

    expect(configFor("pnpm", [])).toEqual([{ file: "pnpm-workspace.yaml", text: "ignoreScripts: true", hint: "blocks all lifecycle scripts" }]);
    expect(ciCommandFor("pnpm", [])).toBe("pnpm install --frozen-lockfile --ignore-scripts");

    expect(configFor("yarn", [])).toEqual([
      { file: ".yarnrc.yml", text: "enableScripts: false", hint: "unapproved third-party scripts; workspaces and built: true still run" },
    ]);
    expect(ciCommandFor("yarn", [])).toBe("yarn install --immutable --mode=skip-build");

    expect(configFor("bun", [])).toEqual([
      { file: "bunfig.toml", text: "[install]\nignoreScripts = true", hint: "skips all scripts, root included" },
      { file: "package.json", text: "{\n  \"trustedDependencies\": []\n}", hint: "Bun 1.4.4+ dependency-only alternative; older Bun needs ignoreScripts" },
    ]);
    expect(ciCommandFor("bun", [])).toBe("bun install --frozen-lockfile --ignore-scripts");
  });

  test("generates per-package allowlists, quotes YAML keys, deduplicates and drops invalid names", () => {
    const input = ["esbuild", "@parcel/watcher", "esbuild", "not valid!"];

    const npm = configFor("npm", input);
    expect(npm).toHaveLength(2);
    expect(npm[0]?.text).toBe("strict-allow-scripts=true");
    expect(JSON.parse(npm[1]?.text ?? "{}")).toEqual({ allowScripts: { esbuild: true, "@parcel/watcher": true } });
    expect(ciCommandFor("npm", input)).toBe("npm ci");

    const pnpm = configFor("pnpm", input);
    expect(pnpm[0]?.text).toBe("strictDepBuilds: true\nallowBuilds:\n  \"esbuild\": true\n  \"@parcel/watcher\": true");
    expect(ciCommandFor("pnpm", input)).toBe("pnpm install --frozen-lockfile");

    const yarn = configFor("yarn", input);
    expect(yarn[0]?.text).toBe("enableScripts: false");
    expect(JSON.parse(yarn[1]?.text ?? "{}")).toEqual({
      dependenciesMeta: { esbuild: { built: true }, "@parcel/watcher": { built: true } },
    });
    expect(ciCommandFor("yarn", input)).toBe("yarn install --immutable");

    const bun = configFor("bun", input);
    expect(bun).toHaveLength(1);
    expect(JSON.parse(bun[0]?.text ?? "{}")).toEqual({ trustedDependencies: ["esbuild", "@parcel/watcher"] });
    expect(ciCommandFor("bun", input)).toBe("bun install --frozen-lockfile");
  });

  test("covers all four package managers with valid source URLs", () => {
    expect(MANAGERS.map((m) => m.id)).toEqual(["npm", "pnpm", "yarn", "bun"]);

    for (const m of MANAGERS) {
      expect(m.source.href.startsWith("https://")).toBe(true);
    }
  });
});
