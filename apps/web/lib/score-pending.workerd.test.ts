// Verifies getVersionScore over a real workerd Service Binding: a queued (503 pending: true) or unscorable (422)
// score answer drains cleanly without aborting the callee stream or logging a false registry_unavailable outage, while
// a real 503 database outage still logs registry_unavailable.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Miniflare } from "miniflare";

const dir = mkdtempSync(join(tmpdir(), "score-pending-workerd-"));
let mf: Miniflare;

beforeAll(async () => {
  writeFileSync(join(dir, "server-only.ts"), "export {};\n");
  writeFileSync(
    join(dir, "opennext.ts"),
    `import { AsyncLocalStorage } from "node:async_hooks";
export const als = new AsyncLocalStorage();
export function getCloudflareContext() {
  const ctx = als.getStore();
  if (!ctx) throw new Error("no request context");
  return ctx;
}`,
  );
  writeFileSync(
    join(dir, "entry.ts"),
    `import { als } from "./opennext";
import { getExcerpt, getFile, getVersionScore } from ${JSON.stringify(join(import.meta.dir, "registry"))};
export default {
  fetch(request, env, ctx) {
    return als.run({ env, ctx }, async () => {
      const url = new URL(request.url);
      const op = url.searchParams.get("op") ?? "score";
      const version = url.searchParams.get("v") ?? "1.0.0";
      const errors = [];
      const origError = console.error;
      console.error = (...args) => errors.push(args.join(" "));
      try {
        const result =
          op === "excerpt"
            ? await getExcerpt({ name: "@oven/bun-linux-aarch64", version, path: "bin/bun", line: 1, context: 20 })
            : op === "file"
              ? await getFile({ name: "@oven/bun-linux-aarch64", version, path: "bin/bun" })
              : await getVersionScore("rescript", version);
        return Response.json({ result, errors });
      } finally {
        console.error = origError;
      }
    });
  },
};`,
  );

  const built = await Bun.build({
    entrypoints: [join(dir, "entry.ts")],
    target: "browser",
    format: "esm",
    external: ["node:*"],
    plugins: [
      {
        name: "workerd-shims",
        setup(build) {
          build.onResolve({ filter: /^@opennextjs\/cloudflare$/ }, () => ({ path: join(dir, "opennext.ts") }));
          build.onResolve({ filter: /^server-only$/ }, () => ({ path: join(dir, "server-only.ts") }));
        },
      },
    ],
  });

  const bundle = built.outputs[0];

  if (!built.success || bundle === undefined) throw new AggregateError(built.logs, "bundle failed");
  const script = await bundle.text();

  const registryScript = `
let cancelled = 0;
function streamedJson(body, status) {
  const bytes = new TextEncoder().encode(JSON.stringify(body));
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
    cancel() {
      cancelled++;
    },
  });
  return new Response(stream, { status, headers: { "content-type": "application/json" } });
}
export default {
  fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/_stats") return Response.json({ cancelled });
    if (path.endsWith("/pending")) return streamedJson({ error: "This version is not scored yet.", pending: true }, 503);
    if (path.endsWith("/unscorable")) return streamedJson({ error: "Too large.", unscorable: { reason: "too-large", text: "too large" } }, 422);
    if (path.endsWith("/too-large")) return streamedJson({ error: "bin/bun is 90.0 MB; from a tarball this large apm reads at most 8 MiB of one file." }, 413);
    if (path.endsWith("/outage")) return streamedJson({ error: "The database is unavailable." }, 503);
    return streamedJson({ error: "Not found" }, 404);
  },
};`;

  mf = new Miniflare({
    workers: [
      { name: "site", modules: true, script, compatibilityDate: "2026-07-30", compatibilityFlags: ["nodejs_compat"], serviceBindings: { REGISTRY: "registry" } },
      { name: "registry", modules: true, script: registryScript, compatibilityDate: "2026-07-30" },
    ],
  });
  await mf.ready;
}, 60_000);

afterAll(async () => {
  await mf?.dispose();
  rmSync(dir, { recursive: true, force: true });
});

describe("getVersionScore over Service Binding in workerd", () => {
  test("drains 503 pending and 422 unscorable without cancelling the stream or logging an outage, while real 503 still logs", async () => {
    const pendingRes = await mf.dispatchFetch("https://site.test/?v=pending");
    const pendingBody = await pendingRes.json();

    expect(pendingBody).toEqual({
      result: { kind: "unavailable", reason: { kind: "status", status: 503 } },
      errors: [],
    });

    const unscorableRes = await mf.dispatchFetch("https://site.test/?v=unscorable");
    const unscorableBody = await unscorableRes.json();

    expect(unscorableBody).toEqual({
      result: { kind: "unavailable", reason: { kind: "status", status: 422 } },
      errors: [],
    });

    const outageRes = await mf.dispatchFetch("https://site.test/?v=outage");
    const outageBody = await outageRes.json();

    expect(outageBody).toEqual({
      result: { kind: "unavailable", reason: { kind: "status", status: 503 } },
      errors: [JSON.stringify({ event: "registry_unavailable", path: "-/apm/v1/score/rescript/outage", reason: { kind: "status", status: 503 }, detail: "answered 503" })],
    });

    const excerpt413Res = await mf.dispatchFetch("https://site.test/?op=excerpt&v=too-large");
    const excerpt413Body = await excerpt413Res.json();

    expect(excerpt413Body).toEqual({
      result: { kind: "unavailable", reason: { kind: "status", status: 413 } },
      errors: [],
    });

    const file413Res = await mf.dispatchFetch("https://site.test/?op=file&v=too-large");
    const file413Body = await file413Res.json();

    expect(file413Body).toEqual({
      result: { kind: "unavailable", reason: { kind: "status", status: 413 } },
      errors: [],
    });

    const registryWorker = await mf.getWorker("registry");
    const statsRes = await registryWorker.fetch("https://registry.test/_stats");

    expect(await statsRes.json()).toEqual({ cancelled: 0 });
  });
});
