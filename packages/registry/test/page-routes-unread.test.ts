// The website's package reads (GET /-/apm/v1/packages/<name>, its /versions/<version> and /events, and /score/<name>/<version>)
// when npm cannot be read. All four answered 404 "Not found", which the website and the agents' Markdown view repeat as
// "no such package" or "no such version" for one npm has (24 December 2026: @redocly/config, sass-embedded and others,
// for minutes). Only npm's own 404 means that; anything else is a 503 with Retry-After, as on the packument route.
// npm is a local stand-in on 127.0.0.1; no real host is contacted.
import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { Effect, Layer, Option } from "effect";
import { freshDatabase } from "../../../tests/acceptance/postgres.ts";
import { Analysis } from "../src/analysis.ts";
import { apmRoute, UPSTREAM_RETRY_AFTER_S } from "../src/apm.ts";
import { Auth } from "../src/auth.ts";
import { Blobs } from "../src/blobs.ts";
import { Clock } from "../src/clock.ts";
import { RegistryConfig } from "../src/config.ts";
import { Store } from "../src/db.ts";
import { MemoryPool, RequestMemory } from "../src/memory.ts";
import { Upstream } from "../src/upstream.ts";

const POOL = new MemoryPool();
const NOW = Date.parse("2026-12-24T20:00:00Z");

const noBlobs = Layer.succeed(
  Blobs,
  Blobs.of({ put: () => Effect.void, stream: () => Effect.succeed(Option.none()), bytes: () => Effect.succeed(Option.none()), exists: () => Effect.succeed(false), remove: () => Effect.void }),
);

const LISTED = {
  name: "listed",
  "dist-tags": { latest: "1.0.0" },
  versions: { "1.0.0": { name: "listed", version: "1.0.0", dist: { tarball: "https://npm.invalid/listed/-/listed-1.0.0.tgz", shasum: "1".repeat(40), integrity: `sha512-${createHash("sha512").update("listed").digest("base64")}` } } },
  time: { "1.0.0": "2026-10-01T00:00:00Z" },
};

/** npm, standing in: `listed`; `limited`, refused with a 429; `down`, a 500; `odd`, a 200 whose description is null; nothing else. */
function fakeNpm() {
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch(req) {
      switch (new URL(req.url).pathname) {
        case "/listed":
          return Response.json(LISTED);
        case "/limited":
          return new Response("slow down", { status: 429 });
        case "/odd":
          return Response.json({ ...LISTED, name: "odd", description: null });
        case "/down":
          return new Response("upstream trouble", { status: 500 });
        default:
          return Response.json({ error: "Not found" }, { status: 404 });
      }
    },
  });

  return { url: server.url.href, stop: () => server.stop(true) };
}

let db: Awaited<ReturnType<typeof freshDatabase>>;
let npm: ReturnType<typeof fakeNpm>;

beforeAll(async () => {
  db = await freshDatabase();
  npm = fakeNpm();
});

afterAll(async () => {
  npm.stop();
  await db.drop();
});

async function get(path: string): Promise<{ status: number; retryAfter: string | null; text: string } | null> {
  const settings = { baseUrl: "http://registry.test/", webUrl: "http://web.test/", upstreamUrl: npm.url, legacyAuth: false, namePolicy: "open", admins: [] } as const;
  const base = Layer.mergeAll(Store.postgres(db.url), Clock.fixed({ now: NOW, wallNow: NOW }), Analysis.none, noBlobs, Layer.succeed(RegistryConfig, settings), RequestMemory.layer(POOL));
  const auth = Auth.layer({ databaseUrl: db.url, options: { secret: "test-secret-that-is-long-enough-for-better-auth" }, baseURL: "http://web.test/" });
  const layers = Layer.provideMerge(Upstream.layer(npm.url, 1, null), Layer.provideMerge(auth, base));
  const req = new Request(`http://registry.test/-/apm/v1/${path}`);

  const program = Effect.flatMap(apmRoute(req, new URL(req.url), { kind: "anon" }), (res) =>
    Effect.promise(async () => (res ? { status: res.status, retryAfter: res.headers.get("retry-after"), text: await res.text() } : null)),
  );

  return Effect.runPromise(program.pipe(Effect.provide(layers), Effect.scoped));
}

const paths = (name: string) => [`packages/${name}`, `packages/${name}/versions/1.0.0`, `packages/${name}/events`, `score/${name}/1.0.0`];

describe("the website's package reads when npm cannot be read", () => {
  for (const name of ["limited", "down", "odd"]) {
    for (const path of paths(name)) {
      test(`${path} is a 503 with Retry-After, not a missing package`, async () => {
        const r = await get(path);

        expect(r?.status).toBe(503);
        expect(r?.retryAfter).toBe(String(UPSTREAM_RETRY_AFTER_S));
        // the website reads `pending` on a score's 503 as "queued for analysis", which this is not
        expect(r?.text).not.toContain("pending");
      });
    }
  }

  test("what npm answered is logged, so a burst of these names its cause", async () => {
    const warn = spyOn(console, "warn").mockImplementation(() => undefined);

    try {
      await get("packages/limited");
      await get("packages/odd");
      const lines = warn.mock.calls.map(([line]) => String(line)).filter((line) => line.includes("npm-unread"));

      expect(lines).toEqual([JSON.stringify({ level: "warn", event: "npm-unread", name: "limited", reason: "status", status: 429 }), JSON.stringify({ level: "warn", event: "npm-unread", name: "odd", reason: "refused" })]);
    } finally {
      warn.mockRestore();
    }
  });

  test("a package npm does not have is still not found", async () => {
    for (const path of paths("nobody-has-this")) expect((await get(path))?.status).toBe(404);
  });

  test("a package npm has still answers, and a version it does not list is not found", async () => {
    expect((await get("packages/listed"))?.status).toBe(200);
    expect((await get("packages/listed/versions/1.0.0"))?.status).toBe(200);
    expect((await get("packages/listed/events"))?.status).toBe(200);
    expect((await get("packages/listed/versions/9.9.9"))?.status).toBe(404);
  });
});
