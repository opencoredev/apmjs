// Concurrent page subrequests for the same upstream package (packages, events, review, score, versions) hit one
// Worker isolate together. Without single-flight on listedOrSame, all five fetch and parse a multi-megabyte packument
// (typescript, playwright-core, @mastra/core) in parallel, multiplying CPU time past the website's 8 s timeout.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Effect, Layer, Option } from "effect";
import { freshDatabase } from "../../../tests/acceptance/postgres.ts";
import { Blobs } from "../src/blobs.ts";
import { Store } from "../src/db.ts";
import { MemoryPool } from "../src/memory.ts";
import { Upstream } from "../src/upstream.ts";

const noBlobs = Layer.succeed(
  Blobs,
  Blobs.of({
    put: () => Effect.void,
    stream: () => Effect.succeed(Option.none()),
    bytes: () => Effect.succeed(Option.none()),
    exists: () => Effect.succeed(false),
    remove: () => Effect.void,
  }),
);

/** Fake npm registry with configurable header or body latency so concurrent requests overlap in flight. */
function fakeNpm(etags: ReadonlyMap<string, string>, bodyDelaysMs: ReadonlyMap<string, number> = new Map()) {
  const reads = new Map<string, number>();

  const server: Bun.Server<undefined> = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      const name = decodeURIComponent(new URL(req.url).pathname.slice(1));

      reads.set(name, (reads.get(name) ?? 0) + 1);
      await Bun.sleep(150);
      const etag = etags.get(name) ?? '"v1"';

      if (req.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers: { etag } });

      const payload = JSON.stringify({
        name,
        "dist-tags": { latest: "1.0.0" },
        versions: { "1.0.0": { name, version: "1.0.0", dist: { tarball: `${server.url.href}${name}/-/${name}-1.0.0.tgz`, shasum: "a".repeat(40) } } },
        time: { "1.0.0": "2026-12-11T00:00:00.000Z" },
      });

      const bodyDelay = bodyDelaysMs.get(name) ?? 0;

      if (bodyDelay > 0) {
        const bytes = new TextEncoder().encode(payload);

        const body = new ReadableStream<Uint8Array>({
          async start(controller) {
            // enqueue one byte first so Bun flushes response headers immediately, then stream the rest slowly
            controller.enqueue(bytes.subarray(0, 1));
            await Bun.sleep(bodyDelay);
            controller.enqueue(bytes.subarray(1));
            controller.close();
          },
        });

        return new Response(body, { headers: { "content-type": "application/json", etag } });
      }

      return new Response(payload, { headers: { "content-type": "application/json", etag } });
    },
  });

  return { url: server.url.href, reads, stop: () => server.stop(true) };
}

let db: Awaited<ReturnType<typeof freshDatabase>>;
let npm: ReturnType<typeof fakeNpm>;

beforeAll(async () => {
  db = await freshDatabase();
  npm = fakeNpm(
    new Map([
      ["burst-plain", '"v1"'],
      ["burst-stale", '"new"'],
      ["burst-304", '"cur"'],
      ["burst-mixed", '"cur"'],
      ["burst-no-ttl", '"v1"'],
      ["burst-slow-valid", '"slow-v1"'],
    ]),
    new Map([["burst-slow-valid", 3_600]]),
  );
});

afterAll(async () => {
  npm.stop();
  await db.drop();
});

const makeLayer = (ttlMs: number) => Layer.provide(Upstream.layer(npm.url, ttlMs), Layer.mergeAll(Store.postgres(db.url), noBlobs));

describe("packument single-flight for concurrent page reads (listedOrSame)", () => {
  test("five concurrent listing() calls for one cold package make a single npm read and share one block", async () => {
    const layers = makeLayer(60_000);
    const pool = new MemoryPool();

    const one = () => {
      const lease = pool.request();

      return Effect.runPromise(
        Effect.flatMap(Upstream, (up) => up.listing("burst-plain", lease)).pipe(
          Effect.ensuring(Effect.sync(() => lease.release())),
          Effect.provide(layers),
          Effect.scoped,
        ),
      );
    };

    const results = await Promise.all(Array.from({ length: 5 }, one));

    expect(npm.reads.get("burst-plain")).toBe(1);

    for (const r of results) {
      expect(r.kind).toBe("found");

      if (r.kind === "found") expect(r.pkg.name).toBe("burst-plain");
    }
  });

  test("five concurrent listingIfChanged() calls with a stale ETag (npm answers 200) share one npm read", async () => {
    const layers = makeLayer(60_000);
    const pool = new MemoryPool();

    const one = () => {
      const lease = pool.request();

      return Effect.runPromise(
        Effect.flatMap(Upstream, (up) => up.listingIfChanged("burst-stale", lease, '"old"')).pipe(
          Effect.ensuring(Effect.sync(() => lease.release())),
          Effect.provide(layers),
          Effect.scoped,
        ),
      );
    };

    const results = await Promise.all(Array.from({ length: 5 }, one));

    expect(npm.reads.get("burst-stale")).toBe(1);

    for (const r of results) {
      expect(r.kind).toBe("found");

      if (r.kind === "found") expect(r.pkg.etag).toBe('"new"');
    }
  });

  test("five concurrent listingIfChanged() calls with a current ETag share one 304 response", async () => {
    const layers = makeLayer(60_000);
    const pool = new MemoryPool();

    const one = () => {
      const lease = pool.request();

      return Effect.runPromise(
        Effect.flatMap(Upstream, (up) => up.listingIfChanged("burst-304", lease, '"cur"')).pipe(
          Effect.ensuring(Effect.sync(() => lease.release())),
          Effect.provide(layers),
          Effect.scoped,
        ),
      );
    };

    const results = await Promise.all(Array.from({ length: 5 }, one));

    expect(npm.reads.get("burst-304")).toBe(1);
    expect(results).toEqual(Array.from({ length: 5 }, () => ({ kind: "not-modified" })));
  });

  test("a 304 flight only answers waiters with that exact ETag; unconditional or mismatched-ETag waiters still get the packument", async () => {
    const layers = makeLayer(60_000);
    const pool = new MemoryPool();

    const runIfChanged = (etag: string | null) => {
      const lease = pool.request();

      return Effect.runPromise(
        Effect.flatMap(Upstream, (up) => up.listingIfChanged("burst-mixed", lease, etag)).pipe(
          Effect.ensuring(Effect.sync(() => lease.release())),
          Effect.provide(layers),
          Effect.scoped,
        ),
      );
    };

    // leader validates '"cur"' (304); concurrent unconditional and mismatched-ETag waiters arrive while it is in flight
    const lead = runIfChanged('"cur"');

    await Bun.sleep(20);
    const [sameWaiter, plainWaiter, otherEtagWaiter] = await Promise.all([runIfChanged('"cur"'), runIfChanged(null), runIfChanged('"other"')]);

    expect(await lead).toEqual({ kind: "not-modified" });
    expect(sameWaiter).toEqual({ kind: "not-modified" });
    expect(plainWaiter.kind).toBe("found");
    expect(otherEtagWaiter.kind).toBe("found");
    // 1 conditional 304 + 1 shared packument fetch for plainWaiter and otherEtagWaiter (not 4)
    expect(npm.reads.get("burst-mixed")).toBe(2);
  });

  test("with ttlMs === 0, concurrent listing() calls do not coalesce on an uncacheable flight", async () => {
    const layers = makeLayer(0);
    const pool = new MemoryPool();

    const one = () => {
      const lease = pool.request();

      return Effect.runPromise(
        Effect.flatMap(Upstream, (up) => up.listing("burst-no-ttl", lease)).pipe(
          Effect.ensuring(Effect.sync(() => lease.release())),
          Effect.provide(layers),
          Effect.scoped,
        ),
      );
    };

    const results = await Promise.all([one(), one()]);

    expect(npm.reads.get("burst-no-ttl")).toBe(2);
    expect(results.map((r) => r.kind)).toEqual(["found", "found"]);
  });

  test("five concurrent page reads wait past 3 s for a valid slow npm packument instead of returning unknown", async () => {
    const layers = makeLayer(60_000);
    const pool = new MemoryPool();

    const one = () => {
      const lease = pool.request();

      return Effect.runPromise(
        Effect.flatMap(Upstream, (up) => up.listingIfChanged("burst-slow-valid", lease, '"old"')).pipe(
          Effect.ensuring(Effect.sync(() => lease.release())),
          Effect.provide(layers),
          Effect.scoped,
        ),
      );
    };

    const results = await Promise.all(Array.from({ length: 5 }, one));

    expect(npm.reads.get("burst-slow-valid")).toBe(1);

    for (const r of results) {
      expect(r.kind).toBe("found");

      if (r.kind === "found") expect(r.pkg.etag).toBe('"slow-v1"');
    }
  }, 15_000);
});
