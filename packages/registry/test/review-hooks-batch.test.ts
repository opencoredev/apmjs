import { describe, expect, test } from "bun:test";
import { Context, Effect, Layer } from "effect";
import { DatabaseUnavailable, StatementTimeout } from "../src/db-health.ts";
import { StoreError } from "../src/errors.ts";
import { MemoryPool } from "../src/memory.ts";
import type { UpstreamPackage } from "../src/upstream.ts";
import { upstreamReviewBatch } from "../src/worker.ts";

class FakeConn extends Context.Service<FakeConn, { readonly id: number }>()("@apm/test/FakeConn") {}

function fakePackage(name: string): UpstreamPackage {
  return {
    name,
    distTags: { latest: "1.0.0" },
    description: "",
    readme: "",
    maintainers: [],
    versions: [],
    tarballs: new Map(),
    serveCost: { versionDocs: 0, maxPieceChars: 0 },
    etag: null,
  };
}

describe("upstreamReviewBatch", () => {
  test("defers until request scope closes, reuses one connection, and runs serially", async () => {
    const pool = new MemoryPool(1024 * 1024);
    const backgroundWork: Promise<void>[] = [];
    let builtCount = 0;
    let closedCount = 0;
    let active = 0;
    let maxConcurrent = 0;
    const seen: string[] = [];
    const connIds = new Set<number>();

    const services = Layer.effect(
      FakeConn,
      Effect.acquireRelease(
        Effect.sync(() => ({ id: ++builtCount })),
        () =>
          Effect.sync(() => {
            closedCount++;
          }),
      ),
    );

    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const upstreamFetched = yield* upstreamReviewBatch({
            background: (work) => {
              backgroundWork.push(work);
            },
            services,
            consider: (pkg) =>
              Effect.gen(function* () {
                const conn = yield* FakeConn;
                connIds.add(conn.id);
                active++;

                if (active > maxConcurrent) maxConcurrent = active;
                seen.push(pkg.name);
                yield* Effect.promise(() => new Promise((r) => setTimeout(r, 5)));
                active--;
              }),
            onFailure: (name, cause) => {
              throw new Error(`unexpected failure for ${name}: ${String(cause)}`);
            },
          });

          const names = ["@next/env", "sharp", "@next/swc-darwin-x64", "@next/swc-darwin-arm64", "@next/swc-linux-x64-gnu", "@next/swc-linux-x64-musl", "@next/safe-image-optimization", "caniuse-lite"];

          for (const name of names) {
            const held = pool.backgroundLease();
            expect(held.take(1024)).toBe(true);
            yield* upstreamFetched(fakePackage(name), held);
          }

          // Nothing runs or opens a DB connection while the foreground request scope is still open.
          expect(builtCount).toBe(0);
          expect(seen).toEqual([]);
          expect(backgroundWork.length).toBe(0);
          expect(pool.charged).toBe(names.length * 1024);
        }),
      ),
    );

    expect(backgroundWork.length).toBe(1);
    await Promise.all(backgroundWork);

    expect(builtCount).toBe(1);
    expect(closedCount).toBe(1);
    expect(maxConcurrent).toBe(1);
    expect(connIds.size).toBe(1);
    expect(seen.length).toBe(8);
    expect(pool.charged).toBe(0);
  });

  test("releases aborted leases immediately while queued and skips them on drain", async () => {
    const pool = new MemoryPool(1024 * 1024);
    const backgroundWork: Promise<void>[] = [];
    const seen: string[] = [];

    const services = Layer.succeed(FakeConn, { id: 1 });

    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const upstreamFetched = yield* upstreamReviewBatch({
            background: (work) => {
              backgroundWork.push(work);
            },
            services,
            consider: (pkg) =>
              Effect.sync(() => {
                seen.push(pkg.name);
              }),
            onFailure: () => {
              throw new Error("unexpected failure");
            },
          });

          const abortedLease = pool.backgroundLease();
          expect(abortedLease.take(2048)).toBe(true);
          yield* upstreamFetched(fakePackage("expired-pkg"), abortedLease);

          const liveLease = pool.backgroundLease();
          expect(liveLease.take(2048)).toBe(true);
          yield* upstreamFetched(fakePackage("live-pkg"), liveLease);

          // Aborting before scope close immediately returns its weight to the pool.
          abortedLease.stop();
          expect(pool.charged).toBe(2048);
        }),
      ),
    );

    await Promise.all(backgroundWork);
    expect(seen).toEqual(["live-pkg"]);
    expect(pool.charged).toBe(0);
  });

  test("stops draining and releases all remaining leases on DatabaseUnavailable", async () => {
    const pool = new MemoryPool(1024 * 1024);
    const backgroundWork: Promise<void>[] = [];
    const attempted: string[] = [];
    const failures: (string | null)[] = [];

    const services = Layer.succeed(FakeConn, { id: 1 });

    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const upstreamFetched = yield* upstreamReviewBatch({
            background: (work) => {
              backgroundWork.push(work);
            },
            services,
            consider: (pkg) =>
              Effect.suspend(() => {
                attempted.push(pkg.name);

                return Effect.fail(new StoreError({ operation: "considerUpstream: peek", cause: new DatabaseUnavailable({ reason: "timed out", cause: new StatementTimeout({ ms: 8_000 }) }) }));
              }),
            onFailure: (name) => {
              failures.push(name);
            },
          });

          for (const name of ["pkg-a", "pkg-b", "pkg-c"]) {
            const held = pool.backgroundLease();
            expect(held.take(1024)).toBe(true);
            yield* upstreamFetched(fakePackage(name), held);
          }
        }),
      ),
    );

    await Promise.all(backgroundWork);
    expect(attempted).toEqual(["pkg-a"]);
    expect(failures).toEqual(["pkg-a"]);
    expect(pool.charged).toBe(0);
  });

  test("releases all queued leases if building services fails", async () => {
    const pool = new MemoryPool(1024 * 1024);
    const backgroundWork: Promise<void>[] = [];
    const failures: (string | null)[] = [];

    const failingServices = Layer.effect(
      FakeConn,
      Effect.fail(new StoreError({ operation: "connect", cause: new Error("connection refused") })),
    );

    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const upstreamFetched = yield* upstreamReviewBatch({
            background: (work) => {
              backgroundWork.push(work);
            },
            services: failingServices,
            consider: () => Effect.void,
            onFailure: (name) => {
              failures.push(name);
            },
          });

          for (const name of ["pkg-1", "pkg-2"]) {
            const held = pool.backgroundLease();
            expect(held.take(1024)).toBe(true);
            yield* upstreamFetched(fakePackage(name), held);
          }
        }),
      ),
    );

    await Promise.all(backgroundWork);
    expect(failures).toEqual([null]);
    expect(pool.charged).toBe(0);
  });
});
