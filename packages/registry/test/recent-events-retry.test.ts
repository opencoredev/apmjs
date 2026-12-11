// GET /-/apm/v1/recent's one read (Store.recentEvents) on a real Postgres that refuses it once. On production the
// feed answered 500 db_error twice (2026-12-10 22:37:45Z, 2026-12-11 12:52:27Z): its statement got an ErrorResponse
// from the server ("PgConnection: Query failed"), not a timeout or a lost connection, and the polls 32 s before and
// after were answered. Hyperdrive reports its own failures (a pool it could not get a connection from, an origin it
// could not reach, an internal error) that way, with SQLSTATE 58000. Here a view in front of `events` raises the code a
// test picks for its first `failures` reads, as such a server would.
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { Cause, Effect, Exit, Option } from "effect";
import { Client } from "pg";
import { freshDatabase } from "../../../tests/acceptance/postgres.ts";
import { isDatabaseUnavailable, sqlState } from "../src/db-health.ts";
import { Store } from "../src/db.ts";
import { StoreError } from "../src/errors.ts";
import { RECENT_HIDDEN } from "../src/apm.ts";

let db: { url: string; drop: () => Promise<void> };

beforeEach(async () => {
  db = await freshDatabase();
  await sql(`
    ALTER TABLE events RENAME TO events_stored;
    CREATE TABLE refusal (failures int NOT NULL, code text NOT NULL);
    INSERT INTO refusal VALUES (0, '58000');
    CREATE SEQUENCE reads;
    CREATE FUNCTION refuse_first() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
    DECLARE
      n bigint := nextval('reads');
      r refusal%ROWTYPE;
    BEGIN
      SELECT * INTO r FROM refusal;
      IF n <= r.failures THEN
        RAISE EXCEPTION 'Internal error.' USING ERRCODE = r.code;
      END IF;
      RETURN true;
    END $$;
    CREATE VIEW events AS SELECT * FROM events_stored WHERE (SELECT refuse_first());
    INSERT INTO events_stored (package, kind, actor, at, detail) VALUES ('left-pad', 'publish', 'leo', 1, '{"version":"1.0.0"}');
  `);
});

afterEach(async () => {
  await db?.drop();
});

async function sql(text: string): Promise<void> {
  const c = new Client({ connectionString: db.url });

  await c.connect();

  try {
    await c.query(text);
  } finally {
    await c.end();
  }
}

/** How many times the feed's statement reached the server. */
async function reads(): Promise<number> {
  const c = new Client({ connectionString: db.url });

  await c.connect();

  try {
    const r = await c.query<{ n: string }>("SELECT CASE WHEN is_called THEN last_value ELSE 0 END AS n FROM reads");

    return Number(r.rows[0]?.n ?? 0);
  } finally {
    await c.end();
  }
}

/** One request's read of the feed, as recentResponse makes it. */
const feed = () =>
  Effect.runPromiseExit(
    Effect.gen(function* () {
      const store = yield* Store;

      return yield* store.recentEvents(["publish"], 4, RECENT_HIDDEN);
    }).pipe(Effect.provide(Store.postgres(db.url)), Effect.scoped),
  );

function storeError(exit: Exit.Exit<unknown, StoreError>): StoreError | null {
  return Exit.isSuccess(exit) ? null : Option.getOrNull(Cause.findErrorOption(exit.cause));
}

describe("the recent feed's read", () => {
  for (const code of ["58000", "XX000"]) {
    test(`a server that refuses it once (SQLSTATE ${code}) is asked once more, and the feed is answered`, async () => {
      await sql(`UPDATE refusal SET failures = 1, code = '${code}'`);

      const exit = await feed();

      expect(Exit.isSuccess(exit) ? exit.value.map((e) => e.package) : storeError(exit)).toEqual(["left-pad"]);
      expect(await reads()).toBe(2);
    });
  }

  test("a server that keeps refusing it with Hyperdrive's 58000 is asked twice, then the database is unavailable (a 503, not a 500)", async () => {
    await sql("UPDATE refusal SET failures = 100, code = '58000'");

    const err = storeError(await feed());

    expect(err).not.toBeNull();
    expect(err !== null && isDatabaseUnavailable(err)).toBe(true);
    expect(err === null ? null : sqlState(err)).toBe("58000");
    expect(await reads()).toBe(2);
  });

  test("an SQL error a second try cannot fix is not tried again, and stays a store error", async () => {
    await sql("UPDATE refusal SET failures = 100, code = '22012'");

    const err = storeError(await feed());

    expect(err).not.toBeNull();
    expect(err !== null && isDatabaseUnavailable(err)).toBe(false);
    expect(err === null ? null : sqlState(err)).toBe("22012");
    // what production logged for both 500s (worker.ts logFailure, String(e.cause))
    expect(String(err?.cause)).toBe("effect/sql/SqlError: PgConnection: Query failed");
    expect(await reads()).toBe(1);
  });
});
