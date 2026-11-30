// A POST naming a Server Action (a Next-Action header) gets a 400 from proxy.ts. The site has no Server Actions, and
// Next.js answered a form-encoded one by rendering the not-found page from the page's prerendered shell, which throws
// "Couldn't find all resumable slots" and was reported as code=internal on POST_action_home (scanners, 2026-11-30).
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { NextRequest } from "next/server";
import { proxy } from "../proxy";

const SCANNER = { "content-type": "application/x-www-form-urlencoded", "next-action": "x" };

function post(path: string, headers: Record<string, string>, body = "a=b&c=d&e=fgh"): Promise<Response> {
  return proxy(new NextRequest(`https://apmjs.dev${path}`, { method: "POST", headers, body }));
}

describe("a POST naming a Server Action", () => {
  test("is a 400 with a plain-text reason, never cached, on the home page and any other page", async () => {
    for (const path of ["/", "/docs", "/does-not-exist"]) {
      const res = await post(path, SCANNER);

      expect(res.status).toBe(400);
      expect(await res.text()).toBe("Invalid Server Action request.");
      expect(res.headers.get("content-type")).toBe("text/plain; charset=utf-8");
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    }
  });

  test("is a 400 whatever the body or the action id", async () => {
    expect((await post("/", { "content-type": "multipart/form-data; boundary=x", "next-action": "7f".repeat(21) }, "--x--\r\n")).status).toBe(400);
    expect((await post("/", { "content-type": "text/plain;charset=UTF-8", "next-action": "" }, "[]")).status).toBe(400);
  });

  test("a form POST without one, and a GET with one, still go on to the site", async () => {
    const form = await post("/", { "content-type": "application/x-www-form-urlencoded" });
    const get = await proxy(new NextRequest("https://apmjs.dev/", { headers: { "next-action": "x" } }));

    expect(form.headers.get("x-middleware-next")).toBe("1");
    expect(get.headers.get("x-middleware-next")).toBe("1");
  });
});

test("the site has no Server Actions, so nothing proxy.ts refuses could be one of ours", () => {
  const root = join(import.meta.dir, "..");

  const dirs = [root, ...["app", "components", "lib"].map((d) => join(root, d)), join(root, "../../packages/core/src")];

  const sources = dirs.flatMap((dir) =>
    readdirSync(dir, { recursive: dir !== root, encoding: "utf8" })
      .filter((f) => /\.(tsx?|jsx?|mjs)$/.test(f))
      .map((f) => join(dir, f))
      .filter((f) => f !== import.meta.path),
  );

  expect(sources.length).toBeGreaterThan(50);
  // a directive anywhere: at the top of a module, or inline in a function body after code or a comment
  expect(sources.filter((f) => /["']use server["']/.test(readFileSync(f, "utf8")))).toEqual([]);
});
