import { expect, test } from "bun:test";
import { NextRequest } from "next/server";
import { proxy } from "../proxy.ts";

function status(headers: Record<string, string>): number {
  return proxy(new NextRequest("http://127.0.0.1:4180/api/data", { headers })).status;
}

test("a name this console was not given is refused, even when the browser calls it same-origin", () => {
  expect(status({ host: "evil.test:4180", "sec-fetch-site": "same-origin" })).toBe(421);
  expect(status({ host: "localhost.evil.test", "sec-fetch-site": "same-origin" })).toBe(421);
});

test("loopback names pass", () => {
  for (const host of ["localhost:4180", "127.0.0.1:4180", "[::1]:4180"]) {
    expect(status({ host, "sec-fetch-site": "same-origin" })).toBe(200);
  }
});

test("a cross-site request to a known host is still refused", () => {
  expect(status({ host: "localhost:4180", "sec-fetch-site": "cross-site" })).toBe(403);
});
