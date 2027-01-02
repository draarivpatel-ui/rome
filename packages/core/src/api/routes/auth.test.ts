import { afterAll, describe, expect, it } from "@rstest/core";
import { buildApp } from "../index.js";
import type { ApiConfig } from "../deps.js";
import { buildTestDeps, createTestDb } from "../../test/helpers.js";

const testDb = createTestDb();
afterAll(() => testDb.close());

describe("POST /api/auth/login", () => {
  it("counts the visitor behind a trusted proxy, not forged leading entries", async () => {
    const deps = await buildTestDeps(testDb.db);
    const config: ApiConfig = {
      port: 0,
      host: "127.0.0.1",
      trustedProxies: ["10.0.0.2/32"],
    };
    const { app } = buildApp(deps, config);
    const statuses: number[] = [];

    for (let attempt = 1; attempt <= 6; attempt++) {
      const res = await app.request("/api/auth/login", {
        method: "POST",
        headers: {
          "X-Forwarded-For": `198.51.100.${attempt}, 203.0.113.8, 10.0.0.2`,
        },
      });
      statuses.push(res.status);
    }

    expect(statuses).toEqual([400, 400, 400, 400, 400, 429]);
  });
});
