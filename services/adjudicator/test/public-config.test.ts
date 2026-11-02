import { afterEach, expect, test } from "bun:test";
import { makeClient } from "../src/llm/factory.ts";
import { makeDefaultConfig, resolveRoleClient } from "../src/core/models.ts";
import { defaultSourceClient } from "../src/evidence.ts";
import { liveWriteRefusal } from "../src/disposition/dispatch.ts";

const names = ["LLM_URL", "LLM_API_KEY", "ALLOW_GATEWAY_CODE", "GITLAB_URL", "GITLAB_TOKEN"] as const;
const saved = Object.fromEntries(names.map((n) => [n, process.env[n]]));
afterEach(() => {
  for (const n of names) {
    if (saved[n] === undefined) delete process.env[n];
    else process.env[n] = saved[n];
  }
});

test("trusted gateway requires an explicit endpoint", () => {
  process.env.LLM_API_KEY = "synthetic-test-key";
  delete process.env.LLM_URL;
  expect(() => makeClient("trusted-gateway")).toThrow("LLM_URL");
});

test("trusted gateway requires code-egress opt-in before a source-bearing role can execute", () => {
  process.env.LLM_URL = "https://gateway.test/v1";
  process.env.LLM_API_KEY = "synthetic-test-key";
  delete process.env.ALLOW_GATEWAY_CODE;
  const config = makeDefaultConfig({ roleModels: { judge: { provider: "trusted-gateway", model: "test-model" } } });
  expect(() => resolveRoleClient("judge", config)).toThrow("ALLOW_GATEWAY_CODE");
  process.env.ALLOW_GATEWAY_CODE = "1";
  expect(resolveRoleClient("judge", config).model.provider).toBe("trusted-gateway");
});

test("source access needs both explicit URL and token", () => {
  delete process.env.GITLAB_TOKEN;
  process.env.GITLAB_URL = "https://gitlab.test";
  expect(defaultSourceClient()).toBeUndefined();
  process.env.GITLAB_TOKEN = "synthetic-test-token";
  delete process.env.GITLAB_URL;
  expect(defaultSourceClient()).toBeUndefined();
});

test("reserved example endpoints cannot receive live disposition writes", () => {
  expect(liveWriteRefusal("fortify-ssc", { url: "https://ssc.example.invalid/api/v1", body: {} }, "instanceId")).toContain("configured scanner endpoint");
});
