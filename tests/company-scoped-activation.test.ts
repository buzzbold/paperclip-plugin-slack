import { describe, it, expect } from "vitest";
import { createTestHarness } from "@paperclipai/plugin-sdk/testing";
import plugin from "../src/worker.js";
import manifest from "../src/manifest.js";

// ---------------------------------------------------------------------------
// Activation on company-scoped hosts (upstream issue #31).
//
// Paperclip hosts since v2026.512 deny `ctx.config.get()` and
// `ctx.secrets.resolve()` made outside a company-scoped invocation with
// "company context is required" (plugin-sdk host-client-factory,
// resolveRequiredCompanyId). setup() runs with no company scope. The worker
// used to read config eagerly there and gate every registration behind the
// token it resolved, so on those hosts setup threw and the plugin activated
// with zero handlers.
//
// The SDK test harness does NOT enforce that scoping (its config.get ignores
// its argument), so a plain harness test cannot reproduce the failure. This
// test wraps config.get to throw exactly what the host throws when no
// companyId is passed, then drives the REAL worker: setup must complete, and
// an issue.created event must still produce a Slack post.
// ---------------------------------------------------------------------------

const COMPANY = "co_test";
const HOST_ERROR = 'Plugin "test" is not allowed to perform "config.get": company context is required';

function makeScopedHarness(config: Record<string, unknown>) {
  const harness = createTestHarness({ manifest, config });
  const posts: Array<{ url: string; body: unknown }> = [];

  // Enforce the host's scoping rule the harness omits.
  const realGet = harness.ctx.config.get.bind(harness.ctx.config);
  (harness.ctx.config as { get: (companyId?: string) => Promise<Record<string, unknown>> }).get =
    async (companyId?: string) => {
      if (!companyId) throw new Error(HOST_ERROR);
      return realGet();
    };
  const realResolve = harness.ctx.secrets.resolve.bind(harness.ctx.secrets);
  (harness.ctx.secrets as { resolve: (ref: string, opts?: { companyId?: string }) => Promise<string> }).resolve =
    async (ref: string, opts?: { companyId?: string }) => {
      if (!opts?.companyId) throw new Error(HOST_ERROR.replace("config.get", "secrets.resolve"));
      return realResolve(ref);
    };

  // Capture outbound Slack calls instead of hitting the network.
  (harness.ctx.http as { fetch: (url: string, init?: RequestInit) => Promise<Response> }).fetch =
    async (url: string, init?: RequestInit) => {
      posts.push({ url, body: init?.body ? JSON.parse(String(init.body)) : null });
      return new Response(JSON.stringify({ ok: true, ts: "1700000000.000100", channel: "C_TEST" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

  harness.seed({ companies: [{ id: COMPANY, name: "Test Co" } as never] });
  return { harness, posts };
}

const BASE_CONFIG = {
  slackTokenRef: "secret-token-uuid",
  slackSigningSecretRef: "secret-signing-uuid",
  defaultChannelId: "C_TEST",
  notifyOnIssueCreated: true,
};

describe("activation on hosts that require company scope for config.get", () => {
  it("setup completes even though unscoped config.get throws", async () => {
    const { harness } = makeScopedHarness(BASE_CONFIG);
    await expect(plugin.definition.setup(harness.ctx)).resolves.toBeUndefined();
    // Sanity: the harness shim really does throw when called the old way.
    await expect(harness.ctx.config.get()).rejects.toThrow("company context is required");
  });

  it("issue.created still posts to Slack, resolving config and token per company", async () => {
    const { harness, posts } = makeScopedHarness(BASE_CONFIG);
    await plugin.definition.setup(harness.ctx);

    await harness.emit(
      "issue.created",
      { title: "Scoped activation works", status: "todo", priority: "medium" },
      { companyId: COMPANY, entityId: "issue-1", entityType: "issue" },
    );

    const slackPost = posts.find((p) => p.url.includes("chat.postMessage"));
    expect(slackPost, "expected a chat.postMessage call").toBeDefined();
    expect((slackPost!.body as { channel: string }).channel).toBe("C_TEST");
  });

  it("does nothing, and does not throw, for a company with no token configured", async () => {
    const { harness, posts } = makeScopedHarness({ ...BASE_CONFIG, slackTokenRef: "" });
    await plugin.definition.setup(harness.ctx);
    await harness.emit("issue.created", { title: "no token" }, { companyId: COMPANY, entityId: "issue-2" });
    expect(posts.filter((p) => p.url.includes("chat.postMessage"))).toHaveLength(0);
  });

  it("re-reads notify flags per event so a toggle needs no restart (issue #21, kept)", async () => {
    const { harness, posts } = makeScopedHarness(BASE_CONFIG);
    await plugin.definition.setup(harness.ctx);
    await harness.emit("issue.created", { title: "one" }, { companyId: COMPANY, entityId: "i1" });
    harness.setConfig({ ...BASE_CONFIG, notifyOnIssueCreated: false });
    await harness.emit("issue.created", { title: "two" }, { companyId: COMPANY, entityId: "i2" });
    expect(posts.filter((p) => p.url.includes("chat.postMessage"))).toHaveLength(1);
  });
});
