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

// ---------------------------------------------------------------------------
// Exactly-once delivery when the same event name is subscribed more than once.
//
// On real hosts, each ctx.events.on() opens its own host-side subscription and
// the host forwards an event once PER subscription; the worker runtime then
// dispatches every forwarded copy to every matching local handler. Two
// subscriptions to one name therefore run each handler twice. The SDK test
// harness dispatches each emit exactly once, so it cannot reproduce that; this
// test wraps the harness to forward N times for N subscriptions, the way the
// host does, and asserts the notification still posts once.
// ---------------------------------------------------------------------------
describe("exactly-once notification with duplicate subscriptions (host N-per-subscription delivery)", () => {
  it("posts one Slack message per issue.created even though the worker subscribes to it twice", async () => {
    const { harness, posts } = makeScopedHarness(BASE_CONFIG);

    // Model the host: count subscriptions per name, and on emit deliver the
    // event once per subscription to ALL handlers of that name.
    const registrations: Array<{ name: string; fn: (e: unknown) => unknown }> = [];
    (harness.ctx.events as { on: (name: string, fn: (e: unknown) => unknown) => void }).on =
      (name, fn) => { registrations.push({ name, fn }); };
    const deliverLikeHost = async (event: { eventType: string; companyId: string; entityId?: string; payload: unknown }) => {
      const subs = registrations.filter((r) => r.name === event.eventType);
      for (let i = 0; i < subs.length; i++) {
        for (const r of subs) await r.fn(event);
      }
    };

    await plugin.definition.setup(harness.ctx);
    const subCount = registrations.filter((r) => r.name === "issue.created").length;

    await deliverLikeHost({ eventType: "issue.created", companyId: COMPANY, entityId: "i-dup", payload: { title: "dup" } });

    const slackPosts = posts.filter((p) => p.url.includes("chat.postMessage"));
    expect(subCount, "sanity: with the multiplexer the worker holds exactly one host subscription for issue.created").toBe(1);
    expect(slackPosts).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// Scheduled jobs on hosts that dispatch runJob with no company scope.
//
// The host's plugin-job-scheduler sends runJob {jobKey, runId, trigger,
// scheduledAt} and nothing else, and the SDK gate denies company-scoped
// state/config reads made outside a company-scoped invocation. On Paperclip
// 2026.722.0 this produced one "job execution failed" per tick, forever, for
// check-escalation-timeouts and check-watches. The worker now: (a) degrades
// health ONCE and returns quietly on later ticks, and (b) runs watches inline
// under event scope instead of via a job at all.
// ---------------------------------------------------------------------------
describe("scheduled jobs on hosts that give runJob no company scope", () => {
  function denyCompanyStateInsideJobs(harness: ReturnType<typeof makeScopedHarness>["harness"]) {
    // Model the host: inside a job there is no invocation scope, so any
    // company-scoped state call is denied. Outside jobs the harness is normal.
    let inJob = false;
    let deniedCalls = 0;
    const realGet = harness.ctx.state.get.bind(harness.ctx.state);
    (harness.ctx.state as { get: (q: { scopeKind: string; scopeId: string; stateKey: string }) => Promise<unknown> }).get =
      async (q) => {
        if (inJob && q.scopeKind === "company") {
          deniedCalls += 1;
          throw new Error(HOST_ERROR.replace("config.get", "state.get"));
        }
        return realGet(q as never);
      };
    const realRunJob = harness.runJob.bind(harness);
    harness.runJob = async (jobKey: string, partial?: Parameters<typeof realRunJob>[1]) => {
      inJob = true;
      try { return await realRunJob(jobKey, partial); } finally { inJob = false; }
    };
    return { deniedCount: () => deniedCalls };
  }

  it("check-escalation-timeouts degrades health once and stops calling the host on later ticks", async () => {
    const { harness } = makeScopedHarness(BASE_CONFIG);
    const denied = denyCompanyStateInsideJobs(harness);
    await plugin.definition.setup(harness.ctx);
    // Prime the per-company runtime under an event scope, as a real host would
    // have done long before the first tick.
    await harness.emit("issue.created", { title: "prime" }, { companyId: COMPANY, entityId: "p1" });

    await expect(harness.runJob("check-escalation-timeouts")).resolves.toBeUndefined();
    const health = await plugin.definition.onHealth!();
    expect(health.status).toBe("degraded");
    expect(health.message).toMatch(/no company scope/);
    const afterFirst = denied.deniedCount();
    expect(afterFirst).toBeGreaterThan(0);

    await harness.runJob("check-escalation-timeouts");
    await harness.runJob("daily-digest");
    expect(denied.deniedCount(), "later ticks must not touch the host again").toBe(afterFirst);
  });

  it("registers no check-watches job; watches fire inline from the event that matches", async () => {
    expect(manifest.jobs?.some((j) => j.jobKey === "check-watches")).toBe(false);

    const { harness, posts } = makeScopedHarness(BASE_CONFIG);
    harness.seed({
      agents: [{ id: "agent-1", companyId: COMPANY, name: "Watcher", status: "idle" } as never],
    });
    await harness.ctx.state.set(
      { scopeKind: "instance", scopeId: "global", stateKey: "global-watches-list" },
      [{
        id: "w1", channelId: "C_WATCH", threadTs: "1700000000.000001", companyId: COMPANY,
        eventPattern: "issue.*", agentId: "agent-1", prompt: "Look at {{title}}",
        createdAt: new Date(0).toISOString(), createdBy: "U1", triggerCount: 0,
      }],
    );
    await plugin.definition.setup(harness.ctx);
    await harness.emit("issue.created", { title: "watched" }, { companyId: COMPANY, entityId: "w-issue" });

    const watchPosts = posts.filter(
      (p) => p.url.includes("chat.postMessage") && (p.body as { channel: string }).channel === "C_WATCH",
    );
    expect(watchPosts, "the watch should post to its own channel from the event handler, no job involved").toHaveLength(1);
  });
});
