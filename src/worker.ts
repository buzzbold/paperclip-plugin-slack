import { createHmac, timingSafeEqual } from "node:crypto";
import {
  definePlugin,
  runWorker,
  type PluginContext,
  type PluginEvent,
  type PluginWebhookInput,
  type PluginHealthDiagnostics,
} from "@paperclipai/plugin-sdk";
import { WEBHOOK_KEYS, STATE_KEYS, PLUGIN_ID } from "./constants.js";
import { postMessage, respondToAction, respondEphemeral } from "./slack-api.js";
import type { SlackMessage } from "./slack-api.js";
import type { SlackConfig, EscalationRecord, CommandDefinition, SessionEntry } from "./types.js";
import {
  spawnAgent,
  closeAgent,
  routeMessageToAgent,
  handleAgentOutput,
  handleHandoffAction,
  handleDiscussionAction,
  handleAcpSlashCommand,
  startDiscussion,
  buildHandoffBlocks,
} from "./acp-bridge.js";
import {
  setBaseUrl,
  formatIssueCreated,
  formatIssueDone,
  formatApprovalCreated,
  formatApprovalResolved,
  formatAgentError,
  formatAgentConnected,
  formatBudgetThreshold,
  formatOnboardingMilestone,
  formatDailyDigest,
  formatEscalationMessage,
  formatEscalationResolved,
} from "./formatters.js";
import { processMediaFile, isMediaFile } from "./media-pipeline.js";
import {
  registerCommand,
  handleCommandsSlash,
  tryCustomCommand,
  parseCommand,
} from "./custom-commands.js";
import {
  registerWatch,
  removeWatch,
  listWatches,
  checkWatches,
  BUILTIN_WATCH_TEMPLATES,
} from "./proactive-suggestions.js";
import { resolveStartupSlackToken, type SlackRuntimeHealth } from "./runtime-token.js";

let pluginCtx: PluginContext;
let pluginToken: string;
let pluginConfig: SlackConfig;

/** Everything a handler needs, resolved for one company. */
interface CompanyRuntime {
  companyId: string;
  config: SlackConfig;
  token: string | null;
  signingSecret: string | null;
}
let runtimeHealth: SlackRuntimeHealth = { status: "ok" };

// --- Slack signature verification ---

let slackSigningSecret: string | null = null;

function verifySlackSignature(
  headers: Record<string, string | string[]>,
  rawBody: string,
): boolean {
  if (!slackSigningSecret) return true; // skip if not configured

  const timestamp = String(
    headers["x-slack-request-timestamp"] ??
    headers["X-Slack-Request-Timestamp"] ?? ""
  );
  const signature = String(
    headers["x-slack-signature"] ??
    headers["X-Slack-Signature"] ?? ""
  );

  if (!timestamp || !signature) return false;

  // Reject requests older than 5 minutes to prevent replay attacks
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - Number(timestamp)) > 300) return false;

  const baseString = `v0:${timestamp}:${rawBody}`;
  const hmac = createHmac("sha256", slackSigningSecret)
    .update(baseString)
    .digest("hex");
  const expected = `v0=${hmac}`;

  if (expected.length !== signature.length) return false;
  return timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

// --- Helpers ---

async function resolveChannel(
  ctx: PluginContext,
  companyId: string,
  fallback: string,
): Promise<string | null> {
  const override = await ctx.state.get({
    scopeKind: "company",
    scopeId: companyId,
    stateKey: STATE_KEYS.slackChannel,
  });
  return (override as string) ?? fallback ?? null;
}

function parseSlashCommand(rawBody: string): {
  command: string;
  text: string;
  responseUrl: string;
  userId: string;
  channelId: string;
  threadTs: string;
} {
  const params = new URLSearchParams(rawBody);
  return {
    command: params.get("command") ?? "",
    text: params.get("text") ?? "",
    responseUrl: params.get("response_url") ?? "",
    userId: params.get("user_id") ?? "",
    channelId: params.get("channel_id") ?? "",
    threadTs: params.get("thread_ts") ?? "",
  };
}

function statusBadge(status: string): string {
  const badges: Record<string, string> = {
    active: ":large_green_circle:",
    running: ":large_green_circle:",
    idle: ":white_circle:",
    paused: ":double_vertical_bar:",
    error: ":red_circle:",
    pending_approval: ":hourglass:",
    terminated: ":black_circle:",
  };
  return badges[status] ?? ":white_circle:";
}

function genId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

// --- Slash command routing ---

async function handleSlashCommand(ctx: PluginContext, rawBody: string): Promise<void> {
  const { text, responseUrl, channelId, threadTs } = parseSlashCommand(rawBody);
  const parts = text.trim().split(/\s+/);
  const subcommand = parts[0]?.toLowerCase() ?? "";
  const arg = parts[1]?.toLowerCase() ?? "";

  const companies = await ctx.companies.list({ limit: 1, offset: 0 });
  const companyId = companies[0]?.id ?? "";

  try {
    switch (subcommand) {
      case "status":
        await handleStatusCommand(ctx, companyId, responseUrl);
        break;
      case "help":
      case "":
        await handleHelpCommand(ctx, responseUrl);
        break;
      case "agents":
        await handleAgentsCommand(ctx, companyId, responseUrl);
        break;
      case "issues":
        await handleIssuesCommand(ctx, companyId, responseUrl, arg);
        break;
      case "approve":
        await handleApproveCommand(ctx, responseUrl, arg);
        break;
      case "acp": {
        const acpText = parts.slice(1).join(" ");
        await handleAcpSlashCommand(ctx, pluginToken, {
          channel: channelId,
          threadTs,
          text: acpText,
          companyId,
        });
        break;
      }
      case "commands":
        await handleCommandsSlash(ctx, companyId, responseUrl);
        break;
      case "watches": {
        const watches = await listWatches(ctx, companyId);
        if (watches.length === 0) {
          await respondEphemeral(ctx, responseUrl, {
            text: "No active watches. Use the `register_watch` tool to add watches.",
          });
        } else {
          const lines = watches.map((w) =>
            `:bell: \`${w.eventPattern}\` -> *${w.agentId}* (triggered ${w.triggerCount}x)`
          );
          await respondEphemeral(ctx, responseUrl, {
            text: `${watches.length} active watch(es)`,
            blocks: [
              {
                type: "header",
                text: { type: "plain_text", text: `Active Watches (${watches.length})` },
              },
              {
                type: "section",
                text: { type: "mrkdwn", text: lines.join("\n") },
              },
            ],
          });
        }
        break;
      }
      default:
        await respondEphemeral(ctx, responseUrl, {
          text: `Unknown command: \`${subcommand}\`. Use \`/clip help\` to see available commands.`,
        });
    }
    await ctx.metrics.write("slack.commands.handled", 1, { command_name: subcommand || "help" });
  } catch (err) {
    ctx.logger.warn("Slash command failed", { subcommand, err });
    await respondEphemeral(ctx, responseUrl, {
      text: "Something went wrong processing your command. Please try again.",
    });
  }
}

async function handleStatusCommand(ctx: PluginContext, companyId: string, responseUrl: string): Promise<void> {
  const agents = await ctx.agents.list({ companyId, limit: 100, offset: 0 });
  const activeAgents = agents.filter((a) => a.status === "active" || a.status === "running");
  const recentDone = await ctx.issues.list({ companyId, status: "done", limit: 5, offset: 0 });

  const agentSummary = activeAgents.length > 0
    ? activeAgents.map((a) => `${statusBadge(a.status)} ${a.name}`).join("\n")
    : "_No active agents_";

  const issueSummary = recentDone.length > 0
    ? recentDone.map((i) => `:white_check_mark: ${i.title}`).join("\n")
    : "_No recent completions_";

  await respondEphemeral(ctx, responseUrl, {
    text: `Status: ${activeAgents.length} active agents, ${recentDone.length} recent completions`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: "Paperclip Status" },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Active Agents (${activeAgents.length})*\n${agentSummary}` },
          { type: "mrkdwn", text: `*Recent Completions*\n${issueSummary}` },
        ],
      },
      {
        type: "actions",
        elements: [
          {
            type: "button",
            text: { type: "plain_text", text: "View Dashboard" },
            url: pluginConfig.paperclipBaseUrl,
            action_id: "view_dashboard",
          },
        ],
      },
    ],
  });
}

async function handleHelpCommand(ctx: PluginContext, responseUrl: string): Promise<void> {
  await respondEphemeral(ctx, responseUrl, {
    text: "Available /clip commands",
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: "Paperclip Slash Commands" },
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: [
            "`/clip status` - Show active agents and recent completions",
            "`/clip agents` - List all agents with status badges",
            "`/clip issues [open|done]` - List issues filtered by status",
            "`/clip approve <id>` - Approve a pending approval",
            "`/clip acp spawn <agent> [display]` - Add an agent to this thread",
            "`/clip acp status` - Show all agents in this thread",
            "`/clip acp close [name]` - Close a specific agent (or most recent)",
            "`/clip commands` - List registered custom commands",
            "`/clip watches` - List active event watches",
            "`/clip help` - Show this help message",
          ].join("\n"),
        },
      },
      {
        type: "context",
        elements: [
          { type: "mrkdwn", text: `<${pluginConfig.paperclipBaseUrl}|Open Paperclip Dashboard>` },
        ],
      },
    ],
  });
}

async function handleAgentsCommand(ctx: PluginContext, companyId: string, responseUrl: string): Promise<void> {
  const agents = await ctx.agents.list({ companyId, limit: 100, offset: 0 });

  if (agents.length === 0) {
    await respondEphemeral(ctx, responseUrl, { text: "No agents found." });
    return;
  }

  const lines = agents.map((a) => `${statusBadge(a.status)} *${a.name}* - \`${a.status}\``);

  await respondEphemeral(ctx, responseUrl, {
    text: `${agents.length} agents`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: `Agents (${agents.length})` },
      },
      {
        type: "section",
        text: { type: "mrkdwn", text: lines.join("\n") },
      },
    ],
  });
}

async function handleIssuesCommand(ctx: PluginContext, companyId: string, responseUrl: string, filter: string): Promise<void> {
  const status = filter === "done" ? "done" as const : filter === "open" ? "todo" as const : undefined;
  const issues = await ctx.issues.list({ companyId, status, limit: 10, offset: 0 });

  if (issues.length === 0) {
    await respondEphemeral(ctx, responseUrl, { text: `No ${status ?? ""} issues found.` });
    return;
  }

  const lines = issues.map((i) => {
    const badge = i.status === "done" ? ":white_check_mark:" : ":blue_book:";
    return `${badge} *${i.title}* - \`${i.status}\``;
  });

  await respondEphemeral(ctx, responseUrl, {
    text: `${issues.length} issues`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: `Issues${status ? ` (${status})` : ""} - showing ${issues.length}` },
      },
      {
        type: "section",
        text: { type: "mrkdwn", text: lines.join("\n") },
      },
    ],
  });
}

async function handleApproveCommand(ctx: PluginContext, responseUrl: string, approvalId: string): Promise<void> {
  if (!approvalId) {
    await respondEphemeral(ctx, responseUrl, { text: "Usage: `/clip approve <approval-id>`" });
    return;
  }

  try {
    await ctx.http.fetch(
      `${pluginConfig.paperclipBaseUrl}/api/approvals/${approvalId}/approve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decidedByUserId: "slack:command" }),
      },
    );
    await respondEphemeral(ctx, responseUrl, { text: `:white_check_mark: Approval \`${approvalId}\` approved.` });
    await ctx.metrics.write("slack.approvals.decided", 1, { decision: "approve" });
  } catch (err) {
    ctx.logger.warn("Approve command failed", { approvalId, err });
    await respondEphemeral(ctx, responseUrl, { text: `:x: Failed to approve \`${approvalId}\`. Check the ID and try again.` });
  }
}

// --- Plugin definition ---

const plugin = definePlugin({
  async setup(rawCtx) {
    // Subscribe to the host ONCE per event name and fan out locally.
    //
    // ctx.events.on() both registers a local handler and opens a host-side
    // subscription. The host forwards an event once PER subscription, and the
    // worker runtime then dispatches each forwarded copy to EVERY local handler
    // whose name matches. So two on("issue.created") calls in one worker (this
    // plugin has one for notifications and one in the watch buffer below)
    // produce two deliveries of every issue.created, and the notification is
    // posted to Slack twice. Measured on paperclip 2026.722.0: two identical
    // Slack cards and two "Forwarded issue.created" activity rows per issue.
    // Multiplexing here keeps every existing on() call site unchanged and makes
    // delivery exactly-once per name.
    const fanout = new Map<string, Array<(event: PluginEvent) => Promise<void> | void>>();
    const ctx: PluginContext = {
      ...rawCtx,
      events: {
        ...rawCtx.events,
        on(name: string, filterOrFn: unknown, maybeFn?: unknown) {
          // Filtered subscriptions are rare and semantically distinct; pass
          // them straight through untouched.
          if (typeof filterOrFn !== "function") {
            return (rawCtx.events.on as (...args: unknown[]) => unknown)(name, filterOrFn, maybeFn);
          }
          const fn = filterOrFn as (event: PluginEvent) => Promise<void> | void;
          const existing = fanout.get(name);
          if (existing) {
            existing.push(fn);
            return;
          }
          fanout.set(name, [fn]);
          return rawCtx.events.on(name as never, (async (event: PluginEvent) => {
            for (const handler of fanout.get(name) ?? []) {
              await handler(event);
            }
          }) as never);
        },
      } as PluginContext["events"],
    } as PluginContext;

    pluginCtx = ctx;

    // Company-scoped runtime, resolved lazily.
    //
    // Paperclip hosts since v2026.512 deny `config.get()` and `secrets.resolve()`
    // made outside a company-scoped invocation (plugin-sdk
    // resolveRequiredCompanyId: "company context is required"). setup() runs
    // with no company scope, so the previous eager `ctx.config.get()` here
    // failed on those hosts and, because every handler registration sat below
    // the token gate, the plugin activated inert. This follows the SDK's own
    // documented pattern (see define-plugin.js): setup only registers, and each
    // handler resolves config and secrets with the companyId its event carries.
    //
    // Webhooks and jobs are dispatched WITHOUT a company scope on those hosts
    // (handleWebhook / runJob params carry no companyId), so config and
    // secrets are not resolvable inside them at all. Those paths read the
    // module-level mirrors below, which are populated by the same company's
    // events; on hosts that never scope webhooks they stay unset and the
    // inbound paths degrade to a clear log line rather than a stale or
    // cross-company value. That constraint is the platform's, not this
    // plugin's; when hosts scope webhooks the same path lights up unchanged.
    const runtimes = new Map<string, Promise<CompanyRuntime | null>>();

    const resolveRuntime = async (companyId: string): Promise<CompanyRuntime | null> => {
      const config = (await ctx.config.get(companyId)) as unknown as SlackConfig;
      if (config.paperclipBaseUrl) setBaseUrl(config.paperclipBaseUrl);
      if (!config.slackTokenRef) {
        ctx.logger.warn("No slackTokenRef configured, notifications disabled", { companyId });
        return { companyId, config, token: null, signingSecret: null };
      }
      const token = await resolveStartupSlackToken(ctx, config.slackTokenRef, (health) => {
        runtimeHealth = health;
      }, companyId);
      if (!token) {
        ctx.logger.warn("Slack runtime disabled because the Slack token could not be resolved", { companyId });
        return { companyId, config, token: null, signingSecret: null };
      }
      let signingSecret: string | null = null;
      if (config.slackSigningSecretRef) {
        try {
          signingSecret = await ctx.secrets.resolve(config.slackSigningSecretRef, { companyId, configPath: "slackSigningSecretRef" });
        } catch {
          ctx.logger.warn("Slack signing secret could not be resolved; webhook signature verification will fail closed", { companyId });
        }
      }
      pluginConfig = config;
      if (token) pluginToken = token;
      slackSigningSecret = signingSecret;
      return { companyId, config, token, signingSecret };
    };

    // Config is re-read on every call so flag changes (e.g. toggling
    // notifyOnAgentConnected) take effect without a worker restart; only the
    // token/secret resolution is memoised per company.
    const getConfig = async (companyId: string): Promise<SlackConfig> =>
      (await ctx.config.get(companyId)) as unknown as SlackConfig;

    const getRuntime = async (companyId: string): Promise<CompanyRuntime | null> => {
      if (!companyId) return null;
      let pending = runtimes.get(companyId);
      if (!pending) {
        pending = resolveRuntime(companyId).catch((err) => {
          runtimes.delete(companyId);
          ctx.logger.warn("Slack runtime resolution failed", { companyId, error: String(err) });
          return null;
        });
        runtimes.set(companyId, pending);
      }
      return pending;
    };

    // =========================================================================
    // PHASE 1: Escalation - using 3-arg ctx.tools.register with ToolRunContext
    // =========================================================================

    ctx.tools.register(
      "escalate_to_human",
      {
        displayName: "Escalate to Human",
        description: "Escalates the current conversation to a human operator via the configured Slack escalation channel.",
        parametersSchema: {
          type: "object",
          properties: {
            reason: { type: "string", description: "Why the agent is escalating" },
            confidence: { type: "number", description: "Agent confidence score (0-1)" },
            agentName: { type: "string", description: "Name of the escalating agent" },
            conversationHistory: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  role: { type: "string" },
                  text: { type: "string" },
                },
              },
              description: "Last N messages of conversation context",
            },
            agentReasoning: { type: "string", description: "Agent's reasoning for the escalation" },
            suggestedReply: { type: "string", description: "Agent's suggested reply for the human to use" },
          },
          required: ["reason"],
        },
      },
      async (params: unknown, runCtx) => {
        const rt = await getRuntime(runCtx.companyId);
        if (!rt || !rt.token) return { content: JSON.stringify({ error: "Slack runtime unavailable for this company" }) };
        const config = rt.config;
        const token = rt.token;
        const p = params as Record<string, unknown>;
        const companyId = runCtx.companyId;
        const escalationId = genId("esc");

        const record: EscalationRecord = {
          id: escalationId,
          reason: String(p.reason ?? ""),
          confidence: p.confidence != null ? Number(p.confidence) : undefined,
          agentName: p.agentName != null ? String(p.agentName) : undefined,
          conversationHistory: p.conversationHistory as Array<{ role: string; text: string }> | undefined,
          agentReasoning: p.agentReasoning != null ? String(p.agentReasoning) : undefined,
          suggestedReply: p.suggestedReply != null ? String(p.suggestedReply) : undefined,
          status: "open",
          createdAt: new Date().toISOString(),
        };

        const channelId = config.escalationChatId || config.approvalsChannelId || config.defaultChannelId;
        if (!channelId) {
          return { error: "No escalation channel configured" };
        }

        const message = formatEscalationMessage(record);
        const result = await postMessage(ctx, token, channelId, message);

        if (result.ok && result.ts) {
          await ctx.state.set(
            { scopeKind: "company", scopeId: companyId, stateKey: STATE_KEYS.escalationTs(escalationId) },
            result.ts,
          );
          await ctx.state.set(
            { scopeKind: "company", scopeId: companyId, stateKey: STATE_KEYS.escalationChannel(escalationId) },
            channelId,
          );
          await ctx.state.set(
            { scopeKind: "company", scopeId: companyId, stateKey: STATE_KEYS.escalationRecord(escalationId) },
            record,
          );
          await ctx.activity.log({
            companyId,
            message: `Escalation posted to Slack: ${record.reason}`,
            entityType: "plugin",
            entityId: escalationId,
          });
          await ctx.metrics.write("slack.escalations.created", 1);
        }

        if (config.escalationHoldMessage) {
          return { content: JSON.stringify({ escalationId, holdMessage: config.escalationHoldMessage }) };
        }
        return { content: JSON.stringify({ escalationId }) };
      },
    );

    // =========================================================================
    // PHASE 2: Multi-Agent - handoff and discuss tools
    // =========================================================================

    ctx.tools.register(
      "handoff_to_agent",
      {
        displayName: "Handoff to Agent",
        description: "Requests a handoff from one agent to another in the same Slack thread. Posts an approval prompt with Approve/Reject buttons.",
        parametersSchema: {
          type: "object",
          properties: {
            fromAgent: { type: "string", description: "Name of the agent initiating the handoff" },
            toAgent: { type: "string", description: "Name of the target agent to hand off to" },
            reason: { type: "string", description: "Why the handoff is needed" },
            context: { type: "string", description: "Context to pass to the target agent on approval" },
            channelId: { type: "string", description: "Slack channel ID" },
            threadTs: { type: "string", description: "Slack thread timestamp" },
          },
          required: ["fromAgent", "toAgent", "reason", "channelId", "threadTs"],
        },
      },
      async (params: unknown, runCtx) => {
        const rt = await getRuntime(runCtx.companyId);
        if (!rt || !rt.token) return { content: JSON.stringify({ error: "Slack runtime unavailable for this company" }) };
        const config = rt.config;
        const token = rt.token;
        const p = params as Record<string, unknown>;
        const companyId = runCtx.companyId;
        const fromAgent = String(p.fromAgent ?? "");
        const toAgent = String(p.toAgent ?? "");
        const reason = String(p.reason ?? "");
        const channelId = String(p.channelId ?? "");
        const threadTs = String(p.threadTs ?? "");
        const context = p.context != null ? String(p.context) : undefined;

        const handoffId = genId("hoff");

        await ctx.state.set(
          { scopeKind: "company", scopeId: companyId, stateKey: STATE_KEYS.handoff(handoffId) },
          {
            id: handoffId,
            fromAgent,
            toAgent,
            reason,
            context,
            channelId,
            threadTs,
            companyId,
            status: "pending",
            createdAt: new Date().toISOString(),
          },
        );

        const blocks = buildHandoffBlocks(fromAgent, toAgent, reason, handoffId);
        await postMessage(ctx, token, channelId, {
          text: `Handoff: ${fromAgent} -> ${toAgent}: ${reason}`,
          blocks,
        }, threadTs ? { threadTs } : undefined);

        return { content: JSON.stringify({ handoffId, status: "pending" }) };
      },
    );

    ctx.tools.register(
      "discuss_with_agent",
      {
        displayName: "Discuss with Agent",
        description: "Starts a conversation loop between two agents in a Slack thread with human checkpoints every 5 turns.",
        parametersSchema: {
          type: "object",
          properties: {
            initiatorAgent: { type: "string", description: "Name of the agent starting the discussion" },
            targetAgent: { type: "string", description: "Name of the other agent" },
            topic: { type: "string", description: "The topic or question to discuss" },
            maxTurns: { type: "number", description: "Maximum number of turns (default 10)" },
            channelId: { type: "string", description: "Slack channel ID" },
            threadTs: { type: "string", description: "Slack thread timestamp" },
          },
          required: ["initiatorAgent", "targetAgent", "topic", "channelId", "threadTs"],
        },
      },
      async (params: unknown, runCtx) => {
        const rt = await getRuntime(runCtx.companyId);
        if (!rt || !rt.token) return { content: JSON.stringify({ error: "Slack runtime unavailable for this company" }) };
        const config = rt.config;
        const token = rt.token;
        const p = params as Record<string, unknown>;
        const companyId = runCtx.companyId;
        const result = await startDiscussion(ctx, token, companyId, {
          initiatorAgent: String(p.initiatorAgent ?? ""),
          targetAgent: String(p.targetAgent ?? ""),
          topic: String(p.topic ?? ""),
          channelId: String(p.channelId ?? ""),
          threadTs: String(p.threadTs ?? ""),
          maxTurns: Number(p.maxTurns ?? 10),
        });
        return { content: JSON.stringify(result) };
      },
    );

    // =========================================================================
    // PHASE 3: Media Pipeline tool
    // =========================================================================

    ctx.tools.register(
      "process_media",
      {
        displayName: "Process Media",
        description: "Processes a media file (audio/video) from Slack - transcribes audio and optionally generates a brief.",
        parametersSchema: {
          type: "object",
          properties: {
            fileId: { type: "string", description: "Slack file ID to process" },
            channelId: { type: "string", description: "Channel to post results to" },
            threadTs: { type: "string", description: "Thread to post results in" },
            briefAgentId: { type: "string", description: "Optional agent ID to generate a brief from the transcription" },
          },
          required: ["fileId", "channelId", "threadTs"],
        },
      },
      async (params: unknown, runCtx) => {
        const rt = await getRuntime(runCtx.companyId);
        if (!rt || !rt.token) return { content: JSON.stringify({ error: "Slack runtime unavailable for this company" }) };
        const config = rt.config;
        const token = rt.token;
        const p = params as Record<string, unknown>;
        const result = await processMediaFile(
          ctx,
          token,
          runCtx.companyId,
          String(p.fileId),
          String(p.channelId),
          String(p.threadTs),
          p.briefAgentId ? String(p.briefAgentId) : undefined,
        );

        if (!result) {
          return { error: "Failed to process media file" };
        }
        return { content: JSON.stringify(result) };
      },
    );

    // =========================================================================
    // PHASE 4: Custom Commands tool
    // =========================================================================

    ctx.tools.register(
      "register_command",
      {
        displayName: "Register Custom Command",
        description: "Registers a custom !command that can be triggered from Slack messages. Commands can have workflow steps like invoking agents, posting messages, or creating issues.",
        parametersSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Command name (without ! prefix)" },
            description: { type: "string", description: "What the command does" },
            usage: { type: "string", description: "Usage example (e.g. '!deploy staging')" },
            steps: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  type: {
                    type: "string",
                    enum: ["invoke_agent", "post_message", "create_issue", "wait_approval"],
                  },
                  agentId: { type: "string" },
                  prompt: { type: "string" },
                  message: { type: "string" },
                  issueTitle: { type: "string" },
                  issueDescription: { type: "string" },
                  timeout: { type: "number" },
                },
                required: ["type"],
              },
              description: "Workflow steps to execute",
            },
          },
          required: ["name", "description", "usage", "steps"],
        },
      },
      async (params: unknown, runCtx) => {
        const p = params as Record<string, unknown>;
        const command: CommandDefinition = {
          name: String(p.name),
          description: String(p.description),
          usage: String(p.usage),
          steps: (p.steps as CommandDefinition["steps"]) ?? [],
        };

        const ok = await registerCommand(ctx, runCtx.companyId, command);
        return { content: JSON.stringify({ registered: ok, name: command.name }) };
      },
    );

    // =========================================================================
    // PHASE 5: Proactive Suggestions tool
    // =========================================================================

    ctx.tools.register(
      "register_watch",
      {
        displayName: "Register Event Watch",
        description: "Registers a watch that triggers an agent when a matching event occurs. The agent will be invoked with a prompt interpolated with event data.",
        parametersSchema: {
          type: "object",
          properties: {
            eventPattern: {
              type: "string",
              description: "Event pattern to watch (e.g. 'issue.created', 'agent.run.*')",
            },
            agentId: { type: "string", description: "Agent to invoke when triggered" },
            prompt: {
              type: "string",
              description: "Prompt template (use ${event.payload.key} for interpolation)",
            },
            channelId: { type: "string", description: "Slack channel to post results to" },
            threadTs: { type: "string", description: "Optional thread to post results in" },
          },
          required: ["eventPattern", "agentId", "prompt", "channelId"],
        },
      },
      async (params: unknown, runCtx) => {
        const p = params as Record<string, unknown>;
        const watch = await registerWatch(ctx, runCtx.companyId, {
          channelId: String(p.channelId),
          threadTs: String(p.threadTs ?? ""),
          companyId: runCtx.companyId,
          eventPattern: String(p.eventPattern),
          agentId: String(p.agentId),
          prompt: String(p.prompt),
          createdBy: runCtx.agentId ?? "tool",
        });
        return { content: JSON.stringify({ watchId: watch.id, eventPattern: watch.eventPattern }) };
      },
    );

    ctx.tools.register(
      "remove_watch",
      {
        displayName: "Remove Event Watch",
        description: "Removes a registered event watch by ID.",
        parametersSchema: {
          type: "object",
          properties: {
            watchId: { type: "string", description: "Watch ID to remove" },
          },
          required: ["watchId"],
        },
      },
      async (params: unknown, _runCtx) => {
        const p = params as Record<string, unknown>;
        const removed = await removeWatch(ctx, String(p.watchId));
        return { content: JSON.stringify({ removed, watchId: String(p.watchId) }) };
      },
    );

    ctx.tools.register(
      "list_watch_templates",
      {
        displayName: "List Watch Templates",
        description: "Lists built-in watch templates for common use cases like sales follow-ups, deal monitoring, and error diagnosis.",
        parametersSchema: {
          type: "object",
          properties: {},
        },
      },
      async (_params, _runCtx) => {
        const templates = BUILTIN_WATCH_TEMPLATES.map((t) => ({
          name: t.name,
          eventPattern: t.eventPattern,
          description: t.description,
        }));
        return { content: JSON.stringify({ templates }) };
      },
    );

    // =========================================================================
    // Notification helper (supports per-type channel override + threading)
    // =========================================================================

    const notify = async (
      event: PluginEvent,
      formatter: (e: PluginEvent) => SlackMessage,
      overrideChannelId?: string,
      opts?: { threadTs?: string },
    ) => {
      const rt = await getRuntime(event.companyId);
      if (!rt || !rt.token) return;
      const fallback = overrideChannelId || rt.config.defaultChannelId;
      const channelId = await resolveChannel(ctx, event.companyId, fallback);
      if (!channelId) return;
      const result = await postMessage(ctx, rt.token, channelId, formatter(event), opts);
      if (result.ok) {
        await ctx.activity.log({
          companyId: event.companyId,
          message: `Forwarded ${event.eventType} to Slack`,
          entityType: "plugin",
          entityId: event.entityId,
        });
        await ctx.metrics.write("slack.notifications.sent", 1, { event_type: event.eventType });
      } else {
        await ctx.metrics.write("slack.notifications.failed", 1, { event_type: event.eventType, error_code: result.error ?? "unknown" });
      }
      return result;
    };

    // =========================================================================
    // Core event subscriptions (existing notifications)
    // =========================================================================

    // Handlers are always registered so that config changes (e.g. toggling
    // notifyOnAgentConnected) take effect without a plugin restart.
    ctx.events.on("issue.created", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnIssueCreated) return;
      const result = await notify(event, formatIssueCreated);
      if (result?.ok && result.ts) {
        await ctx.state.set(
          { scopeKind: "company", scopeId: event.companyId, stateKey: STATE_KEYS.threadIssue(event.entityId ?? "") },
          result.ts,
        );
      }
    });

    ctx.events.on("issue.updated", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnIssueDone) return;
      const payload = event.payload as Record<string, unknown>;
      if (payload.status !== "done") return;
      const threadTs = await ctx.state.get({
        scopeKind: "company",
        scopeId: event.companyId,
        stateKey: STATE_KEYS.threadIssue(event.entityId ?? ""),
      }) as string | null;
      await notify(event, formatIssueDone, undefined, threadTs ? { threadTs } : undefined);
    });

    ctx.events.on("approval.created", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnApprovalCreated) return;
      await notify(event, formatApprovalCreated, live.approvalsChannelId);
    });

    ctx.events.on("agent.run.failed", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnAgentError) return;
      await notify(event, formatAgentError, live.errorsChannelId);
    });

    ctx.events.on("agent.status_changed", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnAgentConnected) return;
      const payload = event.payload as Record<string, unknown>;
      if (payload.status === "active" || payload.status === "online") {
        await notify(event, formatAgentConnected, live.pipelineChannelId);
      }
    });

    ctx.events.on("agent.run.finished", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnAgentConnected) return;
      const payload = event.payload as Record<string, unknown>;
      // Dedup on agent id, not run id — event.entityId is the run UUID for
      // agent.run.finished, so using it produces a unique key every run.
      const agentId = String(payload.agentId ?? event.entityId ?? "");
      const key = STATE_KEYS.firstRunNotified(agentId);
      const alreadyNotified = await ctx.state.get({
        scopeKind: "company",
        scopeId: event.companyId,
        stateKey: key,
      });
      if (alreadyNotified) return;

      await ctx.state.set(
        { scopeKind: "company", scopeId: event.companyId, stateKey: key },
        true,
      );
      const milestoneEvent = {
        ...event,
        payload: {
          ...payload,
          agentName: String(payload.agentName ?? payload.name ?? agentId),
          milestone: "first successful run",
        },
      };
      await notify(milestoneEvent, formatOnboardingMilestone, live.pipelineChannelId);
    });

    ctx.events.on("cost_event.created", async (event: PluginEvent) => {
      const live = await getConfig(event.companyId);
      if (!live.notifyOnBudgetThreshold) return;
      const payload = event.payload as Record<string, unknown>;
      const pct = Number(payload.percentUsed ?? 0);
      if (pct < 80) return;

      const bucket = pct >= 100 ? 100 : pct >= 90 ? 90 : 80;
      const key = STATE_KEYS.budgetAlert(event.entityId ?? "", bucket);
      const alreadySent = await ctx.state.get({
        scopeKind: "company",
        scopeId: event.companyId,
        stateKey: key,
      });
      if (alreadySent) return;

      await ctx.state.set(
        { scopeKind: "company", scopeId: event.companyId, stateKey: key },
        true,
      );
      await notify(event, formatBudgetThreshold, live.pipelineChannelId);
      await ctx.metrics.write("slack.budget_alerts.sent", 1, { threshold: String(bucket) });
    });

    // =========================================================================
    // Per-company channel overrides
    // =========================================================================

    ctx.data.register("channel-mapping", async (params) => {
      const companyId = String(params.companyId);
      const saved = await ctx.state.get({
        scopeKind: "company",
        scopeId: companyId,
        stateKey: STATE_KEYS.slackChannel,
      });
      const live = await getConfig(companyId);
      return { channelId: saved ?? live.defaultChannelId };
    });

    ctx.actions.register("set-channel", async (params) => {
      const companyId = String(params.companyId);
      const channelId = String(params.channelId);
      await ctx.state.set(
        { scopeKind: "company", scopeId: companyId, stateKey: STATE_KEYS.slackChannel },
        channelId,
      );
      ctx.logger.info("Updated Slack channel mapping", { companyId, channelId });
      return { ok: true };
    });

    // =========================================================================
    // Jobs
    // =========================================================================

    // Scheduled jobs and company scope.
    //
    // The host dispatches `runJob` with no company scope (server
    // plugin-job-scheduler: params carry jobKey/runId/trigger only), and the
    // SDK gate (host-client-factory requireInvocationCompanyScope) denies any
    // company-scoped `state.get`/`state.set`/`config.get` made without one:
    // "company context is required". `companies.list` is the one call a job
    // may make. So a job that walks companies and reads their state cannot
    // run on such a host at all; observed on Paperclip 2026.722.0 as one
    // "job execution failed" per tick, forever (77 escalation-timeout and 39
    // watch failures in the first hours of one install).
    //
    // A job that errors every minute is not loud, it is noise that buries the
    // errors humans are watching for. So: the first denial marks this host as
    // job-scoped, degrades plugin health ONCE with the reason and the fix, and
    // every later tick of these jobs returns immediately. The scheduler still
    // sees a succeeded run; the health surface says why nothing happened.
    // Watches were moved off this path entirely (see the watchable-events
    // handler below), because events DO carry company scope.
    let jobsDeniedCompanyScope = false;
    const isCompanyScopeDenied = (err: unknown): boolean =>
      err instanceof Error && /company context is required/i.test(err.message);
    const runCompanyScopedJob = (jobKey: string, body: () => Promise<void>) => async () => {
      if (jobsDeniedCompanyScope) return;
      try {
        // Probe first, deliberately outside the memoised runtime: getRuntime
        // swallows resolution failures into a warn-and-null (so a job would
        // just `continue` past every company while the host logs an error per
        // company per tick), and a runtime primed by an earlier event would
        // let the probe-less body run until its first state read. One cheap
        // company-scoped read answers "does this host scope jobs" directly.
        const [probeCompany] = await ctx.companies.list({ limit: 1, offset: 0 });
        if (probeCompany) {
          await ctx.state.get({ scopeKind: "company", scopeId: probeCompany.id, stateKey: "job-scope-probe" });
        }
        await body();
      } catch (err) {
        if (!isCompanyScopeDenied(err)) throw err;
        jobsDeniedCompanyScope = true;
        const message =
          `Scheduled jobs are disabled on this host: runJob carries no company scope, so per-company state and config cannot be read inside "${jobKey}" (or the other timer jobs). ` +
          "Escalation timeouts and the daily digest will not fire until the host dispatches jobs with a company scope. Event-driven paths are unaffected.";
        runtimeHealth = { status: "degraded", message, details: { jobKey, cause: (err as Error).message } };
        ctx.logger.warn(message, { jobKey });
      }
    };

    // Daily digest
    {
      // Registered unconditionally; the per-company enableDailyDigest flag is
      // read at run time below, so toggling it needs no worker restart.
      ctx.jobs.register("daily-digest", runCompanyScopedJob("daily-digest", async () => {
        const companies = await ctx.companies.list({ limit: 100, offset: 0 });
        for (const company of companies) {
          const rt = await getRuntime(company.id);
          if (!rt || !rt.token || !rt.config.enableDailyDigest) continue;
          const config = rt.config;
          const token = rt.token;
          const channelId = await resolveChannel(ctx, company.id, config.defaultChannelId);
          if (!channelId) continue;

          const issues = await ctx.issues.list({ companyId: company.id, limit: 200, offset: 0 });
          const now = new Date();
          const dayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

          let tasksCompleted = 0;
          let tasksCreated = 0;
          for (const issue of issues) {
            const updated = new Date(issue.updatedAt);
            const created = new Date(issue.createdAt);
            if (issue.status === "done" && updated >= dayAgo) tasksCompleted++;
            if (created >= dayAgo) tasksCreated++;
          }

          const agents = await ctx.agents.list({ companyId: company.id, limit: 100, offset: 0 });
          const agentsActive = agents.filter((a) =>
            a.status === "active" || a.status === "running"
          ).length;

          const dateKey = now.toISOString().slice(0, 10);
          const dailyCost = await ctx.state.get({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.dailyCost(dateKey),
          });
          const totalCost = dailyCost ? String((dailyCost as number).toFixed(2)) : "0.00";

          const topAgentCosts = await ctx.state.get({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.dailyAgentCosts(dateKey),
          });
          let topAgent = "";
          if (topAgentCosts && typeof topAgentCosts === "object") {
            const costs = topAgentCosts as Record<string, number>;
            let maxCost = 0;
            for (const [name, cost] of Object.entries(costs)) {
              if (cost > maxCost) { maxCost = cost; topAgent = name; }
            }
          }

          await postMessage(ctx, token, channelId, formatDailyDigest({
            tasksCompleted,
            tasksCreated,
            agentsActive,
            totalCost,
            topAgent,
          }));

          // Clean up previous day's cost state
          const yesterday = new Date(now.getTime() - 86400000).toISOString().slice(0, 10);
          await ctx.state.delete({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.dailyCost(yesterday),
          });
          await ctx.state.delete({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.dailyAgentCosts(yesterday),
          });
        }
        ctx.logger.info("Daily digest posted to Slack");
        await ctx.metrics.write("slack.digest.sent", 1);
      }));

      // Accumulate costs
      ctx.events.on("cost_event.created", async (event: PluginEvent) => {
        const payload = event.payload as Record<string, unknown>;
        const cost = Number(payload.cost ?? 0);
        if (cost <= 0) return;

        const dateKey = new Date().toISOString().slice(0, 10);
        const currentTotal = await ctx.state.get({
          scopeKind: "company",
          scopeId: event.companyId,
          stateKey: STATE_KEYS.dailyCost(dateKey),
        });
        await ctx.state.set(
          { scopeKind: "company", scopeId: event.companyId, stateKey: STATE_KEYS.dailyCost(dateKey) },
          ((currentTotal as number) ?? 0) + cost,
        );

        const agentName = String(payload.agentName ?? payload.name ?? event.entityId);
        const agentCosts = await ctx.state.get({
          scopeKind: "company",
          scopeId: event.companyId,
          stateKey: STATE_KEYS.dailyAgentCosts(dateKey),
        });
        const costs = (agentCosts as Record<string, number>) ?? {};
        costs[agentName] = (costs[agentName] ?? 0) + cost;
        await ctx.state.set(
          { scopeKind: "company", scopeId: event.companyId, stateKey: STATE_KEYS.dailyAgentCosts(dateKey) },
          costs,
        );
      });

      ctx.logger.info("Daily digest job registered (9am daily)");
    }

    // Escalation timeout job
    ctx.jobs.register("check-escalation-timeouts", runCompanyScopedJob("check-escalation-timeouts", async () => {
      const companies = await ctx.companies.list({ limit: 100, offset: 0 });
      const now = Date.now();

      for (const company of companies) {
        const rt = await getRuntime(company.id);
        if (!rt || !rt.token) continue;
        const config = rt.config;
        const token = rt.token;
        const timeoutMs = config.escalationTimeoutMs ?? 900000;
        const openEscalationsRaw = await ctx.state.get({
          scopeKind: "company",
          scopeId: company.id,
          stateKey: "escalation-records-index",
        });
        const escalationIds = Array.isArray(openEscalationsRaw) ? openEscalationsRaw as string[] : [];

        for (const escalationKey of escalationIds) {
          const record = await ctx.state.get({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.escalationRecord(escalationKey),
          }) as Record<string, unknown> | null;
          if (!record || record.status !== "open") continue;

          const createdAt = new Date(String(record.createdAt)).getTime();
          if (now - createdAt < timeoutMs) continue;

          const escalationId = String(record.id);
          const defaultAction = config.escalationDefaultAction ?? "defer";

          await ctx.state.set(
            { scopeKind: "company", scopeId: company.id, stateKey: STATE_KEYS.escalationRecord(escalationId) },
            { ...record, status: "timed_out", resolvedAt: new Date().toISOString(), resolvedBy: "system:timeout" },
          );

          const channelId = await ctx.state.get({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.escalationChannel(escalationId),
          }) as string | null;

          const threadTs = await ctx.state.get({
            scopeKind: "company",
            scopeId: company.id,
            stateKey: STATE_KEYS.escalationTs(escalationId),
          }) as string | null;

          if (channelId && threadTs) {
            await postMessage(ctx, token, channelId, {
              text: `Escalation timed out - default action: ${defaultAction}`,
              blocks: [
                {
                  type: "section",
                  text: {
                    type: "mrkdwn",
                    text: `:hourglass: *Escalation timed out*\nDefault action applied: \`${defaultAction}\``,
                  },
                },
              ],
            }, { threadTs });
          }

          await ctx.metrics.write("slack.escalations.timed_out", 1, { action: defaultAction });
          ctx.logger.info("Escalation timed out", { escalationId, defaultAction });
        }
      }
    }));

    // Phase 5 watches run inline in the watchable-events handler below. The
    // former "check-watches" job buffered events into company state and drained
    // them every two minutes; a job cannot read company state on scoped hosts
    // (see runCompanyScopedJob), so the buffer filled and the drain failed
    // forever. Events carry the company scope the check needs, and a watch is
    // a reaction to one event, so batching bought nothing but a two-minute
    // delay and a dead path.

    // =========================================================================
    // Agent output listeners (native streaming + ACP events)
    // =========================================================================

    // Native agent streaming output
    ctx.events.on("plugin.slack.agent-stream-chunk", async (event: PluginEvent) => {
      const rt = await getRuntime(event.companyId);
      if (!rt || !rt.token) return;
      const token = rt.token;
      const p = event.payload as Record<string, unknown>;
      await handleAgentOutput(ctx, token, event.companyId, {
        channel: String(p.channel ?? ""),
        threadTs: String(p.threadTs ?? ""),
        text: String(p.text ?? ""),
        agentName: p.agentName != null ? String(p.agentName) : undefined,
        agentDisplayName: p.agentDisplayName != null ? String(p.agentDisplayName) : undefined,
        toolName: p.toolName != null ? String(p.toolName) : undefined,
      });
    });

    // ACP output events (from cross-plugin)
    ctx.events.on(`plugin.paperclip-plugin-acp.output`, async (event: PluginEvent) => {
      const rt = await getRuntime(event.companyId);
      if (!rt || !rt.token) return;
      const token = rt.token;
      const p = event.payload as Record<string, unknown>;
      await handleAgentOutput(ctx, token, event.companyId, {
        channel: String(p.channel ?? ""),
        threadTs: String(p.threadTs ?? ""),
        text: String(p.text ?? ""),
        agentName: p.agentName != null ? String(p.agentName) : undefined,
        agentDisplayName: p.agentDisplayName != null ? String(p.agentDisplayName) : undefined,
        toolName: p.toolName != null ? String(p.toolName) : undefined,
      });
    });

    // Escalation thread reply routing (from Slack Events API)
    ctx.events.on("plugin.slack.thread_reply_escalation", async (event: PluginEvent) => {
      const p = event.payload as Record<string, unknown>;
      const escalationId = String(p.escalationId ?? "");
      const replyText = String(p.text ?? "");
      const userId = String(p.userId ?? "unknown");
      if (!escalationId || !replyText) return;

      const record = await ctx.state.get({
        scopeKind: "company",
        scopeId: event.companyId,
        stateKey: STATE_KEYS.escalationRecord(escalationId),
      }) as Record<string, unknown> | null;

      if (record) {
        await ctx.state.set(
          { scopeKind: "company", scopeId: event.companyId, stateKey: STATE_KEYS.escalationRecord(escalationId) },
          { ...record, status: "resolved", resolvedAt: new Date().toISOString(), resolvedBy: `slack:${userId}` },
        );
      }

      // Route reply to agent session if we have one
      if (record?.sessionId && record?.agentName) {
        const sessions = await ctx.state.get({
          scopeKind: "company",
          scopeId: event.companyId,
          stateKey: STATE_KEYS.sessionRegistry(
            String(record.channelId ?? ""),
            String(record.threadTs ?? ""),
          ),
        });
        // Find session and send reply back
        if (Array.isArray(sessions)) {
          const session = (sessions as SessionEntry[]).find(
            (s) => s.agentName === String(record.agentName) && s.status === "active",
          );
          if (session && session.transport === "native") {
            await ctx.agents.sessions.sendMessage(session.sessionId, event.companyId, {
              prompt: `Human reply to escalation: ${replyText}`,
              reason: "Escalation reply from Slack",
            });
          }
        }
      }

      await ctx.metrics.write("slack.escalations.resolved", 1, { action: "human_reply" });
    });

    // Thread message routing (multi-agent + custom commands + media)
    ctx.events.on("plugin.slack.thread_message", async (event: PluginEvent) => {
      const rt = await getRuntime(event.companyId);
      if (!rt || !rt.token) return;
      const token = rt.token;
      const p = event.payload as Record<string, unknown>;
      const channel = String(p.channel ?? "");
      const threadTs = String(p.threadTs ?? "");
      const text = String(p.text ?? "");
      const replyToMessageTs = p.replyToMessageTs != null ? String(p.replyToMessageTs) : undefined;
      const files = Array.isArray(p.files) ? p.files as Array<Record<string, unknown>> : [];
      if (!channel || !threadTs) return;

      // Phase 3: Check for media files
      for (const file of files) {
        const fileId = String(file.id ?? "");
        const mimetype = String(file.mimetype ?? "");
        if (fileId && isMediaFile(mimetype)) {
          await processMediaFile(ctx, token, event.companyId, fileId, channel, threadTs);
        }
      }

      // Phase 4: Check for custom commands
      if (text) {
        const handled = await tryCustomCommand(ctx, token, event.companyId, channel, threadTs, text);
        if (handled) return;
      }

      // Phase 2: Route to agent sessions
      if (text) {
        await routeMessageToAgent(ctx, event.companyId, channel, threadTs, text, replyToMessageTs);
      }
    });

    // Phase 5 watches, checked inline per event (see the note where the
    // check-watches job used to be). The watch list itself is instance-scoped
    // state, readable from any invocation; the agent invoke and the Slack post
    // need the company scope this event carries.
    const watchableEvents: Array<"issue.created" | "issue.updated" | "agent.run.failed" | "agent.run.finished" | "agent.status_changed" | "cost_event.created" | "approval.created"> = [
      "issue.created", "issue.updated",
      "agent.run.failed", "agent.run.finished", "agent.status_changed",
      "cost_event.created", "approval.created",
    ];
    for (const eventType of watchableEvents) {
      ctx.events.on(eventType, async (event: PluginEvent) => {
        const rt = await getRuntime(event.companyId);
        if (!rt || !rt.token) return;
        await checkWatches(ctx, rt.token, event.companyId, [
          { eventType: event.eventType, payload: event.payload as Record<string, unknown> },
        ]);
      });
    }

    ctx.logger.info("Slack Chat OS plugin started");
  },

  // =========================================================================
  // Webhook handler (Slack Events, Slash Commands, Interactivity)
  // =========================================================================

  async onWebhook(input: PluginWebhookInput): Promise<void> {
    // Verify Slack request signature (skip for url_verification challenge)
    const body = input.parsedBody as Record<string, unknown> | undefined;
    const isVerificationChallenge = body?.type === "url_verification";

    if (!isVerificationChallenge && !verifySlackSignature(input.headers, input.rawBody)) {
      pluginCtx.logger.warn("Rejected webhook: invalid Slack signature");
      return;
    }

    // Slack Events API (url_verification + event callbacks)
    if (input.endpointKey === WEBHOOK_KEYS.slackEvents) {
      if (body?.type === "url_verification") {
        return;
      }

      // Handle file_shared events for Phase 3 media pipeline
      if (body?.type === "event_callback") {
        const event = body.event as Record<string, unknown> | undefined;
        if (event?.type === "file_shared") {
          const companies = await pluginCtx.companies.list({ limit: 1, offset: 0 });
          const companyId = companies[0]?.id ?? "";
          const fileId = String(event.file_id ?? "");
          const channelId = String(event.channel_id ?? "");

          if (fileId && channelId) {
            await processMediaFile(pluginCtx, pluginToken, companyId, fileId, channelId, "");
          }
        }
      }
    }

    // Slash commands
    if (input.endpointKey === WEBHOOK_KEYS.slashCommand) {
      await handleSlashCommand(pluginCtx, input.rawBody);
      return;
    }

    // Interactivity (button clicks)
    if (input.endpointKey === WEBHOOK_KEYS.interactivity) {
      const payload = body?.payload
        ? JSON.parse(String(body.payload)) as Record<string, unknown>
        : body;
      if (!payload || payload.type !== "block_actions") return;

      const actions = payload.actions as Array<Record<string, unknown>>;
      const responseUrl = String(payload.response_url ?? "");
      const user = payload.user as Record<string, unknown> | undefined;
      const userId = user ? String(user.id ?? user.username ?? "unknown") : "unknown";

      if (!actions?.length || !responseUrl) return;

      const action = actions[0];
      const actionId = String(action.action_id ?? "");
      const actionValue = String(action.value ?? "");

      if (!actionValue) return;

      const companies = await pluginCtx.companies.list({ limit: 1, offset: 0 });
      const companyId = companies[0]?.id ?? "";

      // --- Approval buttons ---
      if (actionId === "approval_approve" || actionId === "approval_reject") {
        const approved = actionId === "approval_approve";
        const endpoint = approved ? "approve" : "reject";
        try {
          await pluginCtx.http.fetch(
            `${pluginConfig.paperclipBaseUrl}/api/approvals/${actionValue}/${endpoint}`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ decidedByUserId: `slack:${userId}` }),
            },
          );

          await respondToAction(
            pluginCtx,
            pluginToken,
            responseUrl,
            formatApprovalResolved(actionValue, approved, userId),
          );
          await pluginCtx.metrics.write("slack.approvals.decided", 1, { decision: endpoint });
        } catch (err) {
          pluginCtx.logger.warn("Failed to handle approval action", { err, approvalId: actionValue });
        }
        return;
      }

      // --- Escalation buttons ---
      if (
        actionId === "escalation_use_suggested" ||
        actionId === "escalation_reply" ||
        actionId === "escalation_override" ||
        actionId === "escalation_dismiss"
      ) {
        try {
          const record = await pluginCtx.state.get({
            scopeKind: "company",
            scopeId: companyId,
            stateKey: STATE_KEYS.escalationRecord(actionValue),
          }) as Record<string, unknown> | null;

          if (record) {
            await pluginCtx.state.set(
              { scopeKind: "company", scopeId: companyId, stateKey: STATE_KEYS.escalationRecord(actionValue) },
              { ...record, status: "resolved", resolvedAt: new Date().toISOString(), resolvedBy: `slack:${userId}` },
            );
          }

          await respondToAction(
            pluginCtx,
            pluginToken,
            responseUrl,
            formatEscalationResolved(actionValue, actionId, userId),
          );
          await pluginCtx.metrics.write("slack.escalations.resolved", 1, { action: actionId });
        } catch (err) {
          pluginCtx.logger.warn("Failed to handle escalation action", { err, escalationId: actionValue });
        }
        return;
      }

      // --- Handoff buttons ---
      if (actionId === "handoff_approve" || actionId === "handoff_reject") {
        try {
          const approved = actionId === "handoff_approve";
          await handleHandoffAction(pluginCtx, pluginToken, companyId, actionValue, approved, userId);

          const emoji = approved ? ":white_check_mark:" : ":x:";
          const label = approved ? "Approved" : "Rejected";
          await respondToAction(pluginCtx, pluginToken, responseUrl, {
            text: `Handoff ${label} by ${userId}`,
            blocks: [
              {
                type: "section",
                text: {
                  type: "mrkdwn",
                  text: `${emoji} *Handoff ${label}* by <@${userId}>`,
                },
              },
            ],
          });
        } catch (err) {
          pluginCtx.logger.warn("Failed to handle handoff action", { err, handoffId: actionValue });
        }
        return;
      }

      // --- Discussion loop buttons ---
      if (actionId === "discussion_continue" || actionId === "discussion_stop") {
        try {
          const discAction = actionId === "discussion_continue" ? "continue" as const : "stop" as const;
          await handleDiscussionAction(pluginCtx, pluginToken, companyId, actionValue, discAction, userId);

          const emoji = discAction === "continue" ? ":arrow_forward:" : ":stop_button:";
          const label = discAction === "continue" ? "Resumed" : "Stopped";
          await respondToAction(pluginCtx, pluginToken, responseUrl, {
            text: `Discussion ${label} by ${userId}`,
            blocks: [
              {
                type: "section",
                text: {
                  type: "mrkdwn",
                  text: `${emoji} *Discussion ${label}* by <@${userId}>`,
                },
              },
            ],
          });
        } catch (err) {
          pluginCtx.logger.warn("Failed to handle discussion action", { err, discussionId: actionValue });
        }
        return;
      }

      // --- Command step approval buttons (Phase 4) ---
      if (actionId === "command_step_approve" || actionId === "command_step_reject") {
        const approved = actionId === "command_step_approve";
        const emoji = approved ? ":white_check_mark:" : ":x:";
        const label = approved ? "Approved" : "Rejected";
        await respondToAction(pluginCtx, pluginToken, responseUrl, {
          text: `Step ${label} by ${userId}`,
          blocks: [
            {
              type: "section",
              text: {
                type: "mrkdwn",
                text: `${emoji} *Step ${label}* by <@${userId}>`,
              },
            },
          ],
        });
        return;
      }
    }
  },

  async onValidateConfig(config) {
    if (!config.slackTokenRef || typeof config.slackTokenRef !== "string") {
      return { ok: false, errors: ["slackTokenRef is required"] };
    }
    if (!config.defaultChannelId || typeof config.defaultChannelId !== "string") {
      return { ok: false, errors: ["defaultChannelId is required"] };
    }
    return { ok: true };
  },

  async onHealth(): Promise<PluginHealthDiagnostics> {
    return runtimeHealth;
  },
});

export default plugin;
runWorker(plugin, import.meta.url);
