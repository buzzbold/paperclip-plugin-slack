import type { PluginContext, PluginHealthDiagnostics } from "@paperclipai/plugin-sdk";

export type SlackRuntimeHealth = PluginHealthDiagnostics & {
  message?: string;
  details?: Record<string, unknown>;
};

export const SECRET_RESOLUTION_DISABLED_MESSAGE = "Plugin secret references are disabled until company-scoped plugin config lands";
export const SECRET_RESOLUTION_ISSUE_URL = "https://github.com/mvanhorn/paperclip-plugin-slack/issues/31";

export async function resolveStartupSlackToken(
  ctx: PluginContext,
  tokenRef: string,
  setHealth: (health: SlackRuntimeHealth) => void,
  companyId?: string,
): Promise<string | undefined> {
  try {
    // Hosts since v2026.512 deny secrets.resolve outside a company-scoped
    // invocation, so pass the scope when the caller has one. Callers without
    // one (none remain in this plugin) keep the old unscoped behaviour.
    const token = companyId
      ? await ctx.secrets.resolve(tokenRef, { companyId, configPath: "slackTokenRef" })
      : await ctx.secrets.resolve(tokenRef);
    setHealth({ status: "ok" });
    return token;
  } catch (err) {
    const error = String(err);
    setHealth({
      status: "degraded",
      message: SECRET_RESOLUTION_DISABLED_MESSAGE,
      details: {
        issue: "paperclip-plugin-secret-resolution-disabled",
        reference: SECRET_RESOLUTION_ISSUE_URL,
      },
    });
    ctx.logger.error("Slack plugin cannot resolve Slack token secret; runtime features are disabled", {
      error,
      reference: SECRET_RESOLUTION_ISSUE_URL,
    });
    return undefined;
  }
}
