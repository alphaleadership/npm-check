import { Octokit } from "@octokit/rest";
import { type Packument, encodePackageNameForRegistry } from "./fetch-packument.ts";
import { getFindings} from "./db.ts"
import { getConfig}from"./config-db.ts"
function nowIso(): string {
  return new Date().toISOString();
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error && error.message
    ? error.message
    : String(error);
}

async function httpPostJson(
  url: string | URL,
  body: unknown,
  {
    headers = {},
    timeoutMs = 10000,
    timeoutMessage = "request timeout",
  }: {
    headers?: Record<string, string>;
    timeoutMs?: number;
    timeoutMessage?: string;
  } = {},
): Promise<void> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    if (!response.ok) {
      const text = await response.text();
      throw new Error(`HTTP ${response.status}: ${text.slice(0, 200)}`);
    }
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      throw new Error(timeoutMessage);
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

export async function sendTelegramNotification(
  botToken: string,
  chatId: string,
  message: string,
): Promise<void> {
  const url = `https://api.telegram.org/bot${botToken}/sendMessage`;
  await httpPostJson(
    url,
    {
      chat_id: chatId,
      text: message,
      parse_mode: "HTML",
    },
    { timeoutMessage: "Telegram notification timeout" },
  );
}

export async function sendDiscordNotification(
  webhookUrl: string,
  message: string,
): Promise<void> {
  await httpPostJson(
    webhookUrl,
    { content: message },
    { timeoutMessage: "Discord notification timeout" },
  );
}

export interface IssueDetails {
  packageName: string;
  packageVersion: string;
  scriptType: string;
  scriptContent: string;
  suspicionScore: number;
  previousVersion?: string | null;
  previousScriptContent?: string | null;
  publishDate?: string | null;
  author?: string | null;
  matches?: string[];
  envVars?: string[];
}

function mdCode(s: string): string {
  // Prevent breaking out of the fenced block
  return s.replace(/```/g, "'''");
}

export function buildIssueBody(d: IssueDetails): string {
  const isChanged = d.previousScriptContent != null;
  const npmUrl = `https://www.npmjs.com/package/${encodeURIComponent(d.packageName)}/v/${encodeURIComponent(d.packageVersion)}`;
  const lines: string[] = [];
  lines.push(`## 🚨 Potential malicious lifecycle script`);
  lines.push("");
  lines.push(`- **Package:** [\`${d.packageName}@${d.packageVersion}\`](${npmUrl})`);
  lines.push(`- **Script:** \`${d.scriptType}\` (${isChanged ? "changed" : "added"})`);
  lines.push(`- **Suspicion score:** **${d.suspicionScore}** / 100`);
  if (d.publishDate) lines.push(`- **Published:** ${d.publishDate}`);
  if (d.author) lines.push(`- **Author:** ${d.author}`);
  if (d.previousVersion) lines.push(`- **Previous version:** ${d.previousVersion}`);
  lines.push("");
  if (d.matches && d.matches.length > 0) {
    lines.push("### Why this is suspicious");
    for (const m of d.matches) lines.push(`- ${m}`);
    lines.push("");
  }
  if (d.envVars && d.envVars.length > 0) {
    lines.push(`### Targeted environment variables`);
    lines.push("```");
    lines.push(d.envVars.join(", "));
    lines.push("```");
    lines.push("");
  }
  if (isChanged) {
    lines.push("### Previous script");
    lines.push("```");
    lines.push(mdCode(d.previousScriptContent ?? ""));
    lines.push("```");
    lines.push("");
  }
  lines.push("### Script content");
  lines.push("```");
  lines.push(mdCode(d.scriptContent));
  lines.push("```");
  lines.push("");
  lines.push("---");
  lines.push("Detected by [npm-scan](https://github.com/alphaleadership/npm-check).");
  lines.push("See [npm docs on scripts](https://docs.npmjs.com/cli/v9/using-npm/scripts) for why lifecycle scripts are risky.");
  return lines.join("\n");
}

export function buildIssueTitle(d: IssueDetails): string {
  const isChanged = d.previousScriptContent != null;
  return isChanged
    ? `[Security Alert] \`${d.scriptType}\` script changed in \`${d.packageName}@${d.packageVersion}\` (score ${d.suspicionScore})`
    : `[Security Alert] New \`${d.scriptType}\` script in \`${d.packageName}@${d.packageVersion}\` (score ${d.suspicionScore})`;
}

export async function createGitHubIssue(
  octokit: Octokit,
  repoUrl: string,
  packageName: string,
  packageVersion: string,
  scriptType: string,
  scriptContent: string,
  suspicionScore: number,
  previousVersion: string | null = null,
  previousScriptContent: string | null = null,
  publishDate: string | null = null,
  extra: { author?: string | null; matches?: string[]; envVars?: string[] } = {},
): Promise<void> {
  const url = new URL(repoUrl);
  const pathParts = url.pathname.split("/").filter(Boolean);
  if (pathParts.length < 2) {
    throw new Error(`Invalid GitHub repository URL: ${repoUrl}`);
  }
  console.log(pathParts);
  const owner = pathParts[0];
  const repo = pathParts[1].replace(/\.git$/, "");
  const blacklist=await getConfig()
  const bad=blacklist.blacklistedAuthors
  if(bad.includes(owner)){
    return
  }
  const issueTitle = buildIssueTitle({
    packageName,
    packageVersion,
    scriptType,
    scriptContent,
    suspicionScore,
    previousVersion,
    previousScriptContent,
    publishDate,
  });

  const issueBody = buildIssueBody({
    packageName,
    packageVersion,
    scriptType,
    scriptContent,
    suspicionScore,
    previousVersion,
    previousScriptContent,
    publishDate,
    author: extra.author ?? null,
    matches: extra.matches ?? [],
    envVars: extra.envVars ?? [],
  });

  await octokit.issues.create({
    owner,
    repo,
    title: issueTitle,
    body: issueBody,
    labels: ["security", "npm-scan"],
  });
}

export type Alert = {
  scriptType: string;
  action: "added" | "changed";
  latestCmd: string;
  prevCmd: string | null;
  suspicionScore: number;
  matches?: string[];
  envVars?: string[];
};

export async function sendCombinedScriptAlertNotifications(
  packageName: string,
  latest: string,
  previous: string | null,
  alerts: Alert[],
  packument: Packument,
): Promise<Alert[]> { // Changed return type
  if (alerts.length === 0) return []; // Return empty array if no alerts

  const telegramBotToken = process.env.TELEGRAM_BOT_TOKEN;
  const telegramChatId = process.env.TELEGRAM_CHAT_ID;
  const discordWebhookUrl = process.env.DISCORD_WEBHOOK_URL;
  const githubToken = process.env.GITHUB_TOKEN;
  const npmPackageUrl = `https://www.npmjs.com/package/${encodePackageNameForRegistry(packageName)}`;

  const timeRecord = packument.time && typeof packument.time === "object" ? (packument.time as Record<string, string>) : null;
  const publishDate = timeRecord?.[latest] ?? null;

  const successfulGithubAlerts: Alert[] = []; // Collect successful alerts
  
  // Build combined Telegram message
  if (telegramBotToken && telegramChatId) {
    console.log("l'id du chat est "+telegramChatId);
    try {
      const alertParts = alerts.map((alert) => {
        const scriptLabel = alert.scriptType.charAt(0).toUpperCase() + alert.scriptType.slice(1);
        const escapedCmd = alert.latestCmd.replace(/</g, "&lt;").replace(/>/g, "&gt;");
        const suspicionInfo = `(Suspicion Score: ${alert.suspicionScore})`;
        if (alert.action === "added") {
          return `• <b>${scriptLabel} added ${suspicionInfo}:</b> <code>${escapedCmd}</code>`;
        } else {
          const escapedPrev = (alert.prevCmd ?? "").replace(/</g, "&lt;").replace(/>/g, "&gt;");
          return `• <b>${scriptLabel} changed ${suspicionInfo}:</b>\n  Previous: <code>${escapedPrev}</code>\n  New: <code>${escapedCmd}</code>`;
        }
      });

      const message =
        `🚨 <b>Security Alert: ${alerts.length} script change${alerts.length > 1 ? "s" : ""} detected</b>\n\n` +
        `Package: <code>${packageName}@${latest}</code>\n` +
        (publishDate ? `Published at: <code>${publishDate}</code>\n` : "") +
        `<a href="${npmPackageUrl}">View on npm</a>\n` +
        `Previous version: ${previous ?? "none"}\n\n` +
        alertParts.join("\n\n");
      console.log(message)
      await sendTelegramNotification(telegramBotToken, telegramChatId, message);
    } catch (e) {
      process.stderr.write(
        `[${nowIso()}] WARN Telegram notification failed: ${getErrorMessage(e)}\n`,
      );
    }
  }

  // Build combined Discord message
  if (discordWebhookUrl) {
    try {
      const alertParts = alerts.map((alert) => {
        const scriptLabel = alert.scriptType.charAt(0).toUpperCase() + alert.scriptType.slice(1);
        const suspicionInfo = `(Suspicion Score: ${alert.suspicionScore})`;
        if (alert.action === "added") {
          return `• **${scriptLabel} added ${suspicionInfo}:** \`\`\`${alert.latestCmd}\`\`\``;
        } else {
          return `• **${scriptLabel} changed ${suspicionInfo}:**\n  Previous: \`\`\`${alert.prevCmd ?? ""}\`\`\`\n  New: \`\`\`${alert.latestCmd}\`\`\``;
        }
      });

      const message =
        `🚨 **Security Alert: ${alerts.length} script change${alerts.length > 1 ? "s" : ""} detected**\n\n` +
        `**Package:** \`${packageName}@${latest}\`\n` +
        (publishDate ? `**Published at:** \`${publishDate}\`\n` : "") +
        `**Previous version:** ${previous ?? "none"}\n\n` +
        alertParts.join("\n\n");

      await sendDiscordNotification(discordWebhookUrl, message);
    } catch (e) {
      process.stderr.write(
        `[${nowIso()}] WARN Discord notification failed: ${getErrorMessage(e)}\n`,
      );
    }
  }
  const findings = await getFindings();
  
    // Create GitHub issues for each alert
    if (githubToken && packument.repository?.url) {
      const octokit = new Octokit({ auth: githubToken });
      for (const alert of alerts) {
        // Check if this specific alert has already been notified
        const alreadyNotified = findings.some(f => 
          f.packageName === packageName && 
          f.version === latest && 
          f.scriptType === alert.scriptType && 
          f.issuesend === true
        );

        if (alreadyNotified) {
          process.stdout.write(`[${nowIso()}] Skipping GitHub issue for ${packageName}@${latest} ${alert.scriptType}: already sent.\n`);
          continue;
        }

        try {
        await createGitHubIssue(
          octokit,
          packument.repository.url,
          packageName,
          latest,
          alert.scriptType,
          alert.latestCmd,
          alert.suspicionScore,
          previous,
          alert.action === "changed" ? alert.prevCmd : null,
          publishDate,
          {
            author: typeof packument.author === "string" ? packument.author : packument.author?.name,
            matches: alert.matches ?? [],
            envVars: alert.envVars ?? [],
          },
        );
        successfulGithubAlerts.push(alert); // Add to successful alerts
      } catch (e) {
        process.stderr.write(
          `[${nowIso()}] WARN GitHub issue creation failed: ${getErrorMessage(e)}\n`,
        );
      }
    }
  }
  return successfulGithubAlerts; // Return collected successful alerts
}
