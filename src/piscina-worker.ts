import "dotenv/config";
import semver from "semver";
import { fetchPackument, type Packument } from "./lib/fetch-packument.ts";
import { sendCombinedScriptAlertNotifications, type Alert } from "./lib/notifications.ts";
import { calculateSuspicionScore, analyzeSuspicion, extractEnvVars } from "./lib/suspicion.ts";
import { saveFinding, updateFindingIssueStatus, type Finding, getFindings } from "./lib/db.ts";
import { getConfig } from "./lib/config-db.ts";
import { savePendingTask, removePendingTask,getPendingTasks } from "./lib/pending-db.ts";
import { writeFileSync } from "fs";
// This will be passed from the main thread
export interface PackageJobData {
  packageName: string;
  version: string;
  timestamp: string;

}

const DEFAULT_REGISTRY_URL = "https://registry.npmjs.org/";

interface VersionDoc {
  scripts?: {
    preinstall?: string;
    postinstall?: string;
    [key: string]: string | undefined;
  };
  [key: string]: unknown;
}

function nowIso(): string {
  return new Date().toISOString();
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error && error.message
    ? error.message
    : String(error);
}

function isLikelyVersionKey(key: unknown): key is string {
  return typeof key === "string" && semver.valid(key) !== null;
}

function hasScript(versionDoc: unknown, scriptName: string): boolean {
  if (!versionDoc || typeof versionDoc !== "object") return false;
  const doc = versionDoc as VersionDoc;
  const scripts = doc.scripts;
  if (!scripts || typeof scripts !== "object") return false;
  const val = scripts[scriptName];
  return typeof val === "string" && val.trim().length > 0;
}

function listScripts(versionDoc: unknown): string[] {
  if (!versionDoc || typeof versionDoc !== "object") return [];
  const doc = versionDoc as VersionDoc;
  const scripts = doc.scripts;
  if (!scripts || typeof scripts !== "object") return [];

  return Object.keys(scripts);
}

function getScript(
  versionDoc: VersionDoc | undefined,
  scriptName: string,
): string {
  return versionDoc?.scripts?.[scriptName] ?? "";
}

function pickLatestAndPreviousVersions(doc: Packument): {
  latest: string | null;
  previous: string | null;
} {
  const versions = 
    doc.versions && typeof doc.versions === "object"
      ? (doc.versions as Record<string, VersionDoc>)
      : null;

  if (!versions) return { latest: null, previous: null };

  const versionKeys = Object.keys(versions);
  const sortedVersions = versionKeys
    .filter((v) => isLikelyVersionKey(v))
    .sort((a, b) => semver.compare(b, a) ?? 0);

  // Prefer the dist-tags "latest" when it exists and is a known version.
  const distTags = (doc as { "dist-tags"?: Record<string, string> })["dist-tags"];
  const tagLatest = distTags?.latest;
  const latest =
    tagLatest && versions[tagLatest] ? tagLatest : sortedVersions[0] || null;

  // Precise diff: the "previous" version is the one published immediately
  // before `latest` (by publish date in packument.time), falling back to the
  // second-highest semver when dates are missing.
  const timeRecord =
    doc.time && typeof doc.time === "object"
      ? (doc.time as Record<string, string>)
      : null;

  let previous: string | null = null;
  if (latest && timeRecord) {
    const latestDate = timeRecord[latest];
    const candidates = versionKeys
      .filter((v) => isLikelyVersionKey(v) && v !== latest && timeRecord[v])
      .filter((v) => !latestDate || timeRecord[v] < latestDate)
      .sort((a, b) => (timeRecord[b] ?? "").localeCompare(timeRecord[a] ?? ""));
    previous = candidates[0] ?? null;
  }
  if (!previous) {
    previous = sortedVersions.find((v) => v !== latest) ?? null;
  }

  return { latest, previous };
}

export default async function processPackage(actual: PackageJobData): Promise<void> {

    const registryBaseUrl = process.env.NPM_REGISTRY_URL || DEFAULT_REGISTRY_URL;

    // Immediately save to pending tasks
  

 

    try {
        let packument: Packument;
        try {
          packument = await fetchPackument(registryBaseUrl, actual.packageName);
          //writeFileSync(`./packuments/${actual.packageName.replace(/\//g, "_")}.json`, JSON.stringify(packument, null, 2));
        } catch (e) {
          throw new Error(
            `packument fetch failed for ${actual.packageName}: ${getErrorMessage(e)}`,
          );
        }

        const config = await getConfig();
        const blacklistedAuthors = config.blacklistedAuthors || [];
        const author = typeof packument.author === 'string' ? packument.author : packument.author?.name;

        if (author && blacklistedAuthors.includes(author)) {
            process.stdout.write(`[${nowIso()}] Skipping ${actual.packageName} because author ${author} is blacklisted.\n`);
            return;
        }

        const { latest, previous } = pickLatestAndPreviousVersions(packument);

        if (!latest) {
          process.stdout.write(
            `[${nowIso()}] Skipping ${actual.packageName}: no versions found\n`,
          );
          return;
        }

        const timeRecord = packument.time && typeof packument.time === "object" ? (packument.time as Record<string, string>) : null;
        const publishDate = timeRecord?.[latest] ?? null;

        process.stdout.write(
          `[${nowIso()}] Processing: ${actual.packageName}@${latest} (${publishDate ?? "unknown Date"}) - previous=${previous ?? "none"}\n`,
        );

        // Check if we already processed this version
        const findings = await getFindings();
        if (findings.some(f => f.packageName === actual.packageName && f.version === latest)) {
          process.stdout.write(`[${nowIso()}] Skipping ${actual.packageName}@${latest}: already processed.\n`);
          return;
        }

        const versions = (packument.versions ?? {}) as Record<string, VersionDoc>;
        const latestDoc = versions[latest];
        const prevDoc = previous ? versions[previous] : undefined;

        const alerts: Alert[] = [];
        const listScriptsResult = listScripts(latestDoc)|| [];
        console.log(listScriptsResult)
        for (const scriptType of listScriptsResult) {
          const latestHas = hasScript(latestDoc, scriptType);
          const prevHas = prevDoc ? hasScript(prevDoc, scriptType) : false;
          const latestCmd = getScript(latestDoc, scriptType);
          const prevCmd = prevDoc ? getScript(prevDoc, scriptType) : "";

          if (latestHas && !prevHas) {
            const score = calculateSuspicionScore(latestCmd);
            if (score >= 10) {
              alerts.push({ scriptType, action: "added", latestCmd, prevCmd: null, suspicionScore: score,
                matches: analyzeSuspicion(latestCmd).map(m => m.label + " (+" + m.score + ")"),
                envVars: extractEnvVars(latestCmd) });
            }
          } else if (latestHas && prevHas && latestCmd !== prevCmd) {
            const score = calculateSuspicionScore(latestCmd);
            if (score >= 10) {
              alerts.push({ scriptType, action: "changed", latestCmd, prevCmd, suspicionScore: score,
                matches: analyzeSuspicion(latestCmd).map(m => m.label + " (+" + m.score + ")"),
                envVars: extractEnvVars(latestCmd) });
            }
          }
        }

        if (alerts.length > 0) {
          const prevTxt = previous ? ` (prev: ${previous})` : " (first publish / unknown prev)";
          for (const alert of alerts) {
            const envs = extractEnvVars(alert.latestCmd);
            const envsText = envs.length > 0 ? ` (Targeted Env Vars: ${envs.join(", ")})` : "";
            process.stdout.write(
              `[${nowIso()}] 🚨 MALICIOUS PACKAGE DETECTED (Score: ${alert.suspicionScore}): ${alert.scriptType} ${alert.action}: ${actual.packageName}@${latest}${prevTxt} (Published: ${publishDate ?? "unknown"})${envsText}\n` +
                (alert.action === "added"
                  ? `  ${alert.scriptType}: ${JSON.stringify(alert.latestCmd)}\n`
                  : `  Previous ${alert.scriptType}: ${JSON.stringify(alert.prevCmd)}\n` +
                    `  New ${alert.scriptType}: ${JSON.stringify(alert.latestCmd)}\n`)
            );
          }

          // Save findings to db.json
          for (const alert of alerts) {
            const finding: Finding = {
              packageName: actual.packageName,
              version: latest,
              scriptType: alert.scriptType,
              scriptContent: alert.latestCmd,
              previousVersion: previous,
              timestamp: nowIso(),
              issuesend: false,
              suspicionScore: alert.suspicionScore,
              publishDate,
              envVars: extractEnvVars(alert.latestCmd),
            };
            await saveFinding(finding);
          }

          const successfulGithubAlerts = await sendCombinedScriptAlertNotifications(
            actual.packageName,
            latest,
            previous,
            alerts,
            packument,
          );

          for (const alert of successfulGithubAlerts) {
            await updateFindingIssueStatus(
              actual.packageName,
              latest,
              alert.scriptType,
              true,
            );
          }
        }
    } finally {
        process.stdout.write(`[${nowIso()}] Removing from pending queue: ${actual.packageName}\n`);
        // Remove from pending tasks once processing is complete
        
    }
}