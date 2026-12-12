// Génère docs/index.html à partir de docs/db.json (rapport local des alertes)
import { readFileSync, writeFileSync, existsSync } from "fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = path.resolve(__dirname, "../docs/db.json");
const OUT_PATH = path.resolve(__dirname, "../docs/index.html");

interface Finding {
  packageName: string;
  version: string;
  scriptType: string;
  scriptContent: string;
  previousVersion: string | null;
  timestamp: string;
  issuesend?: boolean;
  suspicionScore?: number;
  publishDate?: string | null;
  envVars?: string[];
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function scoreColor(score: number): string {
  if (score >= 15) return "#b60205";
  if (score >= 10) return "#d73a49";
  if (score >= 5) return "#f0b429";
  return "#28a745";
}

function main(): void {
  const findings: Finding[] = existsSync(DB_PATH)
    ? JSON.parse(readFileSync(DB_PATH, "utf8"))
    : [];
  // Top threats first
  findings.sort((a, b) => (b.suspicionScore ?? 0) - (a.suspicionScore ?? 0));

  const rows = findings
    .map((f) => {
      const score = f.suspicionScore ?? 0;
      const envs = (f.envVars ?? []).join(", ");
      return `      <tr>
        <td><code>${esc(f.packageName)}</code></td>
        <td>${esc(f.version)}</td>
        <td><span class="badge ${esc(f.scriptType)}">${esc(f.scriptType)}</span></td>
        <td><span class="score-badge" style="background:${scoreColor(score)}">${score}</span></td>
        <td>${f.previousVersion ? esc(f.previousVersion) : "—"}</td>
        <td class="script-content"><code>${esc(f.scriptContent)}</code></td>
        <td>${envs ? esc(envs) : "—"}</td>
        <td>${f.publishDate ? esc(f.publishDate) : "—"}</td>
        <td>${esc(f.timestamp)}</td>
        <td>${f.issuesend ? "✅ issue envoyée" : "—"}</td>
      </tr>`;
    })
    .join("\n");

  const html = `<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>npm-scan — Alertes</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; margin: 0; background-color: #f6f8fa; color: #24292e; }
        .container { max-width: 1400px; margin: 40px auto; padding: 20px; }
        header { border-bottom: 1px solid #e1e4e8; padding-bottom: 20px; margin-bottom: 20px; }
        h1 { font-size: 2em; font-weight: 600; }
        .meta { color: #586069; font-size: 0.9em; }
        table { width: 100%; border-collapse: collapse; background-color: #fff; border: 1px solid #e1e4e8; border-radius: 6px; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #e1e4e8; vertical-align: top; }
        th { background-color: #f6f8fa; font-weight: 600; }
        tr:last-child td { border-bottom: none; }
        tr:hover { background-color: #f6f8fa; }
        code { font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace; background-color: rgba(27,31,35,0.05); padding: 0.2em 0.4em; margin: 0; font-size: 85%; border-radius: 3px; }
        .script-content { white-space: pre-wrap; word-break: break-all; max-width: 420px; }
        .badge { display: inline-block; padding: 0.3em 0.6em; font-size: 85%; font-weight: 600; line-height: 1; color: #fff; border-radius: 20px; background-color: #6a737d; }
        .badge.preinstall, .badge.prebuild, .badge.prepare { background-color: #f0b429; }
        .badge.postinstall, .badge.postbuild, .badge.install { background-color: #d73a49; }
        .score-badge { font-weight: bold; padding: 2px 8px; border-radius: 12px; color: white; }
        .empty { text-align: center; color: #586069; padding: 40px; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🚨 npm-scan — Alertes de scripts suspects</h1>
            <p class="meta">Généré le ${new Date().toISOString()} — ${findings.length} finding(s) dans docs/db.json</p>
        </header>
        ${
          findings.length === 0
            ? '        <p class="empty">Aucune alerte pour le moment. 🎉</p>'
            : `        <table>
            <thead>
                <tr><th>Package</th><th>Version</th><th>Script</th><th>Score</th><th>Version précédente</th><th>Contenu</th><th>Env vars ciblées</th><th>Publication</th><th>Détecté</th><th>Issue</th></tr>
            </thead>
            <tbody>
${rows}
            </tbody>
        </table>`
        }
    </div>
</body>
</html>
`;

  writeFileSync(OUT_PATH, html, "utf8");
  console.log(`Rapport généré: ${OUT_PATH} (${findings.length} findings)`);
}

main();
