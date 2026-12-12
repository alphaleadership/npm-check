// Dashboard Express pour npm-scan : stats live depuis docs/db.json + npm-scan.log
import express from "express";
import { readFileSync, existsSync } from "fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = path.resolve(__dirname, "../docs/db.json");
const LOG_PATH = path.resolve(__dirname, "../../npm-scan.log");
const PORT = Number(process.env.DASHBOARD_PORT || 4000);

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

function loadFindings(): Finding[] {
  try {
    return existsSync(DB_PATH) ? JSON.parse(readFileSync(DB_PATH, "utf8")) : [];
  } catch {
    return [];
  }
}

// Dernière date de publication traitée + vitesse depuis le log
function scanProgress(): { lastPublishDate: string | null; ratePerMin: number } {
  try {
    const log = readFileSync(LOG_PATH, "utf8");
    const procs = [...log.matchAll(/Processing: \S+ \((20\d\d-\d\d-\d\d)T/g)];
    const lastPublishDate = procs.length ? procs[procs.length - 1][1] : null;
    // vitesse: "Processing:" dans les 5 dernières minutes
    const now = Date.now();
    const times = [...log.matchAll(/\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d+Z\] Processing:/g)]
      .map((m) => Date.parse(m[1] + "Z"))
      .filter((t) => now - t < 5 * 60_000);
    const ratePerMin = times.length / 5;
    return { lastPublishDate, ratePerMin };
  } catch {
    return { lastPublishDate: null, ratePerMin: 0 };
  }
}

function classify(f: Finding): string {
  const c = f.scriptContent.toLowerCase();
  if (c.includes(".npmrc") || c.includes("npm_execpath") || c.includes("_auth")) return "Vol token npm";
  if (c.includes("codecov") && c.includes("bash")) return "codecov|bash";
  if (c.includes("curl") && (c.includes("| sh") || c.includes("| bash"))) return "curl|sh";
  if (c.includes("/dev/tcp") || /\bnc\b.*-e/.test(c)) return "Reverse shell";
  if (c.includes(".git/hooks")) return "Git hooks";
  if (c.includes("inspect-brk") || c.includes("0.0.0.0:")) return "Debugger exposé";
  if (c.includes("aws") || c.includes("gcloud") || c.includes(".azure")) return "Creds cloud";
  if (/\brm\s+-[rf]{1,2}\b/.test(c)) return "rm -rf";
  return "Autre";
}

const app = express();

app.get("/api/stats", (_req, res) => {
  const findings = loadFindings();
  const { lastPublishDate, ratePerMin } = scanProgress();
  const byScore = new Map<number, number>();
  const byFamily = new Map<string, number>();
  for (const f of findings) {
    const s = f.suspicionScore ?? 0;
    byScore.set(s, (byScore.get(s) ?? 0) + 1);
    const fam = classify(f);
    byFamily.set(fam, (byFamily.get(fam) ?? 0) + 1);
  }
  const top = [...findings]
    .sort((a, b) => (b.suspicionScore ?? 0) - (a.suspicionScore ?? 0))
    .slice(0, 20)
    .map((f) => ({
      packageName: f.packageName,
      version: f.version,
      scriptType: f.scriptType,
      score: f.suspicionScore ?? 0,
      date: f.timestamp.slice(0, 10),
      snippet: f.scriptContent.slice(0, 140),
      family: classify(f),
    }));
  res.json({
    total: findings.length,
    packages: new Set(findings.map((f) => f.packageName)).size,
    lastPublishDate,
    ratePerMin: Math.round(ratePerMin),
    byScore: Object.fromEntries([...byScore.entries()].sort((a, b) => b[0] - a[0])),
    byFamily: Object.fromEntries([...byFamily.entries()].sort((a, b) => b[1] - a[1])),
    top,
    generatedAt: new Date().toISOString(),
  });
});

app.get("/", (_req, res) => {
  res.type("html").send(`<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>npm-scan dashboard</title>

<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6;margin:0;padding:24px}
h1{font-size:1.4em} .cards{display:flex;gap:16px;flex-wrap:wrap;margin:16px 0}
.card{background:#1a1d24;border:1px solid #2a2f3a;border-radius:10px;padding:14px 20px;min-width:150px}
.card b{font-size:1.8em;display:block} .card span{color:#9aa3b2;font-size:.85em}
table{width:100%;border-collapse:collapse;background:#1a1d24;border-radius:10px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid #2a2f3a;text-align:left;font-size:.85em;vertical-align:top}
th{background:#242936;position:sticky;top:0}
code{background:#0b0d10;padding:2px 6px;border-radius:4px;font-size:.8em;word-break:break-all}
.s{font-weight:bold;padding:2px 8px;border-radius:10px;color:#fff}
.fams{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
.fam{background:#1a1d24;border:1px solid #2a2f3a;padding:6px 12px;border-radius:16px;font-size:.85em}
.meta{color:#9aa3b2;font-size:.85em;margin-bottom:12px}
</style></head><body>
<h1>🚨 npm-scan — dashboard live</h1>
<div class="meta" id="meta">chargement…</div>
<div class="cards" id="cards"></div>
<h2>Familles d'attaques</h2><div class="fams" id="fams"></div>
<h2>Top 20</h2>
<table id="tbl"><thead><tr><th>Score</th><th>Package</th><th>Script</th><th>Famille</th><th>Date</th><th>Snippet</th></tr></thead><tbody></tbody></table>
<script>
function scoreColor(s){return s>=20?'#b60205':s>=15?'#d73a49':s>=10?'#f0b429':'#28a745';}
async function load(){
  try{
  const r = await fetch('/api/stats'); const d = await r.json();
  document.getElementById('meta').textContent =
    d.total+' findings · '+d.packages+' packages · dernier publish traité: '+(d.lastPublishDate||'—')+
    ' · ~'+d.ratePerMin+' pkg/min · généré '+d.generatedAt.slice(11,19)+'Z · MAJ OK';
  document.getElementById('cards').innerHTML =
    '<div class="card"><b>'+d.total+'</b><span>findings</span></div>'+
    '<div class="card"><b>'+d.packages+'</b><span>packages uniques</span></div>'+
    '<div class="card"><b>'+(d.lastPublishDate||'—')+'</b><span>dernier publish traité</span></div>'+
    '<div class="card"><b>~'+d.ratePerMin+'/min</b><span>vitesse</span></div>';
  document.getElementById('fams').innerHTML = Object.entries(d.byFamily)
    .map(([k,v])=>'<span class="fam">'+k+' : <b>'+v+'</b></span>').join('');
  document.getElementById('meta').style.color='';
  document.querySelector('#tbl tbody').innerHTML = d.top.map(f=>
    '<tr><td><span class="s" style="background:'+scoreColor(f.score)+'">'+f.score+'</span></td>'+
    '<td><code>'+f.packageName+'@'+f.version+'</code></td><td>'+f.scriptType+'</td>'+
    '<td>'+f.family+'</td><td>'+f.date+'</td><td><code>'+f.snippet.replace(/</g,'&lt;')+'</code></td></tr>').join('');
}
load(); setInterval(load, 3000);
  } catch(e) {
    document.getElementById('meta').textContent = 'connexion perdue, nouvelle tentative dans 3s…';
    document.getElementById('meta').style.color = '#d73a49';
  }
}
</script></body></html>`);
});

app.listen(PORT, () => {
  console.log(`Dashboard npm-scan: http://localhost:${PORT}`);
});
