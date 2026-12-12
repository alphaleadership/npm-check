// Suspicion scoring for lifecycle scripts.
// Each rule is a regex tested against the (lower-cased) command + a score.
// Word-boundary matching is used where possible to avoid false positives
// (e.g. "whoami" inside "mywhoami" or "env" inside "environment").

interface Rule {
  pattern: RegExp;
  score: number;
  label: string;
}

const RULES: Rule[] = [
  // Extreme: remote code piped into a shell
  { pattern: /\|\s*(ba|z|da|k)?sh\b/, score: 15, label: "pipe to shell" },
  { pattern: /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/, score: 15, label: "curl/wget piped to shell" },

  // High: downloaders
  { pattern: /\b(curl|wget)\b/, score: 8, label: "downloader" },
  { pattern: /\b(curl|wget)\b[^;]*\s-(d|--data|--data-binary|--data-urlencode)\b/, score: 10, label: "downloader with payload (exfil)" },
  { pattern: /\b(curl|wget)\b[^;]*-o\s*(\/|~|\/tmp|\/dev)/, score: 9, label: "download to filesystem" },

  // High: hardcoded IP / domain to odd TLD often used by C2
  { pattern: /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/, score: 8, label: "hardcoded IP" },
  { pattern: /\bhttps?:\/\/[^\s'"]*\.(tk|ml|ga|cf|top|xyz|zip|ru|cn|su|biz)\b/i, score: 6, label: "suspicious TLD" },

  // High: reverse shells
  { pattern: /\b(nc|ncat|netcat)\b[^;]*\s-e\s/, score: 12, label: "reverse shell (nc -e)" },
  { pattern: /\/dev\/(tcp|udp)\//, score: 12, label: "bash /dev/tcp reverse shell" },
  { pattern: /bash\s+-i\s+>&/, score: 12, label: "interactive reverse shell" },

  // High: sensitive files
  { pattern: /\/etc\/(passwd|shadow|sudoers)\b/, score: 10, label: "system user files" },
  { pattern: /\.ssh\//, score: 10, label: "ssh directory" },
  { pattern: /\.ssh\/(id_rsa|id_ed25519|authorized_keys|known_hosts|config)\b/, score: 12, label: "ssh keys" },
  { pattern: /\.bash_history|\.zsh_history|\.mysql_history|\.psql_history/, score: 10, label: "shell history" },
  { pattern: /\.aws\/credentials|\.gcloud|\.azure\/|\.kube\/config|\.docker\/config\.json|\.netrc|\.npmrc\b/, score: 10, label: "cloud/registry credentials" },

  // High: cloud CLIs used to read creds
  { pattern: /\b(aws|az|gcloud)\b[^;]*(get|list|describe|show)\b[^;]*(secret|credential|key|token|password)/, score: 10, label: "cloud secret access" },

  // Medium: script interpreters with inline code
  { pattern: /\b(node|python3?|perl|ruby|php)\b[^;]*\s-[ce]\s/, score: 4, label: "inline code interpreter" },
  { pattern: /\beval\s*\(|\bexec\s*\(|\bexecSync\s*\(|\bspawnSync\s*\(/, score: 5, label: "dynamic code execution" },
  { pattern: /\$\([^)]*\)/, score: 5, label: "command substitution" },
  { pattern: /`[^`]*`/, score: 3, label: "backtick substitution" },
  { pattern: /\bbase64\b[^;]*(-d|--decode)/, score: 6, label: "base64 decode (obfuscation)" },
  { pattern: /\bbase64\b/, score: 4, label: "base64 (obfuscation)" },

  // Medium: Windows attack tooling
  { pattern: /\b(powershell|pwsh)\b[^;]*(-enc|-encodedcommand|iex|invoke-expression)/i, score: 12, label: "encoded powershell" },
  { pattern: /\bmshta\b|\bregsvr32\b|\brundll32\b|\bcertutil\b[^;]*-urlcache|\bmsbuild\b/, score: 10, label: "windows lolbas" },
  { pattern: /\bcmd\.exe\b\s+\/c/, score: 5, label: "cmd.exe" },
  { pattern: /\bpowershell\b|\bpwsh\b/, score: 5, label: "powershell" },
  { pattern: /\bAdd-Type\b|\bInvoke-Expression\b|\biex\b/i, score: 8, label: "powershell code exec" },

  // Medium: persistence / destructive
  { pattern: /\bcrontab\b|\bsystemctl\b[^;]*(enable|start)\b|\bschtasks\b|\bLaunchAgents|\bStartup\b/i, score: 8, label: "persistence" },
  // Destructive rm only when targeting absolute paths / home (not build dirs like dist/)
  { pattern: /\brm\s+-[rf]{1,2}\b[^;]*(?:^|[\s"'])(?:\/|~|\$HOME)/mi, score: 6, label: "destructive rm" },
  { pattern: /\b(chmod|chattr)\b[^;]*(\+x|777|666)/, score: 5, label: "make executable" },

  // High: npm token / registry credential theft (strong signal)
  { pattern: /npm_execpath|\.npmrc|_authToken|NPM_TOKEN|npm_config_(user|email|\/\/.*:)|registry\.npmjs\.org.*:_auth/i, score: 12, label: "npm token theft" },

  // Low: reconnaissance (word boundaries to avoid FP)
  { pattern: /\bwhoami\b/, score: 2, label: "whoami" },
  { pattern: /\bhostname\b/, score: 2, label: "hostname" },
  { pattern: /\buname\b/, score: 2, label: "uname" },
  { pattern: /\bid\b\s+(-u|-g|--user|--group)/, score: 2, label: "id" },
  { pattern: /\bping\b/, score: 2, label: "ping" },
  { pattern: /\b(nslookup|dig|host)\b/, score: 2, label: "dns lookup" },
  { pattern: /\benv\b|\bprintenv\b/, score: 5, label: "environment variables" },
  { pattern: /\bgit\s+config\b|\bnpm\s+(whoami|config)\b/, score: 4, label: "dev identity" },
  { pattern: /\bssh\b[^;]*-[iID]|\bscp\b|\bsftp\b/, score: 6, label: "ssh/scp" },
  { pattern: /\bnohup\b|\bdisown\b|\bsetsid\b/, score: 4, label: "background process" },
];

export interface SuspicionMatch {
  label: string;
  score: number;
}

// Remove shell comments (lines starting with #) and JS block comments so
// commented-out "dangerous" examples do not trigger rules. Line comments (//)
// are kept because of URLs (http://…).
function stripComments(cmd: string): string {
  return cmd
    .split("\n")
    .filter((l) => !l.trimStart().startsWith("#"))
    .join("\n")
    .replace(/\/\*[\s\S]*?\*\//g, "");
}

export function analyzeSuspicion(cmd: string): SuspicionMatch[] {
  if (!cmd) return [];
  const lowerCmd = stripComments(cmd).toLowerCase();
  const matches: SuspicionMatch[] = [];
  for (const rule of RULES) {
    if (rule.pattern.test(lowerCmd)) {
      matches.push({ label: rule.label, score: rule.score });
    }
  }
  return matches;
}

export function calculateSuspicionScore(cmd: string): number {
  return analyzeSuspicion(cmd).reduce((sum, m) => sum + m.score, 0);
}

export function extractEnvVars(cmd: string): string[] {
  if (!cmd) return [];
  const envVars = new Set<string>();

  // Unix/Bash style: $VAR or ${VAR}
  const unixRegex = /\$([a-zA-Z_][a-zA-Z0-9_]*)/g;
  const unixBraceRegex = /\$\{([a-zA-Z0-9_]+)\}/g;

  // Node.js style: process.env.VAR or process.env['VAR']
  const nodeDotRegex = /process\.env\.([a-zA-Z_][a-zA-Z0-9_]*)/g;
  const nodeBracketRegex = /process\.env\[['"]([a-zA-Z0-9_]+)['"]\]/g;

  // Windows style: %VAR%
  const winRegex = /%([a-zA-Z_][a-zA-Z0-9_]*)%/g;

  let match;
  while ((match = unixRegex.exec(cmd)) !== null) envVars.add(match[1]);
  while ((match = unixBraceRegex.exec(cmd)) !== null) envVars.add(match[1]);
  while ((match = nodeDotRegex.exec(cmd)) !== null) envVars.add(match[1]);
  while ((match = nodeBracketRegex.exec(cmd)) !== null) envVars.add(match[1]);
  while ((match = winRegex.exec(cmd)) !== null) envVars.add(match[1]);

  return Array.from(envVars);
}
