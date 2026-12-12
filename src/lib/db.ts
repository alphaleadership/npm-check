import { Db } from "./app-updater.ts";

const DB_PATH = "./docs/db.json";

export interface Finding {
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

const db = new Db<Finding>(DB_PATH);
let findingsCache: Finding[] | null = null;
export async function getFindings(): Promise<Finding[]> {
  if (findingsCache) return findingsCache;
  try {
    findingsCache = await db.read();
    return findingsCache;
  } catch (error: any) {
    console.error("Error reading database:", error);
    return [];
  }
}

export async function saveFinding(finding: Finding): Promise<void> {
  const findings = await getFindings();
  findings.unshift(finding);
  findingsCache = findings;
  await db.write(findings);
}

export async function updateFindingIssueStatus(
  packageName: string,
  version: string,
  scriptType: string,
  status: boolean,
): Promise<void> {
  const findings = await db.read();
  const findingIndex = findings.findIndex(
    (f) =>
      f.packageName === packageName &&
      f.version === version &&
      f.scriptType === scriptType,
  );

  if (findingIndex !== -1) {
    findings[findingIndex].issuesend = status;
    await db.write(findings);
  }
}
