import { promises as fs } from "node:fs";

const PENDING_DB_PATH = "./docs/pending-db.json";

export interface PendingTask {
  packageName: string;
  version: string;
  timestamp: string;
}

function nowIso(): string {
  return new Date().toISOString();
}

// In-memory cache with debounced write-through to disk.
// Avoids re-reading/re-writing the whole JSON file for every task.
let cache: PendingTask[] | null = null;
let writeTimer: ReturnType<typeof setTimeout> | null = null;

async function load(): Promise<PendingTask[]> {
  if (cache) return cache;
  try {
    const data = await fs.readFile(PENDING_DB_PATH, "utf8");
    cache = JSON.parse(data) as PendingTask[];
  } catch (error: any) {
    if (error.code !== "ENOENT") {
      process.stderr.write(`[${nowIso()}] WARN could not read ${PENDING_DB_PATH}: ${error.message}\n`);
    }
    cache = [];
  }
  return cache;
}

function scheduleWrite(): void {
  if (writeTimer || !cache) return;
  writeTimer = setTimeout(() => {
    writeTimer = null;
    if (!cache) return;
    fs.writeFile(PENDING_DB_PATH, JSON.stringify(cache, null, 2), "utf8").catch((e) => {
      process.stderr.write(`[${nowIso()}] WARN could not write to ${PENDING_DB_PATH}: ${e.message}\n`);
    });
  }, 300);
}

export async function savePendingTask(task: PendingTask): Promise<void> {
  const tasks = await load();
  tasks.unshift(task);
  scheduleWrite();
}

export async function getTask(): Promise<PendingTask | null> {
  const tasks = await load();
  const first = tasks.shift() ?? null;
  if (first) scheduleWrite();
  return first;
}

export async function getPendingTasks(): Promise<PendingTask[]> {
  const tasks = await load();
  return tasks.slice();
}

export async function removePendingTask(packageName: string, version: string): Promise<void> {
  const tasks = await load();
  const i = tasks.findIndex((t) => t.packageName === packageName && t.version === version);
  if (i >= 0) {
    tasks.splice(i, 1);
    scheduleWrite();
  }
}
