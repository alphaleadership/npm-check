export interface Packument {
  name?: string;
  author?: { name: string } | string;
  versions?: Record<string, unknown>;
  "dist-tags"?: {
    latest?: string;
    [key: string]: string | undefined;
  };
  repository?: {
    url: string;
  };
  [key: string]: unknown;
}

export function encodePackageNameForRegistry(name: string): string {
  return encodeURIComponent(name);
}

// Simple in-memory LRU cache for packuments (the _changes feed references the
// same package many times; avoids one HTTP fetch per change).
const CACHE_LIMIT = 5000;
const packumentCache = new Map<string, Packument>();

export async function fetchPackument(
  registryBaseUrl: string,
  name: string,
): Promise<Packument> {
  const cacheKey = registryBaseUrl + '|' + name;
  const hit = packumentCache.get(cacheKey);
  if (hit) {
    packumentCache.delete(cacheKey);
    packumentCache.set(cacheKey, hit); // refresh LRU position
    return hit;
  }
  const encodedName = encodePackageNameForRegistry(name);
  const url = `${registryBaseUrl.replace(/\/$/, "")}/${encodedName}`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 10000);

  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: "application/json",
      },
    });

    if (!response.ok) {
      const text = await response.text();
      throw new Error(`HTTP ${response.status}: ${text.slice(0, 200)}`);
    }

    const packument = (await response.json()) as Packument;
    packumentCache.set(cacheKey, packument);
    if (packumentCache.size > CACHE_LIMIT) {
      const oldest = packumentCache.keys().next().value;
      if (oldest) packumentCache.delete(oldest);
    }
    return packument;
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      throw new Error("packument fetch timeout");
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}
