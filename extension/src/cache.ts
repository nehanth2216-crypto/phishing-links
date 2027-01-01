import type { CheckApiResponse } from "./types";

interface CacheEntry {
  expiresAt: number;
  response: CheckApiResponse;
}

const MAX_CACHE_ENTRIES = 500;
const BYPASS_TTL_MS = 2 * 60 * 1000;

export class ClientVerdictCache {
  private readonly store = new Map<string, CacheEntry>();
  private readonly bypasses = new Map<string, number>();

  get(key: string): CheckApiResponse | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.response;
  }

  set(key: string, response: CheckApiResponse, ttlSeconds: number): void {
    if (this.store.has(key)) this.store.delete(key);
    this.store.set(key, {
      expiresAt: Date.now() + Math.max(10, ttlSeconds) * 1000,
      response,
    });
    while (this.store.size > MAX_CACHE_ENTRIES) {
      const oldest = this.store.keys().next().value;
      if (oldest === undefined) break;
      this.store.delete(oldest);
    }
  }

  addBypass(key: string): void {
    this.bypasses.set(key, Date.now() + BYPASS_TTL_MS);
  }

  isBypassed(key: string): boolean {
    const exp = this.bypasses.get(key);
    if (!exp) return false;
    if (exp <= Date.now()) {
      this.bypasses.delete(key);
      return false;
    }
    return true;
  }

  clear(): void {
    this.store.clear();
    this.bypasses.clear();
  }

  size(): number {
    const now = Date.now();
    for (const [k, v] of this.store.entries()) {
      if (v.expiresAt <= now) this.store.delete(k);
    }
    return this.store.size;
  }
}
