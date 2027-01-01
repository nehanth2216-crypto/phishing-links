import { Check, Copy, KeyRound, Plus, Server, ShieldOff } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, ApiClientError } from "../api";
import { ConfirmModal, Modal } from "../components/Modal";
import { SandboxPill } from "../components/StatusBadge";
import type { ApiKeyCreateResponse, ApiKeyItem, AuditLogItem, SandboxStatus } from "../types";
import { formatDateTime } from "../utils/format";

export function ApiKeysPage() {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [sandbox, setSandbox] = useState<SandboxStatus | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [rateLimit, setRateLimit] = useState(120);
  const [creating, setCreating] = useState(false);

  const [revealedKey, setRevealedKey] = useState<ApiKeyCreateResponse | null>(null);
  const [copied, setCopied] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<ApiKeyItem | null>(null);
  const [revoking, setRevoking] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [k, s, a] = await Promise.all([api.apiKeys(), api.sandboxStatus(), api.auditLogs(1, 15)]);
      setKeys(k);
      setSandbox(s);
      setAuditLogs(a.items);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load settings.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const created = await api.createApiKey(name.trim(), rateLimit);
      setName("");
      setCopied(false);
      setRevealedKey(created);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create API key.");
    } finally {
      setCreating(false);
    }
  }

  async function handleRevoke() {
    if (!revokeTarget) return;
    setRevoking(true);
    setError(null);
    try {
      await api.revokeApiKey(revokeTarget.id);
      setRevokeTarget(null);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to revoke API key.");
    } finally {
      setRevoking(false);
    }
  }

  async function copyPlaintext() {
    if (!revealedKey) return;
    await navigator.clipboard.writeText(revealedKey.plaintext_key);
    setCopied(true);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-[-0.025em] text-[#eef2ff]">Settings / API Keys</h1>
        <p className="mt-1 text-sm text-neutral-400">
          Extension keys are stored hashed with <code className="font-mono-tight rounded border border-[#292e4b] bg-[#141728] px-1.5 py-0.5 text-xs text-neutral-200">HMAC-SHA256</code> and displayed in plaintext only once.
        </p>
      </div>

      {error && <div className="rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-4 py-2.5 text-xs text-[#fca5a5]">{error}</div>}

      <div className="grid gap-5 lg:grid-cols-[1fr_320px]">
        <section className="surface-card p-5">
          <h2 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">
            <Plus className="h-3.5 w-3.5 text-[#6366f1]" />
            Issue Extension API Key
          </h2>
          <form onSubmit={handleCreate} className="flex flex-wrap items-end gap-3">
            <div className="min-w-[200px] flex-1">
              <label htmlFor="key-name" className="block text-xs text-neutral-400">Key label</label>
              <input
                id="key-name"
                name="key_name"
                type="text"
                required
                placeholder="e.g., Front Desk Chrome"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="mt-1 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff] placeholder:text-neutral-600 focus:border-[#6366f1]"
              />
            </div>
            <div className="w-32">
              <label htmlFor="key-rl" className="block text-xs text-neutral-400">Limit / min</label>
              <input
                id="key-rl"
                name="rate_limit_per_min"
                type="number"
                min={1}
                max={5000}
                value={rateLimit}
                onChange={(e) => setRateLimit(Number(e.target.value))}
                className="font-mono-tight mt-1 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff] focus:border-[#6366f1]"
              />
            </div>
            <button type="submit" disabled={creating} className="btn-orange px-4 py-2 text-xs">
              {creating ? "Generating…" : "Generate Key"}
            </button>
          </form>
        </section>

        <section className="surface-card p-5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">
            <Server className="h-3.5 w-3.5 text-neutral-500" />
            Optional Sandbox Worker
          </div>
          <div className="mt-3">{sandbox && <SandboxPill status={sandbox.status} />}</div>
          <p className="mt-3 text-xs leading-relaxed text-neutral-400">
            {sandbox?.enabled
              ? `Active at ${sandbox.sandbox_url || "internal worker"} (timeout ${sandbox.timeout_seconds}s). Falls back to URL-only verdict if unreachable.`
              : "Disabled by default (ENABLE_SANDBOX_FETCH=false). Checks evaluate strictly on URL features."}
          </p>
        </section>
      </div>

      <section className="surface-card overflow-hidden">
        <div className="flex items-center gap-2 border-b border-[#232740] px-5 py-3 text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">
          <KeyRound className="h-3.5 w-3.5 text-neutral-500" />
          Issued API Keys
        </div>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-[#232740] text-sm">
            <thead className="bg-[#111425] text-left text-[11px] font-semibold uppercase tracking-[0.06em] text-neutral-500">
              <tr>
                <th className="px-5 py-3">Label</th>
                <th className="px-4 py-3">Prefix</th>
                <th className="px-4 py-3">Rate Limit</th>
                <th className="px-4 py-3">Last Used</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#20243d]">
              {loading && !keys.length ? (
                <tr><td colSpan={6} className="px-5 py-10 text-center text-xs text-neutral-500">Loading keys…</td></tr>
              ) : !keys.length ? (
                <tr><td colSpan={6} className="px-5 py-10 text-center text-xs text-neutral-500">No extension API keys issued yet.</td></tr>
              ) : (
                keys.map((k) => (
                  <tr key={k.id} className="hover:bg-[#1b1f36]">
                    <td className="px-5 py-3 text-xs font-semibold text-[#eef2ff]">{k.name}</td>
                    <td className="px-4 py-3">
                      <code className="font-mono-tight rounded border border-[#292e4b] bg-[#0c0e1a] px-2 py-0.5 text-xs text-neutral-300">
                        {k.key_prefix}…
                      </code>
                    </td>
                    <td className="font-mono-tight px-4 py-3 text-xs text-neutral-400">{k.rate_limit_per_min}/min</td>
                    <td className="font-mono-tight whitespace-nowrap px-4 py-3 text-[11px] text-neutral-500">{formatDateTime(k.last_used_at)}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                          k.is_active && !k.revoked_at
                            ? "border-[#16a34a]/45 bg-[#16a34a]/15 text-[#86efac]"
                            : "border-[#373d61] bg-[#262b46] text-neutral-500"
                        }`}
                      >
                        {k.is_active && !k.revoked_at ? "Active" : "Revoked"}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-right">
                      {k.is_active && !k.revoked_at && (
                        <button
                          type="button"
                          onClick={() => setRevokeTarget(k)}
                          className="inline-flex items-center gap-1 rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-2.5 py-1 text-xs font-semibold text-[#fca5a5] hover:bg-[#dc2626]/25"
                        >
                          <ShieldOff className="h-3.5 w-3.5" /> Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="surface-card overflow-hidden">
        <div className="border-b border-[#232740] px-5 py-3 text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">Admin Audit Activity</div>
        <div className="divide-y divide-[#20243d]">
          {!auditLogs.length ? (
            <div className="py-10 text-center text-xs text-neutral-500">No audit events recorded yet.</div>
          ) : (
            auditLogs.map((log) => (
              <div key={log.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-2.5 text-xs">
                <div className="flex items-center gap-2.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#6366f1]" />
                  <span className="font-mono-tight font-medium text-[#eef2ff]">{log.action}</span>
                  <span className="text-neutral-500">by <span className="text-neutral-300">{log.admin_username || "system"}</span></span>
                </div>
                <div className="font-mono-tight flex items-center gap-3 text-[11px] text-neutral-500">
                  <span>{log.target_type}{log.target_id ? `:${log.target_id.slice(0, 10)}` : ""}</span>
                  <span>{formatDateTime(log.created_at)}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      <Modal open={revealedKey !== null} title="Save Your New API Key" onClose={() => setRevealedKey(null)}>
        {revealedKey && (
          <div className="space-y-4">
            <div className="rounded-md border border-[#d97706]/45 bg-[#d97706]/12 px-3 py-2 text-xs text-[#fde68a]">
              This plaintext key will <strong>not</strong> be shown again. Copy it now and paste it into your extension Options or managed policy.
            </div>
            <div className="flex items-center gap-2 rounded-md border border-[#373d61] bg-[#0c0e1a] p-2.5">
              <code className="font-mono-tight flex-1 break-all text-xs text-[#eef2ff]">
                {revealedKey.plaintext_key}
              </code>
              <button type="button" onClick={() => void copyPlaintext()} className="btn-orange inline-flex shrink-0 items-center gap-1 px-2.5 py-1.5 text-xs">
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <div className="flex justify-end">
              <button type="button" onClick={() => setRevealedKey(null)} className="btn-dark px-4 py-2 text-xs">
                I have saved this key
              </button>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmModal
        open={revokeTarget !== null}
        title="Revoke API Key"
        description={`Revoke "${revokeTarget?.name}" (${revokeTarget?.key_prefix}…)? Extensions using it will immediately receive HTTP 401.`}
        confirmLabel="Revoke Key"
        danger
        busy={revoking}
        onConfirm={() => void handleRevoke()}
        onClose={() => setRevokeTarget(null)}
      />
    </div>
  );
}
