import { Download, Plus, Search, Trash2, Upload } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiClientError } from "../api";
import { ConfirmModal, Modal } from "../components/Modal";
import type { ListType, MatchType, RuleImportResponse, RuleItem } from "../types";
import { formatDateTime } from "../utils/format";

export function RulesPage({ refreshToken }: { refreshToken: number }) {
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [listFilter, setListFilter] = useState<"" | ListType>("");
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [showAdd, setShowAdd] = useState(false);
  const [formListType, setFormListType] = useState<ListType>("block");
  const [formMatchType, setFormMatchType] = useState<MatchType>("domain");
  const [formPattern, setFormPattern] = useState("");
  const [formNote, setFormNote] = useState("");
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<RuleItem | null>(null);
  const [importResult, setImportResult] = useState<RuleImportResponse | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.rules({ list_type: listFilter, q: q.trim() });
      setRules(data);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load rules.");
    } finally {
      setLoading(false);
    }
  }, [listFilter, q]);

  useEffect(() => {
    void load();
  }, [load, refreshToken]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await api.createRule({
        list_type: formListType,
        match_type: formMatchType,
        pattern: formPattern.trim(),
        note: formNote.trim(),
      });
      setShowAdd(false);
      setFormPattern("");
      setFormNote("");
      setNotice("Rule created and affected cache entries invalidated.");
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create rule.");
    } finally {
      setSaving(false);
    }
  }

  async function toggleActive(rule: RuleItem) {
    setError(null);
    try {
      await api.updateRule(rule.id, { is_active: !rule.is_active });
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update rule.");
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setSaving(true);
    setError(null);
    try {
      await api.deleteRule(deleteTarget.id);
      setDeleteTarget(null);
      setNotice("Rule deleted and affected cache entries invalidated.");
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete rule.");
    } finally {
      setSaving(false);
    }
  }

  async function handleCsvUpload(file: File | undefined) {
    if (!file) return;
    setError(null);
    setImportResult(null);
    try {
      const res = await api.importRulesCsv(file);
      setImportResult(res);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "CSV import failed.");
    } finally {
      if (fileRef.current) fileRef.current.value = "";
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-[-0.025em] text-[#eef2ff]">Allow &amp; Block Lists</h1>
          <p className="mt-1 text-sm text-neutral-400">Rules override both cache and ML model and invalidate affected cache entries immediately.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            ref={fileRef}
            id="rules-csv-upload"
            name="rules_csv"
            aria-label="Import rules CSV file"
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={(e) => void handleCsvUpload(e.target.files?.[0])}
          />
          <button type="button" onClick={() => fileRef.current?.click()} className="btn-dark inline-flex items-center gap-1.5 px-3 py-2 text-xs">
            <Upload className="h-3.5 w-3.5" /> Import CSV
          </button>
          <a href={api.exportRulesCsvUrl} className="btn-dark inline-flex items-center gap-1.5 px-3 py-2 text-xs">
            <Download className="h-3.5 w-3.5" /> Export CSV
          </a>
          <button type="button" onClick={() => setShowAdd(true)} className="btn-orange inline-flex items-center gap-1.5 px-3.5 py-2 text-xs">
            <Plus className="h-4 w-4" /> Add Rule
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-md border border-[#6366f1]/30 bg-[#6366f1]/8 px-4 py-2 text-xs text-[#e0e7ff]">
        <span className="font-semibold text-[#6366f1]">Precedence:</span>
        <code className="font-mono-tight rounded border border-[#373d61] bg-[#141728] px-1.5 py-0.5 text-[#eef2ff]">exact_url</code>
        <span>›</span>
        <code className="font-mono-tight rounded border border-[#373d61] bg-[#141728] px-1.5 py-0.5 text-[#eef2ff]">domain</code>
        <span>›</span>
        <code className="font-mono-tight rounded border border-[#373d61] bg-[#141728] px-1.5 py-0.5 text-[#eef2ff]">*.subdomain</code>
        <span className="ml-auto text-neutral-400">Block wins ties at equal specificity</span>
      </div>

      {notice && <div className="rounded-md border border-[#16a34a]/45 bg-[#16a34a]/12 px-4 py-2.5 text-xs text-[#86efac]">{notice}</div>}
      {error && <div className="rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-4 py-2.5 text-xs text-[#fca5a5]">{error}</div>}
      {importResult && (
        <div className="rounded-md border border-[#373d61] bg-[#141728] px-4 py-3 text-xs text-neutral-200">
          CSV import finished: <strong>{importResult.created}</strong> created, <strong>{importResult.skipped}</strong> skipped
          {importResult.errors.length > 0 && (
            <ul className="mt-1.5 list-disc pl-4 text-[#fca5a5]">
              {importResult.errors.map((err, i) => <li key={i}>{err}</li>)}
            </ul>
          )}
        </div>
      )}

      <div className="surface-card flex flex-wrap items-center gap-3 p-3.5">
        <div className="flex rounded-md border border-[#292e4b] bg-[#0c0e1a] p-0.5 text-xs font-semibold">
          {(["", "allow", "block"] as const).map((tab) => (
            <button
              key={tab || "all"}
              type="button"
              onClick={() => setListFilter(tab)}
              className={`rounded px-3 py-1 capitalize transition ${
                listFilter === tab ? "bg-[#6366f1] text-white" : "text-neutral-400 hover:text-white"
              }`}
            >
              {tab === "" ? "All" : `${tab}list`}
            </button>
          ))}
        </div>
        <div className="relative min-w-[200px] flex-1">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-neutral-500" />
          <input
            id="rules-search"
            name="rules_q"
            aria-label="Filter rule patterns or notes"
            type="text"
            placeholder="Filter patterns or notes…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            className="w-full rounded-md border border-[#373d61] bg-[#0c0e1a] py-1.5 pr-3 pl-9 text-sm text-[#eef2ff] placeholder:text-neutral-600 focus:border-[#6366f1]"
          />
        </div>
      </div>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-[#232740] text-sm">
            <thead className="bg-[#111425] text-left text-[11px] font-semibold uppercase tracking-[0.06em] text-neutral-500">
              <tr>
                <th className="px-5 py-3">List</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Pattern</th>
                <th className="px-4 py-3">Note</th>
                <th className="px-4 py-3">Enabled</th>
                <th className="px-4 py-3">Updated</th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#20243d]">
              {loading && !rules.length ? (
                <tr><td colSpan={7} className="px-5 py-10 text-center text-xs text-neutral-500">Loading rules…</td></tr>
              ) : !rules.length ? (
                <tr><td colSpan={7} className="px-5 py-10 text-center text-xs text-neutral-500">No rules configured yet.</td></tr>
              ) : (
                rules.map((r) => (
                  <tr key={r.id} className="transition hover:bg-[#1b1f36]">
                    <td className="px-5 py-3">
                      <span
                        className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${
                          r.list_type === "block"
                            ? "border-[#dc2626]/45 bg-[#dc2626]/15 text-[#fca5a5]"
                            : "border-[#16a34a]/45 bg-[#16a34a]/15 text-[#86efac]"
                        }`}
                      >
                        {r.list_type}
                      </span>
                    </td>
                    <td className="font-mono-tight px-4 py-3 text-xs text-neutral-400">{r.match_type}</td>
                    <td className="font-mono-tight max-w-xs truncate px-4 py-3 text-xs font-medium text-[#eef2ff]" title={r.pattern}>
                      {r.pattern}
                    </td>
                    <td className="max-w-xs truncate px-4 py-3 text-xs text-neutral-400">{r.note || "—"}</td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={r.is_active}
                        aria-label={`Toggle ${r.pattern}`}
                        onClick={() => void toggleActive(r)}
                        className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition ${
                          r.is_active ? "bg-[#6366f1]" : "bg-[#373d61]"
                        }`}
                      >
                        <span
                          className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                            r.is_active ? "translate-x-4.5" : "translate-x-1"
                          }`}
                        />
                      </button>
                    </td>
                    <td className="font-mono-tight whitespace-nowrap px-4 py-3 text-[11px] text-neutral-500">{formatDateTime(r.updated_at)}</td>
                    <td className="px-5 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(r)}
                        className="rounded-md p-1.5 text-neutral-500 hover:bg-[#dc2626]/15 hover:text-[#f87171]"
                        aria-label={`Delete rule ${r.pattern}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal open={showAdd} title="Add Allow / Block Rule" onClose={() => setShowAdd(false)}>
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="rule-list-type" className="block text-xs font-medium text-neutral-300">List</label>
              <select
                id="rule-list-type"
                name="list_type"
                value={formListType}
                onChange={(e) => setFormListType(e.target.value as ListType)}
                className="mt-1.5 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff]"
              >
                <option value="block">Blocklist</option>
                <option value="allow">Allowlist</option>
              </select>
            </div>
            <div>
              <label htmlFor="rule-match-type" className="block text-xs font-medium text-neutral-300">Match Type</label>
              <select
                id="rule-match-type"
                name="match_type"
                value={formMatchType}
                onChange={(e) => setFormMatchType(e.target.value as MatchType)}
                className="mt-1.5 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff]"
              >
                <option value="domain">Domain (exact host)</option>
                <option value="wildcard_subdomain">*.subdomain</option>
                <option value="exact_url">Exact URL</option>
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="rule-pattern" className="block text-xs font-medium text-neutral-300">Pattern</label>
            <input
              id="rule-pattern"
              name="pattern"
              type="text"
              required
              placeholder={
                formMatchType === "exact_url"
                  ? "https://vendor.example/login"
                  : formMatchType === "wildcard_subdomain"
                  ? "*.vendor.example"
                  : "vendor.example"
              }
              value={formPattern}
              onChange={(e) => setFormPattern(e.target.value)}
              className="font-mono-tight mt-1.5 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff] focus:border-[#6366f1]"
            />
          </div>
          <div>
            <label htmlFor="rule-note" className="block text-xs font-medium text-neutral-300">Note (optional)</label>
            <input
              id="rule-note"
              name="note"
              type="text"
              maxLength={500}
              placeholder="Ticket #, vendor verification, etc."
              value={formNote}
              onChange={(e) => setFormNote(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff] focus:border-[#6366f1]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setShowAdd(false)} className="btn-dark px-3.5 py-2 text-xs">Cancel</button>
            <button type="submit" disabled={saving} className="btn-orange px-4 py-2 text-xs">
              {saving ? "Saving…" : "Save Rule"}
            </button>
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={deleteTarget !== null}
        title="Delete Rule"
        description={`Remove the ${deleteTarget?.list_type} rule for "${deleteTarget?.pattern}"? Affected cached verdicts will be invalidated immediately.`}
        confirmLabel="Delete Rule"
        danger
        busy={saving}
        onConfirm={() => void handleDelete()}
        onClose={() => setDeleteTarget(null)}
      />
    </div>
  );
}
