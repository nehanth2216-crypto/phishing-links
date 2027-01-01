import { Check, ChevronDown, ChevronRight, Copy, Search, ShieldCheck, ShieldX } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, ApiClientError } from "../api";
import { HighlightedUrl } from "../components/HighlightedUrl";
import { Drawer } from "../components/Modal";
import { StarterBadge, VerdictBadge } from "../components/StatusBadge";
import type { ListType, MatchType, VerdictDetail, VerdictKind, VerdictSummary } from "../types";
import { formatDateTime } from "../utils/format";

export function VerdictsPage({
  initialVerdictFilter = "",
  onRulesChanged,
}: {
  initialVerdictFilter?: "" | VerdictKind;
  onRulesChanged: () => void;
}) {
  const [items, setItems] = useState<VerdictSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [q, setQ] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<string>(initialVerdictFilter);
  const [sourceFilter, setSourceFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<VerdictDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [showTechnical, setShowTechnical] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);

  useEffect(() => {
    setVerdictFilter(initialVerdictFilter);
    setPage(1);
  }, [initialVerdictFilter]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.verdicts({ q: q.trim(), verdict: verdictFilter, source: sourceFilter, page, page_size: pageSize });
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load verdict history.");
    } finally {
      setLoading(false);
    }
  }, [q, verdictFilter, sourceFilter, page]);

  useEffect(() => {
    void load();
  }, [load]);

  async function openDetail(id: string) {
    setSelectedId(id);
    setDetail(null);
    setCopiedUrl(false);
    setShowTechnical(false);
    setDetailLoading(true);
    try {
      const d = await api.verdictDetail(id);
      setDetail(d);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load verdict details.");
    } finally {
      setDetailLoading(false);
    }
  }

  async function quickRule(listType: ListType, matchType: MatchType, pattern: string) {
    setNotice(null);
    setError(null);
    try {
      await api.createRule({
        list_type: listType,
        match_type: matchType,
        pattern,
        note: "Quick action from Verdict History",
      });
      setNotice(`Added ${listType} rule for ${pattern} (cache invalidated).`);
      onRulesChanged();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not add rule.");
    }
  }

  async function copyUrl() {
    if (!detail) return;
    await navigator.clipboard.writeText(detail.normalized_url);
    setCopiedUrl(true);
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const sortedContribs = detail
    ? Object.entries(detail.technical_details.contributions || {})
        .filter(([, val]) => Math.abs(val) > 0.0001)
        .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]))
    : [];
  const maxContrib = Math.max(...sortedContribs.map(([, v]) => Math.abs(v)), 0.001);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-[-0.025em] text-[#eef2ff]">Verdict History</h1>
        <p className="mt-1 text-sm text-neutral-400">Audit link checks, inspect plain-English or technical details, and add quick allow/block rules.</p>
      </div>

      {notice && <div className="rounded-md border border-[#16a34a]/45 bg-[#16a34a]/12 px-4 py-2.5 text-xs text-[#86efac]">{notice}</div>}
      {error && <div className="rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-4 py-2.5 text-xs text-[#fca5a5]">{error}</div>}

      <div className="surface-card flex flex-wrap items-center gap-3 p-3.5">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-neutral-500" />
          <input
            id="verdicts-search"
            name="q"
            aria-label="Search URL or domain"
            type="text"
            placeholder="Search URL or domain…"
            value={q}
            onChange={(e) => { setPage(1); setQ(e.target.value); }}
            className="w-full rounded-md border border-[#373d61] bg-[#0c0e1a] py-1.5 pr-3 pl-9 text-sm text-[#eef2ff] placeholder:text-neutral-600 focus:border-[#6366f1]"
          />
        </div>
        <div className="flex rounded-md border border-[#292e4b] bg-[#0c0e1a] p-0.5 text-xs font-semibold">
          {([["", "All"], ["allow", "Safe"], ["warn", "Suspicious"], ["block", "Phishing"]] as const).map(([v, label]) => (
            <button
              key={v || "all"}
              type="button"
              onClick={() => { setPage(1); setVerdictFilter(v); }}
              className={`rounded px-2.5 py-1 transition ${
                verdictFilter === v ? "bg-[#6366f1] text-white" : "text-neutral-400 hover:text-white"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <select
          id="verdicts-filter-source"
          name="source"
          aria-label="Filter by source"
          value={sourceFilter}
          onChange={(e) => { setPage(1); setSourceFilter(e.target.value); }}
          className="rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-1.5 text-xs text-neutral-200"
        >
          <option value="">All sources</option>
          <option value="model">Model</option>
          <option value="model+sandbox">Model + Sandbox</option>
          <option value="cache">Cache</option>
          <option value="allowlist">Allowlist</option>
          <option value="blocklist">Blocklist</option>
        </select>
      </div>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-[#232740] text-sm">
            <thead className="bg-[#111425] text-left text-[11px] font-semibold uppercase tracking-[0.06em] text-neutral-500">
              <tr>
                <th className="px-5 py-3">Website / URL</th>
                <th className="px-4 py-3">Verdict</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-5 py-3 text-right">Checked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#20243d]">
              {loading && !items.length ? (
                <tr><td colSpan={5} className="px-5 py-10 text-center text-xs text-neutral-500">Loading verdicts…</td></tr>
              ) : !items.length ? (
                <tr><td colSpan={5} className="px-5 py-10 text-center text-xs text-neutral-500">No verdicts match your filters.</td></tr>
              ) : (
                items.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => void openDetail(row.id)}
                    className="cursor-pointer transition hover:bg-[#1b1f36]"
                  >
                    <td className="max-w-md px-5 py-3">
                      <div className="font-mono-tight truncate text-xs text-[#eef2ff]">{row.normalized_url}</div>
                      <div className="mt-0.5 text-[11px] text-neutral-500">{row.registrable_domain}</div>
                    </td>
                    <td className="px-4 py-3"><VerdictBadge verdict={row.verdict} /></td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-14 overflow-hidden rounded-full bg-[#292e4b]">
                          <div
                            className={`h-full rounded-full ${
                              row.verdict === "block" ? "bg-[#dc2626]" : row.verdict === "warn" ? "bg-[#d97706]" : "bg-[#16a34a]"
                            }`}
                            style={{ width: `${Math.max(Math.round(row.risk_score * 100), 4)}%` }}
                          />
                        </div>
                        <span className="font-mono-tight text-xs tabular-nums text-neutral-300">{Math.round(row.risk_score * 100)}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs text-neutral-400">{row.source}</td>
                    <td className="font-mono-tight whitespace-nowrap px-5 py-3 text-right text-[11px] tabular-nums text-neutral-500">
                      {formatDateTime(row.created_at)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between border-t border-[#232740] bg-[#111425] px-5 py-2.5 text-xs text-neutral-400">
          <span>{total} verdict{total === 1 ? "" : "s"}</span>
          <div className="flex items-center gap-2">
            <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="btn-dark px-2.5 py-1 text-xs disabled:opacity-40">
              Prev
            </button>
            <span className="font-mono-tight tabular-nums">Page {page}/{totalPages}</span>
            <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="btn-dark px-2.5 py-1 text-xs disabled:opacity-40">
              Next
            </button>
          </div>
        </div>
      </div>

      <Drawer open={selectedId !== null} title="Verdict Inspection" subtitle={detail ? `id:${detail.id}` : "Loading…"} onClose={() => setSelectedId(null)}>
        {detailLoading || !detail ? (
          <div className="py-12 text-center text-xs text-neutral-500">Loading verdict details…</div>
        ) : (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <VerdictBadge verdict={detail.verdict} />
              <span className="font-mono-tight rounded-full border border-[#373d61] bg-[#1b1f36] px-2.5 py-0.5 text-[11px] text-neutral-200">
                {Math.round(detail.risk_score * 100)}/100
              </span>
              <span className="rounded-full border border-[#292e4b] bg-[#141728] px-2.5 py-0.5 text-[11px] text-neutral-400">
                {detail.source}
              </span>
              {detail.is_starter_model && <StarterBadge />}
            </div>

            <div className="rounded-md border border-[#292e4b] bg-[#141728] p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-neutral-500">Inspected URL</span>
                <button type="button" onClick={() => void copyUrl()} className="inline-flex items-center gap-1 text-[11px] text-neutral-400 hover:text-white">
                  {copiedUrl ? <Check className="h-3 w-3 text-[#4ade80]" /> : <Copy className="h-3 w-3" />}
                  {copiedUrl ? "Copied" : "Copy"}
                </button>
              </div>
              <HighlightedUrl url={detail.normalized_url} highlights={detail.highlights} />
              {detail.highlights.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {Array.from(new Set(detail.highlights.map((h) => h.label))).map((lbl) => (
                    <span key={lbl} className="rounded border border-[#6366f1]/35 bg-[#6366f1]/12 px-2 py-0.5 text-[10px] font-medium text-[#c7d2fe]">
                      {lbl}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h4 className="mb-2 text-[10px] font-semibold uppercase tracking-[0.06em] text-neutral-500">Plain-English Reasons</h4>
              <ul className="space-y-1.5 text-xs text-neutral-200">
                {detail.plain_reasons.map((r, i) => (
                  <li key={i} className="rounded-md border border-[#292e4b] bg-[#141728] px-3 py-2">{r}</li>
                ))}
              </ul>
            </div>

            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => void quickRule("allow", "domain", detail.host)} className="inline-flex items-center gap-1.5 rounded-md border border-[#16a34a]/45 bg-[#16a34a]/12 px-3 py-1.5 text-xs font-semibold text-[#86efac] hover:bg-[#16a34a]/20">
                <ShieldCheck className="h-3.5 w-3.5" /> Allow Host
              </button>
              <button type="button" onClick={() => void quickRule("block", "domain", detail.host)} className="inline-flex items-center gap-1.5 rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-3 py-1.5 text-xs font-semibold text-[#fca5a5] hover:bg-[#dc2626]/20">
                <ShieldX className="h-3.5 w-3.5" /> Block Host
              </button>
              <button type="button" onClick={() => void quickRule("block", "exact_url", detail.normalized_url)} className="btn-dark px-3 py-1.5 text-xs">
                Block Exact URL
              </button>
            </div>

            <div className="border-t border-[#262b46] pt-4">
              <button
                type="button"
                onClick={() => setShowTechnical((s) => !s)}
                className="flex w-full items-center justify-between rounded-md border border-[#292e4b] bg-[#141728] px-3.5 py-2 text-xs font-semibold text-neutral-200 hover:border-[#373d61]"
              >
                <span>Technical Details (Admin Only)</span>
                {showTechnical ? <ChevronDown className="h-4 w-4 text-[#6366f1]" /> : <ChevronRight className="h-4 w-4 text-neutral-500" />}
              </button>

              {showTechnical && (
                <div className="mt-3 space-y-4 text-xs">
                  <div className="grid grid-cols-2 gap-2.5 rounded-md border border-[#292e4b] bg-[#141728] p-3">
                    <div><span className="text-neutral-500">Model</span><div className="font-mono-tight text-[#eef2ff]">{detail.model_version || "—"}</div></div>
                    <div><span className="text-neutral-500">Latency</span><div className="font-mono-tight text-[#eef2ff]">{detail.latency_ms} ms</div></div>
                    <div><span className="text-neutral-500">Client IP</span><div className="font-mono-tight text-[#eef2ff]">{detail.technical_details.client_ip || "—"}</div></div>
                    <div><span className="text-neutral-500">Admin Label</span><div className="capitalize text-[#eef2ff]">{detail.admin_label || "unlabeled"}</div></div>
                  </div>

                  {sortedContribs.length > 0 && (
                    <div>
                      <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.06em] text-neutral-500">
                        Tree-Path Contributions (log-odds)
                      </div>
                      <div className="max-h-56 space-y-1.5 overflow-y-auto rounded-md border border-[#292e4b] bg-[#141728] p-3">
                        {sortedContribs.map(([feat, delta]) => (
                          <div key={feat} className="font-mono-tight grid grid-cols-[1fr_72px_56px] items-center gap-2 text-[11px]">
                            <span className="truncate text-neutral-300" title={feat}>{feat}</span>
                            <div className="h-1.5 overflow-hidden rounded-full bg-[#292e4b]">
                              <div
                                className={`h-full rounded-full ${delta > 0 ? "bg-[#dc2626]" : "bg-[#16a34a]"}`}
                                style={{ width: `${Math.max((Math.abs(delta) / maxContrib) * 100, 6)}%` }}
                              />
                            </div>
                            <span className={`text-right font-semibold tabular-nums ${delta > 0 ? "text-[#f87171]" : "text-[#4ade80]"}`}>
                              {delta > 0 ? `+${delta.toFixed(3)}` : delta.toFixed(3)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {Object.keys(detail.technical_details.features || {}).length > 0 && (
                    <div>
                      <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.06em] text-neutral-500">Raw Feature Values</div>
                      <div className="max-h-52 overflow-y-auto rounded-md border border-[#292e4b] bg-[#141728]">
                        <table className="font-mono-tight min-w-full divide-y divide-[#232740] text-[11px]">
                          <tbody>
                            {Object.entries(detail.technical_details.features).map(([k, v]) => (
                              <tr key={k}>
                                <td className="px-3 py-1 text-neutral-400">{k}</td>
                                <td className="px-3 py-1 text-right text-[#eef2ff]">{String(v)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
