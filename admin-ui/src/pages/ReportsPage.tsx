import { CheckCircle2, ShieldAlert, XCircle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, ApiClientError } from "../api";
import { ReportStatusBadge } from "../components/StatusBadge";
import type { MatchType, ReportItem } from "../types";
import { formatDateTime } from "../utils/format";

export function ReportsPage({ onChanged }: { onChanged: () => void }) {
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("open");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [matchTypes, setMatchTypes] = useState<Record<string, MatchType>>({});
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.reports(statusFilter);
      setReports(data);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load false-positive reports.");
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  async function resolve(report: ReportItem, action: "approve_allowlist" | "confirm_phishing" | "dismiss") {
    setBusyId(report.id);
    setError(null);
    setNotice(null);
    try {
      await api.resolveReport(report.id, {
        action,
        match_type: matchTypes[report.id] || "domain",
        note: notes[report.id] || "",
      });
      setNotice(
        action === "approve_allowlist"
          ? "Approved and allowlisted. Cache invalidated and verdict labeled benign."
          : action === "confirm_phishing"
          ? "Confirmed as phishing and labeled for retraining."
          : "Report dismissed."
      );
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to resolve report.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-[-0.025em] text-[#eef2ff]">False-Positive Reports Queue</h1>
        <p className="mt-1 text-sm text-neutral-400">Review employee disputes. Decisions become verified labels for future retraining runs.</p>
      </div>

      {notice && <div className="rounded-md border border-[#16a34a]/45 bg-[#16a34a]/12 px-4 py-2.5 text-xs text-[#86efac]">{notice}</div>}
      {error && <div className="rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-4 py-2.5 text-xs text-[#fca5a5]">{error}</div>}

      <div className="flex w-fit flex-wrap rounded-md border border-[#292e4b] bg-[#141728] p-0.5 text-xs font-semibold">
        {[
          { key: "open", label: "Open" },
          { key: "approved_allowlist", label: "Approved" },
          { key: "confirmed_phishing", label: "Confirmed Phishing" },
          { key: "dismissed", label: "Dismissed" },
          { key: "", label: "All" },
        ].map((t) => (
          <button
            key={t.key || "all"}
            type="button"
            onClick={() => setStatusFilter(t.key)}
            className={`rounded px-3 py-1 transition ${
              statusFilter === t.key ? "bg-[#6366f1] text-white" : "text-neutral-400 hover:text-white"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="space-y-3">
        {loading && !reports.length ? (
          <div className="surface-card p-10 text-center text-xs text-neutral-500">Loading queue…</div>
        ) : !reports.length ? (
          <div className="surface-card p-10 text-center text-xs text-neutral-500">No reports in this view.</div>
        ) : (
          reports.map((report) => {
            const stripe =
              report.status === "open"
                ? "border-l-[#6366f1]"
                : report.status === "approved_allowlist"
                ? "border-l-[#16a34a]"
                : report.status === "confirmed_phishing"
                ? "border-l-[#dc2626]"
                : "border-l-[#52525b]";
            return (
              <div key={report.id} className={`surface-card border-l-2 p-5 ${stripe}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <ReportStatusBadge status={report.status} />
                  <span className="font-mono-tight text-[11px] text-neutral-500">{formatDateTime(report.created_at)}</span>
                </div>
                <div className="font-mono-tight mt-2.5 break-all rounded-md border border-[#292e4b] bg-[#0c0e1a] px-3 py-2 text-xs text-[#eef2ff]">
                  {report.normalized_url}
                </div>
                {report.user_note && (
                  <p className="mt-2.5 text-xs text-neutral-300">
                    <span className="font-semibold text-neutral-400">Employee note:</span> {report.user_note}
                  </p>
                )}
                {report.resolution_note && (
                  <p className="mt-1 text-xs text-neutral-500">
                    <span className="font-semibold">Resolution:</span> {report.resolution_note} ({formatDateTime(report.resolved_at)})
                  </p>
                )}

                {report.status === "open" && (
                  <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#232740] pt-3">
                    <select
                      id={`report-scope-${report.id}`}
                      name="match_type"
                      aria-label="Allowlist scope if approved"
                      value={matchTypes[report.id] || "domain"}
                      onChange={(e) => setMatchTypes((prev) => ({ ...prev, [report.id]: e.target.value as MatchType }))}
                      className="rounded-md border border-[#373d61] bg-[#0c0e1a] px-2.5 py-1.5 text-xs text-neutral-200"
                    >
                      <option value="domain">Allow exact host</option>
                      <option value="exact_url">Allow exact URL</option>
                      <option value="wildcard_subdomain">Allow *.{report.registrable_domain}</option>
                    </select>
                    <input
                      id={`report-note-${report.id}`}
                      name="resolution_note"
                      aria-label="Admin resolution note"
                      type="text"
                      placeholder="Resolution note…"
                      value={notes[report.id] || ""}
                      onChange={(e) => setNotes((prev) => ({ ...prev, [report.id]: e.target.value }))}
                      className="min-w-[180px] flex-1 rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-1.5 text-xs text-[#eef2ff] placeholder:text-neutral-600 focus:border-[#6366f1]"
                    />
                    <button
                      type="button"
                      disabled={busyId === report.id}
                      onClick={() => void resolve(report, "approve_allowlist")}
                      className="inline-flex items-center gap-1 rounded-md border border-[#16a34a]/50 bg-[#16a34a]/20 px-3 py-1.5 text-xs font-semibold text-[#86efac] hover:bg-[#16a34a]/30 disabled:opacity-50"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" /> Approve &amp; Allowlist
                    </button>
                    <button
                      type="button"
                      disabled={busyId === report.id}
                      onClick={() => void resolve(report, "confirm_phishing")}
                      className="inline-flex items-center gap-1 rounded-md border border-[#dc2626]/50 bg-[#dc2626]/20 px-3 py-1.5 text-xs font-semibold text-[#fca5a5] hover:bg-[#dc2626]/30 disabled:opacity-50"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" /> Confirm Phishing
                    </button>
                    <button
                      type="button"
                      disabled={busyId === report.id}
                      onClick={() => void resolve(report, "dismiss")}
                      className="btn-dark inline-flex items-center gap-1 px-3 py-1.5 text-xs disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5" /> Dismiss
                    </button>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
