import { AlertTriangle, ArrowRight, ShieldAlert } from "lucide-react";
import { DonutChart } from "../components/DonutChart";
import type { NavTab } from "../components/Layout";
import { StarterBadge } from "../components/StatusBadge";
import type { OverviewResponse, VerdictKind } from "../types";
import { formatDateTime, formatPct } from "../utils/format";

interface OverviewPageProps {
  data: OverviewResponse | null;
  loading: boolean;
  error: string | null;
  onNavigate: (tab: NavTab) => void;
  onFilterVerdicts: (verdict: "" | VerdictKind) => void;
}

export function OverviewPage({ data, error, onNavigate, onFilterVerdicts }: OverviewPageProps) {
  const counts = data?.counts || { total: 0, allow: 0, warn: 0, block: 0, open_fp_reports: 0 };
  const maxDomainCount = Math.max(...(data?.top_flagged_domains.map((d) => d.count) || [1]), 1);
  const flaggedCount = counts.warn + counts.block;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-[-0.025em] text-[#eef2ff]">Overview</h1>
          <p className="mt-1 text-sm text-neutral-400">
            {counts.total === 0
              ? "No link checks recorded yet."
              : `${flaggedCount} flagged link${flaggedCount === 1 ? "" : "s"} out of ${counts.total} total checks.`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {data?.active_model && (
            <span className="font-mono-tight rounded-full border border-[#292e4b] bg-[#141728] px-3 py-1 text-[11px] text-neutral-300">
              {data.active_model.version}
            </span>
          )}
          {data?.active_model?.is_starter && <StarterBadge />}
        </div>
      </div>

      {data?.active_model?.is_starter && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#d97706]/45 bg-[#d97706]/10 px-4 py-3 text-xs text-[#fde68a]">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#f59e0b]" />
            <span>
              <strong>Starter model active ({data.active_model.version}).</strong>{" "}
              Trained on synthetic seed URLs — retrain on real feeds and console labels before production reliance.
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("models")}
            className="btn-dark px-3 py-1.5 text-[11px]"
          >
            Models &amp; Metrics
          </button>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-[#dc2626]/45 bg-[#dc2626]/12 px-4 py-3 text-xs text-[#fca5a5]">{error}</div>
      )}

      <div className="grid gap-3.5 sm:grid-cols-2 xl:grid-cols-5">
        <KpiCard label="Total Checks" value={counts.total} accent="text-[#eef2ff]" onClick={() => { onFilterVerdicts(""); onNavigate("verdicts"); }} />
        <KpiCard label="Safe / Allowed" value={counts.allow} accent="text-[#4ade80]" onClick={() => { onFilterVerdicts("allow"); onNavigate("verdicts"); }} />
        <KpiCard label="Suspicious" value={counts.warn} accent="text-[#fbbf24]" onClick={() => { onFilterVerdicts("warn"); onNavigate("verdicts"); }} />
        <KpiCard label="Phishing / Blocked" value={counts.block} accent="text-[#f87171]" onClick={() => { onFilterVerdicts("block"); onNavigate("verdicts"); }} />
        <KpiCard label="Open FP Queue" value={counts.open_fp_reports} accent="text-[#6366f1]" onClick={() => onNavigate("reports")} />
      </div>

      <div className="grid gap-5 lg:grid-cols-12">
        <section className="surface-card flex flex-col justify-between p-5 lg:col-span-5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">Verdict Mix</h2>
            <span className="font-mono-tight text-[11px] text-neutral-500">
              {data?.cache.backend || "memory"} · {data?.cache.entries ?? 0} cached
            </span>
          </div>

          <div className="my-5 flex flex-wrap items-center justify-center gap-6 sm:justify-start">
            <DonutChart
              segments={[
                { label: "Safe", value: counts.allow, color: "#16a34a" },
                { label: "Suspicious", value: counts.warn, color: "#d97706" },
                { label: "Phishing", value: counts.block, color: "#dc2626" },
              ]}
              centerValue={counts.total}
              centerLabel="Checks"
            />
            <div className="space-y-2.5 text-xs">
              {[
                { label: "Safe", value: counts.allow, dot: "bg-[#16a34a]" },
                { label: "Suspicious", value: counts.warn, dot: "bg-[#d97706]" },
                { label: "Phishing", value: counts.block, dot: "bg-[#dc2626]" },
              ].map((item) => (
                <div key={item.label} className="flex items-center justify-between gap-6">
                  <span className="flex items-center gap-2 text-neutral-300">
                    <span className={`h-2 w-2 rounded-full ${item.dot}`} />
                    {item.label}
                  </span>
                  <span className="font-mono-tight tabular-nums text-[#eef2ff]">
                    {item.value}{" "}
                    <span className="text-neutral-500">
                      ({counts.total ? formatPct(item.value / counts.total, 1) : "0%"})
                    </span>
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="border-t border-[#262b46] pt-3 text-[11px] text-neutral-500">
            Cache TTL: <span className="font-mono-tight text-neutral-300">{data?.cache.ttl_seconds ?? 300}s</span> · auto-flushed on rule edits &amp; model switches.
          </div>
        </section>

        <section className="surface-card p-5 lg:col-span-7">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">Top Flagged Domains</h2>
            <button
              type="button"
              onClick={() => { onFilterVerdicts("block"); onNavigate("verdicts"); }}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#6366f1] hover:text-[#818cf8]"
            >
              Inspect <ArrowRight className="h-3 w-3" />
            </button>
          </div>
          {!data?.top_flagged_domains.length ? (
            <div className="flex h-40 items-center justify-center rounded-md border border-dashed border-[#292e4b] text-xs text-neutral-500">
              No flagged domains recorded yet.
            </div>
          ) : (
            <ul className="space-y-3.5">
              {data.top_flagged_domains.map((item) => (
                <li key={item.domain}>
                  <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono-tight truncate font-medium text-[#eef2ff]">{item.domain}</span>
                    <span className="font-mono-tight shrink-0 tabular-nums text-neutral-500">
                      {item.count} · {formatDateTime(item.last_seen)}
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-[#232740]">
                    <div
                      className="h-full rounded-full bg-[#6366f1]"
                      style={{ width: `${Math.max((item.count / maxDomainCount) * 100, 6)}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="surface-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#262b46] px-5 py-3.5">
          <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">
            <ShieldAlert className="h-3.5 w-3.5 text-[#f87171]" />
            Recent Blocked Links
          </h2>
          <span className="text-[11px] text-neutral-500">Latest 10</span>
        </div>
        {!data?.recent_blocks.length ? (
          <p className="py-10 text-center text-xs text-neutral-500">No blocked links recorded yet.</p>
        ) : (
          <div className="divide-y divide-[#232740]">
            {data.recent_blocks.map((item) => (
              <div
                key={item.id}
                onClick={() => { onFilterVerdicts("block"); onNavigate("verdicts"); }}
                className="flex cursor-pointer flex-wrap items-center justify-between gap-3 px-5 py-3 transition hover:bg-[#1b1f36]"
              >
                <div className="min-w-0 flex-1">
                  <div className="font-mono-tight truncate text-xs text-[#eef2ff]" title={item.normalized_url}>
                    {item.normalized_url}
                  </div>
                  <div className="mt-0.5 text-[11px] text-neutral-500">
                    {item.source} · {item.registrable_domain} · {formatDateTime(item.created_at)}
                  </div>
                </div>
                <span className="font-mono-tight rounded-full border border-[#dc2626]/45 bg-[#dc2626]/15 px-2.5 py-0.5 text-[11px] font-semibold tabular-nums text-[#fca5a5]">
                  {Math.round(item.risk_score * 100)}/100
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function KpiCard({
  label,
  value,
  accent,
  onClick,
}: {
  label: string;
  value: number;
  accent: string;
  onClick: () => void;
}) {
  return (
    <button type="button" onClick={onClick} className="surface-card surface-card-hover p-4 text-left">
      <div className="text-[11px] font-medium uppercase tracking-[0.05em] text-neutral-500">{label}</div>
      <div className={`font-mono-tight mt-2 text-2xl font-bold tabular-nums ${accent}`}>{value}</div>
    </button>
  );
}
