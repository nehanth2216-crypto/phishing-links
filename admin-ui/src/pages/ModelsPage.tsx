import { AlertTriangle, GitCompareArrows, RotateCcw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, ApiClientError } from "../api";
import { ConfusionMatrix } from "../components/ConfusionMatrix";
import { ConfirmModal } from "../components/Modal";
import { ModelStatusBadge, StarterBadge } from "../components/StatusBadge";
import type { ModelCompareResponse, ModelItem } from "../types";
import { formatDateTime, formatDelta, formatMetric } from "../utils/format";

const METRIC_KEYS = [
  { key: "accuracy", label: "Accuracy", higherBetter: true },
  { key: "precision", label: "Precision", higherBetter: true },
  { key: "recall", label: "Recall", higherBetter: true },
  { key: "f1", label: "F1 Score", higherBetter: true },
  { key: "roc_auc", label: "ROC-AUC", higherBetter: true },
  { key: "fpr", label: "False Positive Rate", higherBetter: false },
] as const;

export function ModelsPage({ onModelChanged }: { onModelChanged: () => void }) {
  const [models, setModels] = useState<ModelItem[]>([]);
  const [compare, setCompare] = useState<ModelCompareResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [confirmAction, setConfirmAction] = useState<{ kind: "activate" | "rollback"; version: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await api.models();
      setModels(list);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load models.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const active = models.find((m) => m.status === "active") || null;

  async function handleCompare(version: string) {
    setError(null);
    try {
      const res = await api.compareModels(version);
      setCompare(res);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not compare models.");
    }
  }

  async function handleConfirm() {
    if (!confirmAction) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      if (confirmAction.kind === "activate") {
        await api.activateModel(confirmAction.version);
        setNotice(`Activated ${confirmAction.version} and flushed the verdict cache.`);
      } else {
        await api.rollbackModel(confirmAction.version);
        setNotice(`Rolled back active model to ${confirmAction.version} and flushed the verdict cache.`);
      }
      setConfirmAction(null);
      setCompare(null);
      await load();
      onModelChanged();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Model switch failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-[-0.025em] text-[#eef2ff]">Models &amp; Metrics</h1>
        <p className="mt-1 text-sm text-neutral-400">
          Retrained models are saved strictly as <code className="font-mono-tight rounded border border-[#292e4b] bg-[#141728] px-1.5 py-0.5 text-xs text-neutral-200">candidate</code> and never auto-activate.
        </p>
      </div>

      {notice && <div className="rounded-md border border-[#16a34a]/45 bg-[#16a34a]/12 px-4 py-2.5 text-xs text-[#86efac]">{notice}</div>}
      {error && <div className="rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-4 py-2.5 text-xs text-[#fca5a5]">{error}</div>}

      {active && (
        <section className="surface-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-mono-tight text-base font-bold text-[#eef2ff]">{active.version}</h2>
              <ModelStatusBadge status="active" />
              {active.is_starter && <StarterBadge />}
            </div>
            <span className="font-mono-tight text-[11px] text-neutral-500">
              domain_overlap: {active.metrics.domain_overlap_count ?? 0} · {formatDateTime(active.activated_at)}
            </span>
          </div>

          {active.is_starter && (
            <div className="mt-3 flex items-start gap-2 rounded-md border border-[#d97706]/45 bg-[#d97706]/10 px-3.5 py-2 text-xs text-[#fde68a]">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#f59e0b]" />
              <span>
                Metrics below come from the synthetic starter dataset. Run <code className="font-mono-tight">python -m app.cli retrain</code> with real feeds and console labels to train a production candidate.
              </span>
            </div>
          )}

          <div className="mt-5 grid gap-5 lg:grid-cols-[1fr_290px]">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              {METRIC_KEYS.map(({ key, label, higherBetter }) => {
                const val = active.metrics[key];
                const barPct = typeof val === "number" ? Math.min(Math.max(val * 100, 0), 100) : 0;
                const barColor = higherBetter ? "bg-[#6366f1]" : val === 0 ? "bg-[#16a34a]" : "bg-[#d97706]";
                return (
                  <div key={key} className="rounded-md border border-[#292e4b] bg-[#111425] p-3.5">
                    <div className="text-[11px] text-neutral-400">{label}</div>
                    <div className="font-mono-tight mt-1 text-xl font-bold tabular-nums text-[#eef2ff]">
                      {formatMetric(val)}
                    </div>
                    <div className="mt-2 h-1 overflow-hidden rounded-full bg-[#262b46]">
                      <div className={`h-full rounded-full ${barColor}`} style={{ width: `${Math.max(barPct, key === "fpr" && val === 0 ? 100 : 2)}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
            <ConfusionMatrix matrix={active.metrics.confusion_matrix || [[0, 0], [0, 0]]} title="Active Confusion Matrix" />
          </div>
        </section>
      )}

      {compare && (
        <section className="rounded-lg border border-[#6366f1]/45 bg-[#6366f1]/6 p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#eef2ff]">
                Compare: <span className="font-mono-tight text-neutral-300">{compare.active?.version || "(none)"}</span> vs.{" "}
                <span className="font-mono-tight text-[#6366f1]">{compare.candidate.version}</span>
              </h2>
              <p className="font-mono-tight mt-0.5 text-[11px] text-neutral-400">
                domain_overlap: {compare.candidate.metrics.domain_overlap_count ?? "?"} · {compare.candidate.metrics.split_strategy || "—"}
              </p>
            </div>
            <div className="flex gap-2">
              <button type="button" onClick={() => setCompare(null)} className="btn-dark px-3 py-1.5 text-xs">Close</button>
              <button type="button" onClick={() => setConfirmAction({ kind: "activate", version: compare.candidate.version })} className="btn-orange px-3.5 py-1.5 text-xs">
                Activate {compare.candidate.version}
              </button>
            </div>
          </div>

          <div className="grid gap-5 lg:grid-cols-[1fr_290px]">
            <div className="overflow-hidden rounded-md border border-[#292e4b] bg-[#111425]">
              <table className="min-w-full divide-y divide-[#232740] text-xs">
                <thead className="bg-[#141728] text-left text-[11px] uppercase tracking-[0.06em] text-neutral-500">
                  <tr>
                    <th className="px-3.5 py-2">Metric</th>
                    <th className="px-3.5 py-2 text-right">Active</th>
                    <th className="px-3.5 py-2 text-right">Candidate</th>
                    <th className="px-3.5 py-2 text-right">Delta</th>
                  </tr>
                </thead>
                <tbody className="font-mono-tight divide-y divide-[#20243d] tabular-nums">
                  {METRIC_KEYS.map(({ key, label, higherBetter }) => {
                    const delta = compare.deltas[key];
                    const good = delta !== null && delta !== 0 && (higherBetter ? delta > 0 : delta < 0);
                    const bad = delta !== null && delta !== 0 && (higherBetter ? delta < 0 : delta > 0);
                    return (
                      <tr key={key}>
                        <td className="px-3.5 py-2 font-sans text-neutral-300">{label}</td>
                        <td className="px-3.5 py-2 text-right text-neutral-400">{formatMetric(compare.active?.metrics[key])}</td>
                        <td className="px-3.5 py-2 text-right font-semibold text-[#eef2ff]">{formatMetric(compare.candidate.metrics[key])}</td>
                        <td className={`px-3.5 py-2 text-right font-semibold ${good ? "text-[#4ade80]" : bad ? "text-[#f87171]" : "text-neutral-500"}`}>
                          {formatDelta(delta)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <ConfusionMatrix matrix={compare.candidate.metrics.confusion_matrix || [[0, 0], [0, 0]]} title="Candidate Confusion Matrix" />
          </div>
        </section>
      )}

      <section className="surface-card overflow-hidden">
        <div className="border-b border-[#232740] px-5 py-3 text-xs font-semibold uppercase tracking-[0.06em] text-neutral-400">Version Registry</div>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-[#232740] text-sm">
            <thead className="bg-[#111425] text-left text-[11px] font-semibold uppercase tracking-[0.06em] text-neutral-500">
              <tr>
                <th className="px-5 py-3">Version</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">F1</th>
                <th className="px-4 py-3">AUC</th>
                <th className="px-4 py-3">FPR</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#20243d]">
              {loading && !models.length ? (
                <tr><td colSpan={7} className="px-5 py-10 text-center text-xs text-neutral-500">Loading models…</td></tr>
              ) : (
                models.map((m) => (
                  <tr key={m.version} className="hover:bg-[#1b1f36]">
                    <td className="px-5 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono-tight text-xs font-semibold text-[#eef2ff]">{m.version}</span>
                        {m.is_starter && <StarterBadge />}
                      </div>
                      {m.notes && <div className="mt-0.5 text-[11px] text-neutral-500">{m.notes}</div>}
                    </td>
                    <td className="px-4 py-3"><ModelStatusBadge status={m.status} /></td>
                    <td className="font-mono-tight px-4 py-3 text-xs text-neutral-300">{formatMetric(m.metrics.f1)}</td>
                    <td className="font-mono-tight px-4 py-3 text-xs text-neutral-300">{formatMetric(m.metrics.roc_auc)}</td>
                    <td className="font-mono-tight px-4 py-3 text-xs text-neutral-300">{formatMetric(m.metrics.fpr)}</td>
                    <td className="font-mono-tight whitespace-nowrap px-4 py-3 text-[11px] text-neutral-500">{formatDateTime(m.created_at)}</td>
                    <td className="px-5 py-3 text-right">
                      <div className="flex justify-end gap-2">
                        {m.status !== "active" && (
                          <button type="button" onClick={() => void handleCompare(m.version)} className="btn-dark inline-flex items-center gap-1 px-2.5 py-1 text-xs">
                            <GitCompareArrows className="h-3.5 w-3.5" /> Compare
                          </button>
                        )}
                        {m.status === "candidate" && (
                          <button type="button" onClick={() => setConfirmAction({ kind: "activate", version: m.version })} className="btn-orange px-2.5 py-1 text-xs">
                            Activate
                          </button>
                        )}
                        {m.status === "archived" && (
                          <button type="button" onClick={() => setConfirmAction({ kind: "rollback", version: m.version })} className="btn-dark inline-flex items-center gap-1 border-[#d97706]/50 px-2.5 py-1 text-xs text-[#fcd34d]">
                            <RotateCcw className="h-3 w-3" /> Rollback
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ConfirmModal
        open={confirmAction !== null}
        title={confirmAction?.kind === "rollback" ? "Confirm Model Rollback" : "Confirm Model Activation"}
        description={
          confirmAction?.kind === "rollback"
            ? `Roll back the live classifier to "${confirmAction.version}"? All cached verdicts will be flushed immediately.`
            : `Promote "${confirmAction?.version}" to be the live active classifier? All cached verdicts will be flushed immediately.`
        }
        confirmLabel={confirmAction?.kind === "rollback" ? "Rollback & Flush Cache" : "Activate & Flush Cache"}
        danger={confirmAction?.kind === "rollback"}
        busy={busy}
        onConfirm={() => void handleConfirm()}
        onClose={() => setConfirmAction(null)}
      />
    </div>
  );
}
