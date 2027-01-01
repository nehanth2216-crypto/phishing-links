import type { ReportStatus, VerdictKind } from "../types";

export function VerdictBadge({ verdict }: { verdict: VerdictKind | string }) {
  const styles =
    verdict === "block"
      ? "bg-[#dc2626]/15 text-[#fca5a5] border-[#dc2626]/45"
      : verdict === "warn"
      ? "bg-[#d97706]/15 text-[#fcd34d] border-[#d97706]/45"
      : "bg-[#16a34a]/15 text-[#86efac] border-[#16a34a]/45";
  const label = verdict === "block" ? "Phishing" : verdict === "warn" ? "Suspicious" : "Safe";

  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${styles}`}>
      {label}
    </span>
  );
}

export function ModelStatusBadge({ status }: { status: "active" | "candidate" | "archived" }) {
  const styles =
    status === "active"
      ? "bg-[#16a34a]/15 text-[#86efac] border-[#16a34a]/45"
      : status === "candidate"
      ? "bg-[#6366f1]/15 text-[#c7d2fe] border-[#6366f1]/45"
      : "bg-[#262b46] text-neutral-400 border-[#373d61]";
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${styles}`}>
      {status}
    </span>
  );
}

export function StarterBadge() {
  return (
    <span
      title="Trained on synthetic starter URLs — retrain on real feeds and console labels before production reliance."
      className="inline-flex items-center gap-1.5 rounded-full border border-[#d97706]/45 bg-[#d97706]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#fcd34d]"
    >
      <span className="h-1.5 w-1.5 rounded-full bg-[#f59e0b]" />
      Starter model
    </span>
  );
}

export function ReportStatusBadge({ status }: { status: ReportStatus | string }) {
  const map: Record<string, { label: string; cls: string }> = {
    open: { label: "Open", cls: "bg-[#d97706]/15 text-[#fcd34d] border-[#d97706]/45" },
    approved_allowlist: { label: "Approved", cls: "bg-[#16a34a]/15 text-[#86efac] border-[#16a34a]/45" },
    confirmed_phishing: { label: "Confirmed Phishing", cls: "bg-[#dc2626]/15 text-[#fca5a5] border-[#dc2626]/45" },
    dismissed: { label: "Dismissed", cls: "bg-[#262b46] text-neutral-400 border-[#373d61]" },
  };
  const info = map[status] || { label: status, cls: "bg-[#262b46] text-neutral-400 border-[#373d61]" };
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function SandboxPill({ status }: { status: string }) {
  const ok = status === "ok";
  const disabled = status === "disabled";
  const cls = ok
    ? "bg-[#16a34a]/15 text-[#86efac] border-[#16a34a]/45"
    : disabled
    ? "bg-[#141728] text-neutral-300 border-[#373d61]"
    : "bg-[#d97706]/15 text-[#fcd34d] border-[#d97706]/45";
  const dot = ok ? "bg-[#22c55e]" : disabled ? "bg-neutral-500" : "bg-[#f59e0b]";
  const label = ok ? "Sandbox Active" : disabled ? "URL-only mode" : `Sandbox: ${status}`;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${cls}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {label}
    </span>
  );
}
