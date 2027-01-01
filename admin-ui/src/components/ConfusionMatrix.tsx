interface ConfusionMatrixProps {
  matrix: [[number, number], [number, number]];
  title?: string;
}

export function ConfusionMatrix({ matrix, title = "Confusion Matrix" }: ConfusionMatrixProps) {
  const [[tn, fp], [fn, tp]] = matrix;
  const total = Math.max(tn + fp + fn + tp, 1);

  const cell = (value: number, label: string, sublabel: string, tone: "good" | "bad") => {
    const ratio = value / total;
    const pct = (ratio * 100).toFixed(1);
    const bgStyle =
      tone === "good"
        ? { backgroundColor: `rgba(22, 163, 74, ${0.12 + ratio * 0.25})` }
        : value === 0
        ? { backgroundColor: "#111425" }
        : { backgroundColor: `rgba(220, 38, 38, ${0.12 + ratio * 0.28})` };
    const borderCls =
      tone === "good"
        ? "border-[#16a34a]/45 text-[#dcfce7]"
        : value === 0
        ? "border-[#292e4b] text-neutral-500"
        : "border-[#dc2626]/45 text-[#fee2e2]";
    return (
      <div className={`rounded-md border p-3 text-center ${borderCls}`} style={bgStyle}>
        <div className="font-mono-tight text-xl font-bold tabular-nums">{value}</div>
        <div className="mt-0.5 text-[11px] font-semibold">{label}</div>
        <div className="whitespace-nowrap text-[10px] opacity-75">{sublabel} · {pct}%</div>
      </div>
    );
  };

  return (
    <div className="rounded-lg border border-[#292e4b] bg-[#111425] p-4">
      <div className="mb-3 text-[11px] font-semibold uppercase tracking-[0.06em] text-neutral-400">{title}</div>
      <div className="grid grid-cols-[auto_1fr_1fr] items-center gap-2 text-xs">
        <div />
        <div className="text-center text-[11px] font-medium text-neutral-500">Pred Benign</div>
        <div className="text-center text-[11px] font-medium text-neutral-500">Pred Phish</div>

        <div className="pr-1.5 text-right text-[11px] font-medium leading-tight text-neutral-500">Actual<br />Benign</div>
        {cell(tn, "TN", "Correct", "good")}
        {cell(fp, "FP", "False alarm", "bad")}

        <div className="pr-1.5 text-right text-[11px] font-medium leading-tight text-neutral-500">Actual<br />Phish</div>
        {cell(fn, "FN", "Missed", "bad")}
        {cell(tp, "TP", "Caught", "good")}
      </div>
    </div>
  );
}
