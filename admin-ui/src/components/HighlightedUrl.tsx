import type { ReactNode } from "react";
import type { HighlightSpan } from "../types";

export function HighlightedUrl({ url, highlights }: { url: string; highlights: HighlightSpan[] }) {
  if (!highlights.length) {
    return <span className="font-mono-tight break-all text-xs text-neutral-200">{url}</span>;
  }

  const sorted = [...highlights]
    .filter((h) => h.start >= 0 && h.end > h.start && h.end <= url.length)
    .sort((a, b) => a.start - b.start);

  const nodes: ReactNode[] = [];
  let cursor = 0;
  for (const h of sorted) {
    if (h.start < cursor) continue;
    if (h.start > cursor) {
      nodes.push(<span key={`t-${cursor}`}>{url.slice(cursor, h.start)}</span>);
    }
    nodes.push(
      <mark
        key={`h-${h.start}-${h.end}`}
        title={h.label}
        className="rounded bg-[#6366f1]/25 px-0.5 font-semibold text-[#c7d2fe] ring-1 ring-inset ring-[#6366f1]/40"
      >
        {url.slice(h.start, h.end)}
      </mark>
    );
    cursor = h.end;
  }
  if (cursor < url.length) {
    nodes.push(<span key={`tail-${cursor}`}>{url.slice(cursor)}</span>);
  }

  return <span className="font-mono-tight break-all text-xs leading-relaxed text-neutral-200">{nodes}</span>;
}
