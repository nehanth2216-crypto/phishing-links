export function BrandMark({ size = 30, showWordmark = true }: { size?: number; showWordmark?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2.5 select-none">
      <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
        <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="7" fill="#111322" stroke="#3b4269" strokeWidth="1.5" />
        <path
          d="M16 6.5l7.5 3v6.2c0 4.8-3.2 8.4-7.5 9.8-4.3-1.4-7.5-5-7.5-9.8V9.5L16 6.5z"
          fill="none"
          stroke="#eef2ff"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
        <path
          d="M13.5 16.5a2.2 2.2 0 0 1 3.1-3.1l1.1 1.1"
          fill="none"
          stroke="#818cf8"
          strokeWidth="1.8"
          strokeLinecap="round"
        />
        <path
          d="M18.5 15.5a2.2 2.2 0 0 1-3.1 3.1l-1.1-1.1"
          fill="none"
          stroke="#eef2ff"
          strokeWidth="1.8"
          strokeLinecap="round"
        />
        <circle cx="24" cy="8" r="2.6" fill="#818cf8" />
      </svg>
      {showWordmark && (
        <span className="inline-flex items-baseline gap-1 text-[15px] font-bold tracking-[-0.02em] text-[#eef2ff] whitespace-nowrap">
          <span>LinkSentinel</span>
          <span className="text-[#818cf8]">AI</span>
        </span>
      )}
    </span>
  );
}
