import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Database,
  Download,
  Flag,
  Link2,
  Lock,
  Mail,
  MessageSquareWarning,
  MousePointerClick,
  RefreshCw,
  ScanSearch,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Zap,
} from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiClientError } from "../api";
import { BrandMark } from "../components/BrandMark";
import type { ExtensionMetaResponse, PublicScanResponse } from "../types";

const PRESETS = [
  { key: "allow", label: "Safe", url: "https://github.com/login" },
  { key: "warn", label: "Suspicious", url: "https://paypa1.com/signin" },
  { key: "block", label: "Phishing", url: "https://paypa1-secure.login-check.top/verify?next=https%3A%2F%2Fevil.example" },
] as const;

const FEATURES = [
  {
    icon: MousePointerClick,
    title: "Pre-Navigation Interception",
    desc: "Checks links before they load, stopping malicious destinations before the browser renders them.",
    tile: "border-indigo-500/35 bg-indigo-500/15 text-indigo-300 shadow-[0_0_24px_-6px_rgba(99,102,241,0.75)]",
  },
  {
    icon: Sparkles,
    title: "Gradient Boosting ML",
    desc: "Scores 39 offline URL features with exact additive decision-path contributions for transparent decisions.",
    tile: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300 shadow-[0_0_24px_-6px_rgba(16,185,129,0.7)]",
  },
  {
    icon: Search,
    title: "Levenshtein Brand Detection",
    desc: "Detects typosquatting, leet digits, IDN Cyrillic/Greek homoglyphs, and mixed-script lookalikes.",
    tile: "border-violet-500/35 bg-violet-500/15 text-violet-300 shadow-[0_0_24px_-6px_rgba(139,92,246,0.7)]",
  },
  {
    icon: ShieldAlert,
    title: "3-Tier Verdict Warnings",
    desc: "Safe, Suspicious, or Phishing verdicts delivered with plain-English sentences and highlighted URL cues.",
    tile: "border-sky-500/35 bg-sky-500/15 text-sky-300 shadow-[0_0_24px_-6px_rgba(14,165,233,0.7)]",
  },
  {
    icon: Database,
    title: "Allowlist & Blocklist",
    desc: "Manage trusted and blocked exact URLs, domains, or *.subdomains with instant cache invalidation.",
    tile: "border-teal-500/35 bg-teal-500/15 text-teal-300 shadow-[0_0_24px_-6px_rgba(20,184,166,0.7)]",
  },
  {
    icon: Flag,
    title: "Staff False-Positive Reporting",
    desc: "Employees flag disputed warnings in one click; admin triage feeds directly into retraining labels.",
    tile: "border-fuchsia-500/35 bg-fuchsia-500/15 text-fuchsia-300 shadow-[0_0_24px_-6px_rgba(217,70,239,0.7)]",
  },
];

const STEPS_HOW = [
  { num: 1, title: "Click a Link", desc: "Browse normally — LinkSentinel AI intercepts clicks before navigation.", icon: Link2 },
  { num: 2, title: "Analyze", desc: "Our offline ML model and policy engine inspect the URL.", icon: ScanSearch },
  { num: 3, title: "Get a Warning", desc: "See a clear plain-English verdict before proceeding.", icon: ShieldCheck },
  { num: 4, title: "Stay Safe", desc: "Avoid phishing scams, spoofs, and credential traps.", icon: CheckCircle2 },
];

const INSTALL_STEPS = [
  { num: 1, title: "Download the extension ZIP file", desc: "Save the Manifest V3 package directly from your server.", hasDownload: true },
  { num: 2, title: "Extract the downloaded file", desc: "Unzip it into a permanent folder on your computer." },
  { num: 3, title: "Open Chrome and go to Extensions", desc: "Navigate to chrome://extensions and turn on Developer mode.", copyText: "chrome://extensions" },
  { num: 4, title: "Load the unpacked extension", desc: "Click Load unpacked, select the extracted folder, and add your server URL & API key in Options." },
];

const INSIGHTS = [
  {
    value: "39",
    label: "URL Features",
    icon: ShieldCheck,
    tile: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300 shadow-[0_0_20px_-6px_rgba(16,185,129,0.7)]",
  },
  {
    value: "< 50ms",
    label: "Analysis Time",
    icon: Zap,
    tile: "border-indigo-500/35 bg-indigo-500/15 text-indigo-300 shadow-[0_0_20px_-6px_rgba(99,102,241,0.7)]",
  },
  {
    value: "0",
    label: "Pages Crawled",
    icon: Database,
    tile: "border-violet-500/35 bg-violet-500/15 text-violet-300 shadow-[0_0_20px_-6px_rgba(139,92,246,0.7)]",
  },
  {
    value: "100%",
    label: "Plain-English",
    icon: Lock,
    tile: "border-amber-500/35 bg-amber-500/15 text-amber-300 shadow-[0_0_20px_-6px_rgba(245,158,11,0.7)]",
  },
];

const MARQUEE_ITEMS = [
  "Pre-Navigation Interception",
  "39 Offline URL Features",
  "Levenshtein Brand Lookalikes",
  "IDN & Punycode Homograph Guard",
  "Exact Additive Tree Explanations",
  "Allowlist & Blocklist Cache Flush",
  "HMAC-SHA256 Hashed API Keys",
  "Zero-Crawl Privacy Default",
];

const FAQS = [
  {
    q: "Why is LinkSentinel AI distributed as a direct ZIP instead of the Chrome Web Store?",
    a: "Small firms self-host LinkSentinel AI and roll it out via Load unpacked or enterprise managed policy JSON (chrome.storage.managed) without depending on a public store listing.",
  },
  {
    q: "Do I need to sign in to test a URL on this page?",
    a: "No. The live scanner runs against the rate-limited URL-only ML preview endpoint (/api/v1/public-scan) with zero login required and without exposing internal allow/blocklist rules.",
  },
  {
    q: "How do I connect the Chrome extension after loading it?",
    a: "Open Admin Console → Settings / API Keys, generate an extension key (stored as an HMAC-SHA256 hash), then paste your Server URL and key into LinkSentinel AI Options.",
  },
  {
    q: "What does the Starter model badge mean?",
    a: "The initial bundled model (v1.0.0-starter) was trained on synthetic seed URLs so the app works immediately. Retrain via python -m app.cli retrain on real feeds and console labels before production reliance.",
  },
];

const NAV_LINKS = [
  { id: "home", label: "Home" },
  { id: "features", label: "Features" },
  { id: "how-it-works", label: "How It Works" },
  { id: "install", label: "Install" },
  { id: "privacy", label: "Privacy" },
] as const;

function Reveal({
  children,
  delayMs = 0,
  className = "",
}: {
  children: ReactNode;
  delayMs?: number;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === "undefined") {
      setVisible(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setVisible(true);
          observer.disconnect();
        }
      },
      { threshold: 0.12, rootMargin: "0px 0px -32px 0px" },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  return (
    <div
      ref={ref}
      style={{ transitionDelay: `${delayMs}ms` }}
      className={`reveal-base ${visible ? "reveal-in" : ""} ${className}`}
    >
      {children}
    </div>
  );
}

function BrowserIconsRow() {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <div className="flex items-center gap-2">
        <svg viewBox="0 0 24 24" className="h-5 w-5" aria-label="Chrome">
          <circle cx="12" cy="12" r="10" fill="#22c55e" />
          <path d="M12 2a10 10 0 0 1 8.66 5H12a5 5 0 0 0-4.33 2.5L4.4 3.8A9.97 9.97 0 0 1 12 2z" fill="#ef4444" />
          <path d="M20.66 7A10 10 0 0 1 12 22l4.33-7.5A5 5 0 0 0 12 7h8.66z" fill="#facc15" />
          <circle cx="12" cy="12" r="4.2" fill="#f4f4f6" />
          <circle cx="12" cy="12" r="3.1" fill="#3b82f6" />
        </svg>
        <svg viewBox="0 0 24 24" className="h-5 w-5" aria-label="Edge">
          <circle cx="12" cy="12" r="10" fill="#0ea5e9" />
          <path d="M4.5 14.5c0-4 3.5-7 7.5-7 3.8 0 6.5 2.4 6.5 5 0 2.5-2.2 3.2-4 3.2-1.8 0-3.2-.8-3.2-2.2 0-1.1.8-1.9 1.8-1.9 1.1 0 1.8.6 2 1.4 0-2.1-1.7-3.4-3.6-3.4-2.3 0-4 1.9-4 4.2 0 3.3 2.8 5.5 6.3 5.5 2.8 0 5-1.2 6.2-2.8A10 10 0 0 1 4.5 14.5z" fill="#10b981" />
        </svg>
        <svg viewBox="0 0 24 24" className="h-5 w-5" aria-label="Brave">
          <path d="M12 2l7 3 2 5-3 8-6 4-6-4-3-8 2-5 7-3z" fill="#6366f1" />
          <path d="M12 6l4 2-1.2 6.5L12 17l-2.8-2.5L8 8l4-2z" fill="#fff7ed" />
        </svg>
        <svg viewBox="0 0 24 24" className="h-5 w-5" aria-label="Arc">
          <circle cx="12" cy="12" r="10" fill="#1e293b" stroke="#60a5fa" strokeWidth="1.5" />
          <path d="M8 16c0-5 2-9 4-9s4 4 4 9" fill="none" stroke="#f4f4f6" strokeWidth="1.8" strokeLinecap="round" />
          <path d="M7.5 13.5c2.5-1.4 6.5-1.4 9 0" fill="none" stroke="#6366f1" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
      </div>
      <span className="hidden h-3.5 w-px bg-white/20 sm:inline-block" />
      <span className="text-[13px] text-[#cbd5e1]">Works on Chrome, Edge, Brave and more</span>
    </div>
  );
}

export function LandingPage({ onOpenAdmin }: { onOpenAdmin: () => void }) {
  const scannerRef = useRef<HTMLDivElement>(null);
  const [meta, setMeta] = useState<ExtensionMetaResponse | null>(null);
  const [activePreset, setActivePreset] = useState<"allow" | "warn" | "block" | null>(null);
  const [scanInput, setScanInput] = useState<string>("");
  const [scanResult, setScanResult] = useState<PublicScanResponse | null>(null);
  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [copiedExt, setCopiedExt] = useState(false);
  const [openFaq, setOpenFaq] = useState<number>(0);
  const [heroDetailsOpen, setHeroDetailsOpen] = useState(false);
  const [popupDetailsOpen, setPopupDetailsOpen] = useState(true);
  const [activeNav, setActiveNav] = useState<string>("home");
  const [activeStep, setActiveStep] = useState<number>(1);
  const [scrollPct, setScrollPct] = useState(0);
  const [scrolled, setScrolled] = useState(false);

  async function runScan(urlToScan: string) {
    const trimmed = urlToScan.trim();
    if (!trimmed) {
      setScanError("Please enter a URL to check (for example, https://example.com).");
      setScanResult(null);
      return;
    }
    setScanLoading(true);
    setScanError(null);
    try {
      const res = await api.publicScan(trimmed);
      setScanResult(res);
    } catch (err) {
      setScanResult(null);
      if (err instanceof ApiClientError) {
        if (err.status === 400) {
          setScanError(`Malformed URL: ${err.message}`);
        } else if (err.status === 429) {
          setScanError("Too many requests — please wait a moment and try again.");
        } else {
          setScanError(err.message);
        }
      } else {
        setScanError("Could not connect to the LinkSentinel AI backend. Ensure the server is running and try again.");
      }
    } finally {
      setScanLoading(false);
    }
  }

  useEffect(() => {
    void api.extensionMeta().then(setMeta).catch(() => setMeta({ available: false }));
  }, []);

  useEffect(() => {
    function handleScroll() {
      const y = window.scrollY;
      setScrolled(y > 16);
      const docHeight = document.documentElement.scrollHeight - window.innerHeight;
      setScrollPct(docHeight > 0 ? Math.min(100, Math.max(0, (y / docHeight) * 100)) : 0);

      let current = "home";
      for (const link of NAV_LINKS) {
        const el = document.getElementById(link.id);
        if (!el) continue;
        const top = el.getBoundingClientRect().top;
        if (top <= 140) current = link.id;
      }
      setActiveNav(current);
    }
    window.addEventListener("scroll", handleScroll, { passive: true });
    handleScroll();
    return () => window.removeEventListener("scroll", handleScroll);
  }, []);

  function handlePreset(preset: (typeof PRESETS)[number], scrollToScanner = false) {
    setActivePreset(preset.key);
    setScanInput(preset.url);
    void runScan(preset.url);
    if (scrollToScanner) {
      scannerRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function handleManualSubmit(e: FormEvent) {
    e.preventDefault();
    setActivePreset(null);
    void runScan(scanInput);
  }

  async function copyChromeUrl() {
    await navigator.clipboard.writeText("chrome://extensions");
    setCopiedExt(true);
    setTimeout(() => setCopiedExt(false), 1800);
  }

  const verdictStyle = (() => {
    const v = scanResult?.verdict;
    if (v === "block") {
      return {
        label: "Phishing",
        tier: "High Risk",
        message: "Phishing indicators detected! Avoid opening this link.",
        dot: "bg-red-400 shadow-[0_0_10px_#ef4444]",
        box: "border-red-500/45 bg-gradient-to-b from-red-950/60 to-red-950/25",
        pill: "border-red-500/50 bg-red-500/20 text-red-200",
        text: "text-red-300",
        bar: "bg-gradient-to-r from-red-600 to-rose-400",
      };
    }
    if (v === "warn") {
      return {
        label: "Suspicious",
        tier: "Medium Risk",
        message: "This URL contains suspicious characteristics. Proceed with caution.",
        dot: "bg-amber-400 shadow-[0_0_10px_#f59e0b]",
        box: "border-amber-500/45 bg-gradient-to-b from-amber-950/55 to-amber-950/20",
        pill: "border-amber-500/50 bg-amber-500/20 text-amber-200",
        text: "text-amber-300",
        bar: "bg-gradient-to-r from-amber-500 to-yellow-400",
      };
    }
    return {
      label: "Safe",
      tier: "Low Risk",
      message: "This URL appears safe based on the available analysis.",
      dot: "bg-emerald-400 shadow-[0_0_10px_#22c55e]",
      box: "border-emerald-500/45 bg-gradient-to-b from-emerald-950/55 to-emerald-950/20",
      pill: "border-emerald-500/50 bg-emerald-500/20 text-emerald-200",
      text: "text-emerald-300",
      bar: "bg-gradient-to-r from-emerald-500 to-green-400",
    };
  })();

  const severityBadgeClass = (sev: string) =>
    sev === "high"
      ? "border-red-500/45 bg-red-500/18 text-red-200"
      : sev === "medium"
      ? "border-amber-500/45 bg-amber-500/18 text-amber-200"
      : sev === "low"
      ? "border-indigo-400/45 bg-indigo-500/18 text-indigo-200"
      : "border-white/20 bg-white/[0.06] text-[#cbd5e1]";

  const marqueeLoop = [...MARQUEE_ITEMS, ...MARQUEE_ITEMS];

  return (
    <div className="min-h-screen w-full overflow-x-clip bg-[#090a14] text-[#eef2ff]">
      {/* Sticky glass navbar + scroll progress line + scroll-spy active pill */}
      <header
        className={`sticky top-0 z-30 border-b transition-colors duration-200 ${
          scrolled
            ? "border-indigo-400/20 bg-[#090a14]/92 shadow-[0_12px_32px_-20px_rgba(99,102,241,0.55)] backdrop-blur-lg"
            : "border-white/[0.07] bg-[#090a14]/80 backdrop-blur-md"
        }`}
      >
        {/* Top scroll progress bar */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute top-0 left-0 h-[2px] bg-gradient-to-r from-[#6366f1] via-[#a5b4fc] to-[#38bdf8] transition-[width] duration-75"
          style={{ width: `${scrollPct}%` }}
        />

        <div className="mx-auto flex h-16 w-full max-w-[1440px] items-center justify-between gap-4 px-5 sm:px-8 md:grid md:grid-cols-[1fr_auto_1fr] lg:px-10">
          <a
            href="#home"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            className="shrink-0 justify-self-start"
          >
            <BrandMark size={29} />
          </a>

          <nav className="hidden items-center justify-center gap-1 rounded-full border border-white/[0.08] bg-white/[0.03] p-1 text-[13px] font-medium whitespace-nowrap md:flex md:justify-self-center">
            {NAV_LINKS.map((link) => {
              const active = activeNav === link.id;
              return (
                <a
                  key={link.id}
                  href={`#${link.id}`}
                  onClick={
                    link.id === "home"
                      ? (e) => {
                          e.preventDefault();
                          window.scrollTo({ top: 0, behavior: "smooth" });
                        }
                      : undefined
                  }
                  className={`rounded-full px-3.5 py-1.5 transition ${
                    active
                      ? "bg-indigo-500/22 text-white shadow-[inset_0_1px_0_rgba(199,210,254,0.2)]"
                      : "text-[#cbd5e1] hover:text-white"
                  }`}
                >
                  {link.label}
                </a>
              );
            })}
            <button
              type="button"
              onClick={onOpenAdmin}
              className="rounded-full px-3.5 py-1.5 text-[#cbd5e1] transition hover:bg-white/[0.05] hover:text-[#a5b4fc]"
            >
              Admin Console
            </button>
          </nav>

          <a
            href={api.extensionDownloadUrl}
            className="btn-orange inline-flex shrink-0 items-center gap-1.5 justify-self-end px-4 py-2 text-[13px] whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Download Extension
          </a>
        </div>
      </header>

      {/* 1. DYNAMIC FULL-VIEWPORT HERO — balanced content + live URL scanner + floating HUD + bottom ticker */}
      <section
        id="home"
        className="relative flex min-h-[calc(100svh-4rem)] scroll-mt-16 flex-col justify-between overflow-hidden border-b border-white/[0.08]"
      >
        {/* Full-bleed dynamic grid & drifting blueberry aurora orbs */}
        <div aria-hidden="true" className="hero-grid-bg pointer-events-none absolute inset-0" />
        <div
          aria-hidden="true"
          className="aurora-orb-a pointer-events-none absolute -top-24 right-[10%] h-[460px] w-[460px] rounded-full bg-indigo-500/22 blur-[110px]"
        />
        <div
          aria-hidden="true"
          className="aurora-orb-b pointer-events-none absolute bottom-10 -left-24 h-[380px] w-[380px] rounded-full bg-violet-600/16 blur-[110px]"
        />

        {/* Balanced centered Hero stage */}
        <div className="relative z-10 mx-auto grid w-full max-w-[1440px] flex-1 items-center gap-10 px-5 py-5 sm:px-8 lg:grid-cols-[1.08fr_0.92fr] lg:gap-12 lg:px-10 lg:py-6">
          {/* Left column: Headline + Live instant URL scanner + CTAs */}
          <div className="min-w-0">
            <div className="eyebrow-pill">
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
              </span>
              <span>Live ML Engine</span>
              <span className="text-indigo-200/50">·</span>
              <span>v{meta?.version || "0.1.0"}</span>
              <span className="text-indigo-200/50">·</span>
              <span>Manifest V3</span>
            </div>

            <h1 className="mt-4 text-[clamp(2.35rem,4.1vw,3.85rem)] font-bold leading-[1.05] tracking-[-0.035em] text-white">
              Stop phishing links
              <br className="hidden sm:block" />{" "}
              <span className="bg-gradient-to-r from-[#c7d2fe] via-[#818cf8] to-[#6366f1] bg-clip-text text-transparent">
                before
              </span>{" "}
              they open.
            </h1>

            <p className="mt-3.5 max-w-xl text-[15px] leading-relaxed text-[#cbd5e1] lg:text-[16px]">
              Check any suspicious link live below. LinkSentinel AI scores 39 offline URL features before Chromium navigates and explains every warning in plain English.
            </p>

            {/* Instant Live Hero URL Scanner */}
            <div className="obsidian-card mt-5 max-w-xl p-3.5">
              <form onSubmit={handleManualSubmit} className="flex flex-col gap-2 sm:flex-row">
                <div className="relative min-w-0 flex-1">
                  <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[#94a3b8]" />
                  <input
                    id="hero-scan-url"
                    name="hero-url"
                    type="text"
                    aria-label="Paste a URL to scan live"
                    placeholder="Paste any URL to check live…"
                    value={scanInput}
                    onChange={(e) => setScanInput(e.target.value)}
                    className="font-mono-tight w-full rounded-lg border border-white/15 bg-[#090a14] py-2.5 pr-3 pl-9 text-[13px] text-white placeholder:text-[#64748b] outline-none focus:border-[#818cf8] focus:ring-2 focus:ring-indigo-400/40"
                  />
                </div>
                <button
                  type="submit"
                  disabled={scanLoading}
                  className="btn-orange inline-flex shrink-0 items-center justify-center gap-1.5 px-5 py-2.5 text-[13px] whitespace-nowrap"
                >
                  {scanLoading ? (
                    <>
                      <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                      Scanning…
                    </>
                  ) : (
                    <>
                      Check URL
                      <ArrowRight className="h-3.5 w-3.5" />
                    </>
                  )}
                </button>
              </form>

              {/* Quick clickable preset pills */}
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                <span className="mr-1 text-[11px] font-medium text-[#94a3b8]">Try:</span>
                {PRESETS.map((p) => (
                  <button
                    key={p.key}
                    type="button"
                    onClick={() => handlePreset(p)}
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                      activePreset === p.key
                        ? "border-indigo-400/70 bg-indigo-500/25 text-white"
                        : "border-white/12 bg-white/[0.04] text-[#cbd5e1] hover:border-indigo-400/45 hover:text-white"
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              {/* Compact live result readout — stays empty until user checks a URL */}
              <div
                className={`relative mt-3 overflow-hidden rounded-lg border px-3.5 py-2.5 transition-all ${
                  scanLoading
                    ? "scan-shimmer border-indigo-400/40 bg-indigo-950/30"
                    : scanError
                    ? "border-red-500/45 bg-red-950/30"
                    : scanResult
                    ? verdictStyle.box
                    : "border-white/12 bg-white/[0.03]"
                }`}
              >
                {scanError ? (
                  <div className="text-xs text-red-200">{scanError}</div>
                ) : scanResult ? (
                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className={`inline-flex items-center gap-1.5 font-semibold ${verdictStyle.text}`}>
                        <span className={`h-2 w-2 rounded-full ${verdictStyle.dot}`} />
                        {verdictStyle.label} · {verdictStyle.tier}
                      </span>
                      <span className="font-mono-tight tabular-nums text-white">
                        {scanResult.risk_score_100}/100
                        {scanResult.is_starter_model ? " · starter model" : ""}
                      </span>
                    </div>
                    <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-black/50">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${verdictStyle.bar}`}
                        style={{ width: `${Math.max(scanResult.risk_score_100, 4)}%` }}
                      />
                    </div>
                    <div className="mt-1.5 flex items-center justify-between gap-3 text-[12px] leading-snug text-[#f1f5f9]">
                      <span className="min-w-0 flex-1">{verdictStyle.message}</span>
                      <button
                        type="button"
                        onClick={() => setHeroDetailsOpen((open) => !open)}
                        aria-expanded={heroDetailsOpen}
                        className="inline-flex shrink-0 items-center gap-1 text-[11px] font-semibold text-indigo-300 hover:text-white"
                      >
                        {heroDetailsOpen ? "Hide" : "Details"}
                        <ChevronDown className={`h-3 w-3 transition-transform ${heroDetailsOpen ? "rotate-180" : ""}`} />
                      </button>
                    </div>
                    {scanResult.is_simulated_domain && (
                      <div className="mt-1.5 inline-flex items-center gap-1 rounded-full border border-indigo-400/35 bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-200">
                        Reserved non-resolving domain (simulated test address)
                      </div>
                    )}
                    {heroDetailsOpen && (
                      <div className="mt-2.5 space-y-2 border-t border-white/10 pt-2.5 text-[11px]">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono-tight text-[#cbd5e1]">
                          <span>ML: <strong className="text-white">{scanResult.ml_score_100}/100</strong></span>
                          <span>Rules: <strong className="text-white">{scanResult.rule_score_100}/100</strong></span>
                          <span>Final: <strong className="text-white">{scanResult.risk_score_100}/100</strong></span>
                          {scanResult.is_starter_model && <span className="text-amber-300">starter model</span>}
                        </div>
                        <ul className="list-disc space-y-1 pl-4 text-[#f1f5f9]">
                          {scanResult.reasons.map((reason, idx) => (
                            <li key={idx}>{reason}</li>
                          ))}
                        </ul>
                        {scanResult.security_indicators.length > 0 && (
                          <div className="flex flex-wrap gap-1">
                            {scanResult.security_indicators.slice(0, 5).map((ind) => (
                              <span
                                key={ind.id}
                                className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeClass(ind.severity)}`}
                              >
                                {ind.title}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center gap-2 text-xs text-[#cbd5e1]">
                    <span className="h-2 w-2 shrink-0 rounded-full bg-indigo-400 shadow-[0_0_8px_#818cf8]" />
                    <span>{scanLoading ? "Analyzing URL…" : "Enter a URL above or pick a preset to run a live check."}</span>
                  </div>
                )}
              </div>
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-3">
              <a href={api.extensionDownloadUrl} className="btn-orange inline-flex items-center gap-2 px-5 py-2.5 text-sm">
                <Download className="h-4 w-4" />
                Download Extension
              </a>
              <a href="#install" className="btn-dark inline-flex items-center gap-2 px-5 py-2.5 text-sm">
                Installation Guide
                <ArrowRight className="h-4 w-4" />
              </a>
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
              <BrowserIconsRow />
              <span className="font-mono-tight text-xs text-[#94a3b8]">
                {meta?.available ? `${meta.filename} · ${meta.size_kb} KB` : "Build extension/dist/"}
              </span>
            </div>
          </div>

          {/* Right column: Floating 3D Shield + orbital ring + live dynamic HUD chips */}
          <div className="relative mx-auto flex w-full max-w-[560px] items-center justify-center py-4 lg:py-0">
            {/* Subtle rotating radar ring */}
            <div
              aria-hidden="true"
              className="animate-spin-slow pointer-events-none absolute h-[380px] w-[380px] rounded-full border border-dashed border-indigo-400/20 sm:h-[440px] sm:w-[440px]"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute h-[280px] w-[280px] rounded-full bg-indigo-500/20 blur-[70px] sm:h-[340px] sm:w-[340px]"
            />

            <img
              src="/images/hero-shield.jpg"
              alt="LinkSentinel AI glowing blueberry shield blocking a phishing link warning"
              className="artwork-blend-hero animate-float-slow relative z-10 aspect-[4/3] max-h-[min(58svh,430px)] w-full max-w-[520px] object-contain"
            />

            {/* Floating Chip 1 — Live Verdict HUD (synced with real scan) */}
            <div className="glass-hud animate-float-chip-1 absolute top-4 left-0 z-20 hidden rounded-xl px-3.5 py-2.5 sm:block">
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.05em] text-[#94a3b8]">
                <Activity className="h-3.5 w-3.5 text-indigo-300" />
                Live Scan Status
              </div>
              <div className="mt-1 flex items-center gap-2 text-[13px] font-semibold text-white">
                <span className={`h-2 w-2 rounded-full ${scanResult ? verdictStyle.dot : "bg-indigo-400 shadow-[0_0_8px_#818cf8]"}`} />
                <span>{scanResult ? `${verdictStyle.label} (${scanResult.risk_score_100}/100)` : scanLoading ? "Scanning…" : "Ready to scan"}</span>
              </div>
            </div>

            {/* Floating Chip 2 — Real privacy spec */}
            <div className="glass-hud animate-float-chip-2 absolute top-10 right-0 z-20 hidden rounded-xl px-3.5 py-2.5 sm:block">
              <div className="flex items-center gap-1.5 text-[12px] font-semibold text-emerald-300">
                <Lock className="h-3.5 w-3.5" />
                Zero pages crawled
              </div>
              <div className="mt-0.5 text-[11px] text-[#cbd5e1]">URL-only offline scoring</div>
            </div>

            {/* Floating Chip 3 — Real feature spec */}
            <div className="glass-hud animate-float-chip-3 absolute bottom-2 left-4 z-20 hidden rounded-xl px-3.5 py-2.5 sm:block">
              <div className="flex items-center gap-2 text-[12px] font-semibold text-white">
                <Zap className="h-3.5 w-3.5 text-indigo-300" />
                39 features · &lt; 50ms
              </div>
              <div className="font-mono-tight mt-0.5 text-[11px] text-[#94a3b8]">
                {scanResult?.model_version ? `Model: ${scanResult.model_version}` : "Hybrid ML + Rules"}
              </div>
            </div>
          </div>
        </div>

        {/* Bottom-of-Hero continuous capability marquee */}
        <div className="marquee-wrap relative z-10 overflow-hidden border-t border-white/[0.07] bg-[#0c0e1c]/70 py-3 backdrop-blur-sm">
          <div className="marquee-track">
            {marqueeLoop.map((item, idx) => (
              <span
                key={`${item}-${idx}`}
                className="inline-flex items-center gap-2.5 px-6 text-[12px] font-medium tracking-[0.02em] whitespace-nowrap text-[#cbd5e1]"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-indigo-400 shadow-[0_0_8px_#818cf8]" />
                {item}
              </span>
            ))}
          </div>
        </div>
      </section>

      {/* 2. FEATURES SECTION */}
      <section id="features" className="glow-corner-right scroll-mt-16 relative border-b border-white/[0.07]">
        <div className="mx-auto w-full max-w-[1440px] px-5 py-14 sm:px-8 lg:px-10 lg:py-16">
          <Reveal>
            <div className="flex flex-wrap items-center justify-between gap-6">
              <div>
                <div className="eyebrow-pill">Features</div>
                <h2 className="mt-3 text-3xl font-bold tracking-[-0.025em] text-white sm:text-4xl">
                  Built for real security workflows
                </h2>
                <p className="mt-1.5 text-[15px] text-[#cbd5e1]">
                  A complete suite of auditable tools to keep small firms safe, with zero friction.
                </p>
              </div>
              <img
                src="/images/features-shield.jpg"
                alt=""
                aria-hidden="true"
                className="artwork-blend hidden h-28 w-28 shrink-0 object-contain object-right opacity-95 sm:block"
              />
            </div>
          </Reveal>

          <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map(({ icon: Icon, title, desc, tile }, idx) => (
              <Reveal key={title} delayMs={idx * 60}>
                <div className="obsidian-card obsidian-card-hover flex h-full flex-col p-6">
                  <div className={`flex h-11 w-11 items-center justify-center rounded-xl border ${tile}`}>
                    <Icon className="h-5 w-5" />
                  </div>
                  <h3 className="mt-4 text-[16px] font-semibold text-white">{title}</h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#cbd5e1]">{desc}</p>
                </div>
              </Reveal>
            ))}
          </div>
        </div>
      </section>

      {/* 3. HOW IT WORKS + 4. LIVE SCANNER & INSTALL GUIDE */}
      <section id="how-it-works" className="glow-bottom-right scroll-mt-16 relative border-b border-white/[0.07]">
        <div className="mx-auto w-full max-w-[1440px] px-5 py-14 sm:px-8 lg:px-10 lg:py-16">
          {/* Interactive 4-step pipeline */}
          <Reveal>
            <div className="obsidian-card p-6 lg:p-8">
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <div className="eyebrow-pill">How It Works</div>
                  <h2 className="mt-3 text-3xl font-bold tracking-[-0.025em] text-white">
                    Simple. Smart. Secure.
                  </h2>
                  <p className="mt-1 text-[15px] text-[#cbd5e1]">
                    LinkSentinel AI protects every click in four lightweight steps. Hover or click any step.
                  </p>
                </div>
                <span className="font-mono-tight rounded-full border border-indigo-400/30 bg-indigo-500/12 px-3 py-1 text-xs text-indigo-200">
                  Step {activeStep} of 4
                </span>
              </div>

              <div className="mt-8 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
                {STEPS_HOW.map(({ num, title, desc, icon: Icon }, idx) => {
                  const selected = activeStep === num;
                  return (
                    <button
                      key={num}
                      type="button"
                      onMouseEnter={() => setActiveStep(num)}
                      onFocus={() => setActiveStep(num)}
                      onClick={() => setActiveStep(num)}
                      className={`relative flex flex-col items-center rounded-xl border p-5 text-center transition-all duration-200 ${
                        selected
                          ? "border-indigo-400/60 bg-indigo-500/12 shadow-[0_0_28px_-12px_rgba(99,102,241,0.7)]"
                          : "border-white/[0.06] bg-white/[0.02] hover:border-white/15"
                      }`}
                    >
                      <div
                        className={`flex h-8 w-8 items-center justify-center rounded-full text-xs font-bold text-white transition ${
                          selected
                            ? "scale-110 bg-gradient-to-b from-indigo-300 to-indigo-600 shadow-[0_0_20px_rgba(129,140,248,0.85)]"
                            : "bg-indigo-500/40"
                        }`}
                      >
                        {num}
                      </div>
                      <div
                        className={`mt-4 flex h-12 w-12 items-center justify-center rounded-2xl border transition ${
                          selected
                            ? "border-indigo-400/50 bg-indigo-500/20 text-indigo-200"
                            : "border-white/10 bg-white/[0.04] text-indigo-300"
                        }`}
                      >
                        <Icon className="h-5 w-5" />
                      </div>
                      <h3 className="mt-3 text-[15px] font-semibold text-white">{title}</h3>
                      <p className="mt-1.5 text-[13px] leading-relaxed text-[#cbd5e1]">{desc}</p>
                      {idx < STEPS_HOW.length - 1 && (
                        <ArrowRight className="absolute top-[74px] -right-4 hidden h-4 w-4 text-indigo-300/70 lg:block" />
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          </Reveal>

          {/* Live Scanner Popup + Installation Guide split */}
          <div id="install" className="mt-6 grid scroll-mt-20 items-stretch gap-6 lg:grid-cols-[400px_1fr]">
            <Reveal className="h-full">
              <div ref={scannerRef} className="obsidian-card flex h-full flex-col p-5">
                <div className="flex items-center justify-between border-b border-white/[0.08] pb-3">
                  <BrandMark size={26} />
                  <button
                    type="button"
                    onClick={onOpenAdmin}
                    title="Open Admin Console"
                    className="rounded-lg border border-white/15 bg-white/[0.05] p-1.5 text-[#cbd5e1] transition hover:border-indigo-400/60 hover:text-white"
                  >
                    <Settings className="h-3.5 w-3.5" />
                  </button>
                </div>

                {/* Preset switcher */}
                <div className="mt-3 flex rounded-lg border border-white/15 bg-[#0d0f1d] p-0.5 text-xs font-semibold">
                  {PRESETS.map((p) => (
                    <button
                      key={p.key}
                      type="button"
                      onClick={() => handlePreset(p)}
                      className={`flex-1 rounded-md py-1.5 transition ${
                        activePreset === p.key
                          ? "bg-gradient-to-b from-indigo-400 to-indigo-500 text-white"
                          : "text-[#cbd5e1] hover:text-white"
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>

                {/* Active status */}
                <div className="mt-3 flex items-center gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-500/12 px-3 py-2">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_10px_#22c55e]" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-emerald-200">Protection active</div>
                    <div className="font-mono-tight truncate text-[11px] text-[#cbd5e1]">
                      {scanResult?.model_version
                        ? `Connected · ${scanResult.model_version}${scanResult.is_starter_model ? " (starter)" : ""}`
                        : "Ready · Paste any URL to scan"}
                    </div>
                  </div>
                </div>

                {/* Verdict readout */}
                <div className="mt-3 flex-1 rounded-lg border border-white/10 bg-[#0f1222] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#94a3b8]">
                      Current Website
                    </span>
                    {scanResult && (
                      <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${verdictStyle.pill}`}>
                        {verdictStyle.label}
                      </span>
                    )}
                  </div>

                  <div className="mt-1.5 flex items-center justify-between gap-2">
                    <span className="font-mono-tight truncate text-[13px] font-semibold text-white" title={scanResult?.normalized_url || scanInput}>
                      {scanResult?.host || "—"}
                    </span>
                    <button
                      type="button"
                      onClick={() => void runScan(scanInput)}
                      disabled={scanLoading}
                      className="btn-dark inline-flex shrink-0 items-center gap-1.5 px-2.5 py-1 text-xs"
                    >
                      <RefreshCw className={`h-3 w-3 ${scanLoading ? "animate-spin" : ""}`} />
                      Scan Site
                    </button>
                  </div>

                  {scanError ? (
                    <div className="mt-3 rounded-lg border border-red-500/45 bg-red-500/15 px-3 py-2 text-xs text-red-200">
                      {scanError}
                    </div>
                  ) : scanResult ? (
                    <div className={`relative mt-3 overflow-hidden rounded-lg border p-3.5 ${scanLoading ? "scan-shimmer" : ""} ${verdictStyle.box}`}>
                      <div className="flex items-center justify-between gap-2 text-xs font-semibold">
                        <span className={`flex items-center gap-1.5 ${verdictStyle.text}`}>
                          <ShieldAlert className="h-3.5 w-3.5" />
                          {verdictStyle.label}
                        </span>
                        <span className="font-mono-tight tabular-nums text-white">
                          {scanResult.risk_score_100}/100 – {verdictStyle.tier}
                        </span>
                      </div>
                      <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-black/50">
                        <div
                          className={`h-full rounded-full transition-all duration-500 ${verdictStyle.bar}`}
                          style={{ width: `${Math.max(scanResult.risk_score_100, 4)}%` }}
                        />
                      </div>
                      <div className="font-mono-tight mt-2 text-[11px] text-[#cbd5e1]">
                        Source: Hybrid (ML {scanResult.ml_score_100}/100 · Rules {scanResult.rule_score_100}/100) · {scanResult.model_version}
                      </div>
                      <p className="mt-2 text-xs font-medium leading-snug text-white">{verdictStyle.message}</p>
                      {scanResult.is_simulated_domain && (
                        <div className="mt-1.5 inline-flex items-center gap-1 rounded-full border border-indigo-400/35 bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-200">
                          Reserved .invalid / simulation domain
                        </div>
                      )}
                      <button
                        type="button"
                        onClick={() => setPopupDetailsOpen((open) => !open)}
                        aria-expanded={popupDetailsOpen}
                        className="mt-2 inline-flex items-center gap-1 text-[11px] font-semibold text-indigo-300 hover:text-white"
                      >
                        {popupDetailsOpen ? "Hide details" : "Show details"}
                        <ChevronDown className={`h-3 w-3 transition-transform ${popupDetailsOpen ? "rotate-180" : ""}`} />
                      </button>
                      {popupDetailsOpen && (
                        <div className="mt-2 space-y-2 border-t border-white/10 pt-2">
                          <ul className="list-disc space-y-1 pl-4 text-xs leading-snug text-[#f1f5f9]">
                            {scanResult.reasons.map((reason, idx) => (
                              <li key={idx}>{reason}</li>
                            ))}
                          </ul>
                          {scanResult.security_indicators.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {scanResult.security_indicators.slice(0, 4).map((ind) => (
                                <span
                                  key={ind.id}
                                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeClass(ind.severity)}`}
                                >
                                  {ind.title}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="mt-3 rounded-lg border border-white/10 bg-white/[0.03] p-4 text-center text-xs text-[#cbd5e1]">
                      {scanLoading ? "Scanning URL…" : "No URL scanned yet. Enter a URL below or choose a sample."}
                    </div>
                  )}
                </div>

                {/* Manual Scanner */}
                <form onSubmit={handleManualSubmit} className="mt-3 rounded-lg border border-white/10 bg-[#0f1222] p-3">
                  <label htmlFor="manual-scan-url" className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-[#94a3b8]">
                    Manual URL Scanner
                  </label>
                  <div className="mt-1.5 flex gap-2">
                    <input
                      id="manual-scan-url"
                      name="url"
                      type="text"
                      placeholder="https://example.com/login"
                      value={scanInput}
                      onChange={(e) => setScanInput(e.target.value)}
                      className="font-mono-tight min-w-0 flex-1 rounded-md border border-white/20 bg-[#090a14] px-2.5 py-1.5 text-xs text-white placeholder:text-[#64748b] focus:border-[#818cf8]"
                    />
                    <button type="submit" disabled={scanLoading} className="btn-orange shrink-0 px-3 py-1.5 text-xs">
                      {scanLoading ? "…" : "Scan URL"}
                    </button>
                  </div>
                </form>
              </div>
            </Reveal>

            <Reveal delayMs={80} className="h-full">
              <div className="obsidian-card relative flex h-full flex-col justify-between overflow-hidden p-6 lg:p-7">
                <div>
                  <div className="eyebrow-pill">Installation Guide</div>
                  <h2 className="mt-3 text-2xl font-bold tracking-[-0.025em] text-white sm:text-3xl">
                    Get started in minutes
                  </h2>
                  <p className="mt-1.5 text-sm text-[#cbd5e1]">
                    Follow these simple steps to load LinkSentinel AI onto any Chromium browser.
                  </p>
                </div>

                <div className="mt-6 grid flex-1 items-center gap-6 md:grid-cols-[1.25fr_0.75fr]">
                  <div className="space-y-4">
                    {INSTALL_STEPS.map((step) => (
                      <div key={step.num} className="flex items-start gap-3.5">
                        <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-gradient-to-b from-indigo-400 to-indigo-600 text-xs font-bold text-white">
                          {step.num}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <h3 className="text-sm font-semibold text-white">{step.title}</h3>
                            {step.hasDownload && (
                              <a href={api.extensionDownloadUrl} className="btn-orange inline-flex items-center gap-1 px-2.5 py-1 text-xs">
                                <Download className="h-3 w-3" />
                                Download ZIP
                              </a>
                            )}
                          </div>
                          <p className="mt-0.5 text-[13px] leading-relaxed text-[#cbd5e1]">{step.desc}</p>
                          {step.copyText && (
                            <button
                              type="button"
                              onClick={() => void copyChromeUrl()}
                              className="font-mono-tight mt-1.5 inline-flex items-center gap-1.5 rounded-md border border-white/20 bg-[#090a14] px-2.5 py-1 text-xs text-white transition hover:border-indigo-400/60"
                            >
                              {step.copyText}
                              {copiedExt ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3 text-[#94a3b8]" />}
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="flex items-center justify-center md:justify-end">
                    <img
                      src="/images/install-laptop.jpg"
                      alt="Laptop showing Chromium browser extension icon with green checkmark"
                      className="artwork-blend animate-float-slow aspect-[4/3] w-full max-w-[300px] object-contain"
                    />
                  </div>
                </div>
              </div>
            </Reveal>
          </div>

          {/* 5. SECURITY INSIGHTS + VERDICT EXAMPLES — mirrored column widths matching Row 2 */}
          <div className="mt-6 grid items-stretch gap-6 lg:grid-cols-[1fr_400px]">
            <Reveal className="h-full">
              <div className="obsidian-card glow-top-center relative flex h-full flex-col justify-between overflow-hidden p-6 lg:p-7">
                <div className="grid items-center gap-4 sm:grid-cols-[1fr_auto]">
                  <div>
                    <div className="eyebrow-pill">Security Insights</div>
                    <h2 className="mt-3 text-2xl font-bold tracking-[-0.02em] text-white">
                      How LinkSentinel AI inspects every link
                    </h2>
                    <p className="mt-1.5 max-w-lg text-sm leading-relaxed text-[#cbd5e1]">
                      No suspicious page is ever visited or rendered to decide if it is safe. All classification runs on URL features, verified policies, and local catalogs.
                    </p>
                  </div>
                  <img
                    src="/images/security-chip.jpg"
                    alt="Glowing blueberry security chip"
                    className="artwork-blend hidden h-32 w-32 shrink-0 object-contain object-right sm:block"
                  />
                </div>

                <div className="mt-6 grid grid-cols-2 gap-3.5 sm:grid-cols-4">
                  {INSIGHTS.map(({ value, label, icon: Icon, tile }) => (
                    <div key={label} className="obsidian-card-hover flex h-full flex-col rounded-xl border border-white/10 bg-[#0f1222]/90 p-4">
                      <div className={`flex h-9 w-9 items-center justify-center rounded-lg border ${tile}`}>
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="font-mono-tight mt-3 text-2xl font-bold whitespace-nowrap text-white">{value}</div>
                      <div className="mt-0.5 text-xs leading-tight text-[#cbd5e1]">{label}</div>
                    </div>
                  ))}
                </div>
              </div>
            </Reveal>

            <Reveal delayMs={80} className="h-full">
              <div className="obsidian-card flex h-full flex-col justify-between p-6">
                <div>
                  <div className="eyebrow-pill">Verdict Examples</div>
                  <h2 className="mt-3 text-xl font-bold tracking-[-0.02em] text-white">
                    Clear, actionable verdicts
                  </h2>
                  <p className="mt-1 text-[13px] text-[#cbd5e1]">
                    Click any tier below to run it live in the scanner above.
                  </p>
                </div>

                <div className="mt-5 flex flex-col gap-2.5">
                  <button
                    type="button"
                    onClick={() => handlePreset(PRESETS[0], true)}
                    className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/45 bg-emerald-950/40 px-4 py-3 text-left transition hover:-translate-y-0.5 hover:border-emerald-400"
                  >
                    <div className="flex items-center gap-2 text-[13px] font-bold text-emerald-300">
                      <CheckCircle2 className="h-4 w-4 shrink-0" /> Safe
                    </div>
                    <div className="font-mono-tight text-xs whitespace-nowrap text-[#e2e8f0]">0–29 · Safe</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePreset(PRESETS[1], true)}
                    className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/45 bg-amber-950/40 px-4 py-3 text-left transition hover:-translate-y-0.5 hover:border-amber-400"
                  >
                    <div className="flex items-center gap-2 text-[13px] font-bold text-amber-300">
                      <AlertTriangle className="h-4 w-4 shrink-0" /> Suspicious
                    </div>
                    <div className="font-mono-tight text-xs whitespace-nowrap text-[#e2e8f0]">30–69 · Caution</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePreset(PRESETS[2], true)}
                    className="flex items-center justify-between gap-3 rounded-xl border border-red-500/45 bg-red-950/40 px-4 py-3 text-left transition hover:-translate-y-0.5 hover:border-red-400"
                  >
                    <div className="flex items-center gap-2 text-[13px] font-bold text-red-300">
                      <ShieldX className="h-4 w-4 shrink-0" /> Phishing
                    </div>
                    <div className="font-mono-tight text-xs whitespace-nowrap text-[#e2e8f0]">70–100 · Avoid link</div>
                  </button>
                </div>
              </div>
            </Reveal>
          </div>
        </div>
      </section>

      {/* 6. PRIVACY & FAQ */}
      <section id="privacy" className="scroll-mt-20 border-b border-white/[0.07]">
        <div className="mx-auto grid w-full max-w-[1440px] items-start gap-8 px-5 py-14 sm:px-8 lg:grid-cols-[0.95fr_1.05fr] lg:gap-12 lg:px-10">
          <Reveal>
            <div>
              <div className="eyebrow-pill">
                <Lock className="h-3.5 w-3.5" /> Privacy Policy &amp; Security
              </div>
              <h2 className="mt-3 text-3xl font-bold tracking-[-0.025em] text-white">
                Minimal data. Transparent processing.
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-[#cbd5e1]">
                No browsing history exports, cookies, or page contents are collected. Extension keys are HMAC-SHA256 hashed, and the optional Playwright sandbox stays off by default.
              </p>
              <div className="obsidian-card font-mono-tight mt-5 space-y-1.5 overflow-hidden p-4 text-xs leading-relaxed text-[#cbd5e1]">
                <div><span className="text-[#94a3b8]">Version:</span> <span className="text-white">v{meta?.version || "0.1.0"} (Manifest V3)</span></div>
                <div><span className="text-[#94a3b8]">Archive:</span> <span className="text-white">{meta?.filename || "linksentinel-ai-extension.zip"}{meta?.size_kb ? ` (${meta.size_kb} KB)` : ""}</span></div>
                <div className="break-all"><span className="text-[#94a3b8]">SHA-256:</span> <span className="text-[#e2e8f0]">{meta?.sha256 || "Build extension/dist to generate"}</span></div>
              </div>
            </div>
          </Reveal>

          <Reveal delayMs={80}>
            <div id="faq" className="scroll-mt-20 space-y-2.5">
              {FAQS.map((item, idx) => {
                const open = openFaq === idx;
                return (
                  <div key={item.q} className="obsidian-card overflow-hidden">
                    <button
                      type="button"
                      onClick={() => setOpenFaq(open ? -1 : idx)}
                      className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left text-sm font-medium text-white transition hover:bg-white/[0.02]"
                    >
                      <span>{item.q}</span>
                      <ChevronDown className={`h-4 w-4 shrink-0 transition-transform duration-200 ${open ? "rotate-180 text-indigo-300" : "text-[#94a3b8]"}`} />
                    </button>
                    <div
                      className={`grid transition-[grid-template-rows] duration-250 ease-out ${
                        open ? "grid-rows-[1fr]" : "grid-rows-[0fr]"
                      }`}
                    >
                      <div className="overflow-hidden">
                        <div className="border-t border-white/[0.08] px-5 py-3.5 text-[13px] leading-relaxed text-[#cbd5e1]">
                          {item.a}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </Reveal>
        </div>
      </section>

      {/* 7. 3-COLUMN FOOTER */}
      <footer className="bg-[#090a14]">
        <div className="mx-auto grid w-full max-w-[1440px] gap-8 px-5 py-12 sm:grid-cols-[1.5fr_auto_auto] sm:gap-16 sm:px-8 lg:gap-24 lg:px-10">
          <div>
            <BrandMark size={28} />
            <p className="mt-2.5 text-[13px] text-[#cbd5e1]">Browse with confidence.</p>
            <div className="mt-3.5 flex items-center gap-3.5 text-[#94a3b8]">
              <a href="#home" aria-label="Home" className="hover:text-white"><Link2 className="h-4 w-4" /></a>
              <a href="#privacy" aria-label="Security" className="hover:text-white"><ShieldCheck className="h-4 w-4" /></a>
              <a href="#faq" aria-label="FAQ" className="hover:text-white"><MessageSquareWarning className="h-4 w-4" /></a>
              <button type="button" onClick={onOpenAdmin} aria-label="Admin Console" className="hover:text-indigo-300"><Mail className="h-4 w-4" /></button>
            </div>
          </div>

          <div>
            <div className="text-[13px] font-semibold text-white">Quick Links</div>
            <ul className="mt-2.5 space-y-1.5 text-[13px] text-[#cbd5e1]">
              <li><a href="#home" className="hover:text-white">Home</a></li>
              <li><a href="#features" className="hover:text-white">Features</a></li>
              <li><a href="#install" className="hover:text-white">Installation Guide</a></li>
              <li><a href="#privacy" className="hover:text-white">Privacy Policy</a></li>
            </ul>
          </div>

          <div>
            <div className="text-[13px] font-semibold text-white">Support</div>
            <ul className="mt-2.5 space-y-1.5 text-[13px] text-[#cbd5e1]">
              <li><a href="#faq" className="hover:text-white">FAQ</a></li>
              <li><button type="button" onClick={onOpenAdmin} className="hover:text-indigo-300">Admin Console</button></li>
              <li><a href={api.extensionDownloadUrl} className="hover:text-white">Download Extension ZIP</a></li>
            </ul>
          </div>
        </div>
        <div className="border-t border-white/[0.08]">
          <div className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center justify-between gap-2 px-5 py-4 text-xs text-[#94a3b8] sm:px-8 lg:px-10">
            <span>© 2027 LinkSentinel AI · Self-Hosted Edition</span>
            <span className="font-mono-tight inline-flex items-center gap-1.5 text-[#cbd5e1]">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              v{meta?.version || "0.1.0"}
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
