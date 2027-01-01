import {
  Activity,
  ArrowLeft,
  Cpu,
  Flag,
  History,
  KeyRound,
  LogOut,
  Menu,
  RefreshCw,
  Shield,
  X,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import type { AdminUser } from "../types";
import { BrandMark } from "./BrandMark";
import { SandboxPill, StarterBadge } from "./StatusBadge";

export type NavTab = "overview" | "verdicts" | "rules" | "reports" | "models" | "keys";

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  user: AdminUser;
  autoLogin: boolean;
  openFpCount: number;
  isStarterModel: boolean;
  sandboxStatus: string;
  refreshing?: boolean;
  onRefresh: () => void;
  onLogout: () => void;
  onGoHome: () => void;
  children: ReactNode;
}

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof Activity }> = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "verdicts", label: "Verdict History", icon: History },
  { id: "rules", label: "Allow & Block Lists", icon: Shield },
  { id: "reports", label: "False-Positive Queue", icon: Flag },
  { id: "models", label: "Models & Metrics", icon: Cpu },
  { id: "keys", label: "Settings / API Keys", icon: KeyRound },
];

export function Layout({
  activeTab,
  onSelectTab,
  user,
  autoLogin,
  openFpCount,
  isStarterModel,
  sandboxStatus,
  refreshing = false,
  onRefresh,
  onLogout,
  onGoHome,
  children,
}: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const currentMeta = NAV_ITEMS.find((n) => n.id === activeTab) || NAV_ITEMS[0];

  const navContent = (
    <div className="flex h-full flex-col border-r border-white/[0.07] bg-[#090a14] text-[#f4f4f6]">
      <div className="flex h-16 items-center justify-between border-b border-[#232740] px-5">
        <button type="button" onClick={onGoHome} className="text-left" title="Back to public landing page">
          <BrandMark size={28} />
        </button>
      </div>

      <div className="px-4 pt-5 pb-2 text-[11px] font-semibold uppercase tracking-[0.1em] text-[#94a3b8]">
        Admin Console
      </div>
      <nav className="flex-1 space-y-1 px-3">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const selected = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => {
                onSelectTab(id);
                setMobileOpen(false);
              }}
              className={`relative flex w-full items-center justify-between rounded-md px-3 py-2 text-[13px] font-medium transition ${
                selected
                  ? "bg-[#1b1f36] text-white border border-[#373d61]"
                  : "border border-transparent text-[#cbd5e1] hover:bg-[#141728] hover:text-white"
              }`}
            >
              {selected && (
                <span className="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-r bg-[#6366f1]" />
              )}
              <span className="flex items-center gap-2.5 pl-1">
                <Icon className={`h-4 w-4 shrink-0 ${selected ? "text-[#6366f1]" : "text-neutral-500"}`} />
                {label}
              </span>
              {id === "reports" && openFpCount > 0 && (
                <span className="font-mono-tight rounded-full bg-[#6366f1] px-1.5 py-0.5 text-[10px] font-bold text-white">
                  {openFpCount}
                </span>
              )}
              {id === "models" && isStarterModel && (
                <span className="h-2 w-2 rounded-full bg-[#f59e0b]" title="Starter model active" />
              )}
            </button>
          );
        })}
      </nav>

      <div className="space-y-2.5 border-t border-[#232740] p-4">
        <button
          type="button"
          onClick={onGoHome}
          className="btn-dark flex w-full items-center justify-center gap-1.5 py-1.5 text-xs text-neutral-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Public Scanner Page
        </button>

        {autoLogin && (
          <div className="rounded-md border border-[#16a34a]/40 bg-[#16a34a]/10 px-2.5 py-1.5 text-center text-[11px] font-medium text-[#86efac]">
            Direct-open local session
          </div>
        )}

        <div className="flex items-center justify-between gap-2 pt-1">
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-[#eef2ff]">{user.username}</div>
            <div className="text-[10px] text-neutral-500">IT Administrator</div>
          </div>
          {!autoLogin && (
            <button
              type="button"
              onClick={onLogout}
              className="btn-dark inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px]"
              title="Sign out"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#090a14] text-[#f4f4f6]">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 lg:block">{navContent}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="w-60 shadow-2xl">{navContent}</div>
          <button
            type="button"
            className="flex-1 bg-black/70"
            aria-label="Close navigation"
            onClick={() => setMobileOpen(false)}
          >
            <X className="m-4 h-6 w-6 text-white" />
          </button>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-white/[0.07] bg-[#090a14]/90 px-4 backdrop-blur-md sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-neutral-400 hover:bg-[#1b1f36] hover:text-white lg:hidden"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-sm font-semibold text-[#eef2ff]">{currentMeta.label}</span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {isStarterModel && <span className="hidden sm:inline-flex"><StarterBadge /></span>}
            <span className="hidden md:inline-flex"><SandboxPill status={sandboxStatus} /></span>
            <button
              type="button"
              onClick={onRefresh}
              className="btn-dark inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
              aria-label="Refresh dashboard data"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-[#6366f1]" : "text-neutral-400"}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
          </div>
        </header>

        <main className="animate-fade-in mx-auto w-full max-w-[1800px] flex-1 px-5 py-6 sm:px-8 lg:px-10">
          {children}
        </main>
      </div>
    </div>
  );
}
