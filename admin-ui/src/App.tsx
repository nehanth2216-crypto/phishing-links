import { useCallback, useEffect, useState } from "react";
import { api, setCsrfToken } from "./api";
import { Layout, type NavTab } from "./components/Layout";
import { ApiKeysPage } from "./pages/ApiKeysPage";
import { LandingPage } from "./pages/LandingPage";
import { LoginPage } from "./pages/LoginPage";
import { ModelsPage } from "./pages/ModelsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ReportsPage } from "./pages/ReportsPage";
import { RulesPage } from "./pages/RulesPage";
import { VerdictsPage } from "./pages/VerdictsPage";
import type { AdminUser, AuthMeResponse, OverviewResponse, VerdictKind } from "./types";

function isAdminPath(): boolean {
  return window.location.pathname.startsWith("/admin");
}

function AdminConsole({ onGoHome }: { onGoHome: () => void }) {
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [user, setUser] = useState<AdminUser | null>(null);
  const [autoLogin, setAutoLogin] = useState(false);
  const [tab, setTab] = useState<NavTab>("overview");
  const [verdictPreset, setVerdictPreset] = useState<"" | VerdictKind>("");

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [rulesVersion, setRulesVersion] = useState(0);

  const loadOverview = useCallback(async () => {
    setOverviewLoading(true);
    setOverviewError(null);
    try {
      const data = await api.overview();
      setOverview(data);
    } catch (err) {
      setOverviewError(err instanceof Error ? err.message : "Failed to load overview.");
    } finally {
      setOverviewLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    api
      .me()
      .then((auth) => {
        if (!active) return;
        setCsrfToken(auth.csrf_token);
        setUser(auth.user);
        setAutoLogin(Boolean(auth.auto_login));
      })
      .catch(() => {
        if (!active) return;
        setCsrfToken(null);
        setUser(null);
        setAutoLogin(false);
      })
      .finally(() => {
        if (active) setCheckingAuth(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (user) {
      void loadOverview();
    }
  }, [user, loadOverview]);

  function handleAuthenticated(auth: AuthMeResponse) {
    setUser(auth.user);
    setAutoLogin(Boolean(auth.auto_login));
    setTab("overview");
  }

  async function handleLogout() {
    try {
      await api.logout();
    } catch {
      // Clear client state even if session already expired.
    } finally {
      setCsrfToken(null);
      setUser(null);
      setAutoLogin(false);
      setOverview(null);
    }
  }

  if (checkingAuth) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0c0e1a] text-xs text-neutral-400">
        Opening LinkSentinel AI Console…
      </div>
    );
  }

  if (!user) {
    return <LoginPage onAuthenticated={handleAuthenticated} onGoHome={onGoHome} />;
  }

  return (
    <Layout
      activeTab={tab}
      onSelectTab={setTab}
      user={user}
      autoLogin={autoLogin}
      openFpCount={overview?.counts.open_fp_reports ?? 0}
      isStarterModel={overview?.active_model?.is_starter ?? false}
      sandboxStatus={overview?.sandbox.status ?? "disabled"}
      refreshing={overviewLoading}
      onRefresh={() => {
        void loadOverview();
        setRulesVersion((v) => v + 1);
      }}
      onLogout={() => void handleLogout()}
      onGoHome={onGoHome}
    >
      {tab === "overview" && (
        <OverviewPage
          data={overview}
          loading={overviewLoading}
          error={overviewError}
          onNavigate={setTab}
          onFilterVerdicts={setVerdictPreset}
        />
      )}
      {tab === "verdicts" && (
        <VerdictsPage
          initialVerdictFilter={verdictPreset}
          onRulesChanged={() => {
            setRulesVersion((v) => v + 1);
            void loadOverview();
          }}
        />
      )}
      {tab === "rules" && <RulesPage refreshToken={rulesVersion} />}
      {tab === "reports" && (
        <ReportsPage
          onChanged={() => {
            setRulesVersion((v) => v + 1);
            void loadOverview();
          }}
        />
      )}
      {tab === "models" && <ModelsPage onModelChanged={() => void loadOverview()} />}
      {tab === "keys" && <ApiKeysPage />}
    </Layout>
  );
}

export function App() {
  const [adminMode, setAdminMode] = useState<boolean>(isAdminPath);

  useEffect(() => {
    const onPop = () => setAdminMode(isAdminPath());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  function navigate(path: string) {
    if (window.location.pathname !== path) {
      window.history.pushState({}, "", path);
    }
    setAdminMode(path.startsWith("/admin"));
    window.scrollTo({ top: 0 });
  }

  if (adminMode) {
    return <AdminConsole onGoHome={() => navigate("/")} />;
  }
  return <LandingPage onOpenAdmin={() => navigate("/admin")} />;
}

export default App;
