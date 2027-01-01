import { ArrowLeft } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api, ApiClientError, setCsrfToken } from "../api";
import { BrandMark } from "../components/BrandMark";
import type { AuthMeResponse } from "../types";

export function LoginPage({
  onAuthenticated,
  onGoHome,
}: {
  onAuthenticated: (auth: AuthMeResponse) => void;
  onGoHome: () => void;
}) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const auth = await api.login(username.trim(), password);
      setCsrfToken(auth.csrf_token);
      onAuthenticated(auth);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to reach the server.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0c0e1a] px-4 text-[#eef2ff]">
      <div className="surface-card w-full max-w-sm p-7">
        <div className="mb-6">
          <BrandMark size={30} />
          <p className="mt-2 text-xs text-neutral-400">Admin Console sign-in (Argon2id + revocable sessions).</p>
        </div>

        {error && (
          <div className="mb-4 rounded-md border border-[#dc2626]/45 bg-[#dc2626]/12 px-3 py-2 text-xs text-[#fca5a5]">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="login-username" className="block text-xs font-medium text-neutral-300">Username</label>
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff] outline-none focus:border-[#6366f1]"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-neutral-300">Password</label>
            <input
              id="login-password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[#373d61] bg-[#0c0e1a] px-3 py-2 text-sm text-[#eef2ff] outline-none focus:border-[#6366f1]"
            />
          </div>

          <button type="submit" disabled={busy} className="btn-orange w-full py-2 text-sm">
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>

        <button
          type="button"
          onClick={onGoHome}
          className="mt-5 inline-flex w-full items-center justify-center gap-1.5 text-xs text-neutral-400 transition hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Public Scanner (no sign-in)
        </button>
      </div>
    </div>
  );
}
