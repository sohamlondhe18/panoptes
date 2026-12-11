import { useState } from "react";
import type { FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Shield } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";

export function LoginPage() {
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const result = await panoptesApi.login(username.trim(), password);
      localStorage.setItem("panoptes_token", result.access_token);
      localStorage.setItem("panoptes_user", JSON.stringify(result.user));
      window.dispatchEvent(new Event("panoptes-auth-changed"));
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to sign in.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-soc-bg px-4 text-soc-text">
      <form onSubmit={submit} className="w-full max-w-sm space-y-5 rounded-xl border border-soc-border bg-soc-card p-7 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/15 text-soc-primary">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-wider">PANOPTES</h1>
            <p className="text-xs text-soc-muted">Sign in to the SOC console</p>
          </div>
        </div>
        <label className="block space-y-1.5 text-xs text-soc-muted">
          Username
          <Input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
        </label>
        <label className="block space-y-1.5 text-xs text-soc-muted">
          Password
          <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && <div role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-300">{error}</div>}
        <Button type="submit" className="w-full" disabled={busy}>{busy ? "Signing in…" : "Sign In"}</Button>
      </form>
    </main>
  );
}
