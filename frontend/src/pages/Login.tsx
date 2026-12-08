import { useState, type FormEvent } from "react";
import { Navigate } from "react-router";
import { useAuth } from "../auth/AuthContext";
import { Button, ErrorBox, Field, Notice, inputClass } from "../components/ui";
import { api, describeError } from "../services/api";

export default function Login() {
  const { user, login } = useAuth();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [form, setForm] = useState({ username: "", email: "", password: "" });
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to="/" replace />;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "register") {
        await api.post("/auth/register", form);
        setInfo("Account created with the viewer role. You can log in now.");
        setMode("login");
      } else {
        await login(form.username, form.password);
      }
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6 text-slate-100">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div>
          <h1 className="text-xl font-semibold">Trust-Aware Multi-Agent Cyber Defense</h1>
          <p className="text-sm text-slate-400">{mode === "login" ? "Log in" : "Create a viewer account"}</p>
        </div>
        {info && <Notice>{info}</Notice>}
        <ErrorBox message={error} />
        <Field label="Username">
          <input className={inputClass} value={form.username} autoComplete="username" required
                 onChange={(e) => setForm({ ...form, username: e.target.value })} />
        </Field>
        {mode === "register" && (
          <Field label="Email">
            <input className={inputClass} type="email" value={form.email} required
                   onChange={(e) => setForm({ ...form, email: e.target.value })} />
          </Field>
        )}
        <Field label="Password">
          <input className={inputClass} type="password" value={form.password} required
                 autoComplete={mode === "login" ? "current-password" : "new-password"}
                 onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </Field>
        {mode === "register" && <p className="text-xs text-slate-500">At least 12 characters, not containing the username.</p>}
        <Button type="submit" disabled={busy}>{mode === "login" ? "Log in" : "Register"}</Button>
        <button type="button" className="block text-sm text-sky-300 hover:underline"
                onClick={() => { setMode(mode === "login" ? "register" : "login"); setError(null); }}>
          {mode === "login" ? "No account? Register (viewer role)" : "Have an account? Log in"}
        </button>
      </form>
    </div>
  );
}
