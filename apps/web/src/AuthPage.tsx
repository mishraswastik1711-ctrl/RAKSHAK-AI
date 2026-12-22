import { useState, type FormEvent } from "react";
import "./AuthPage.css";

interface AuthPageProps {
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (email: string, password: string) => Promise<void>;
}

export default function AuthPage({
  onLogin,
  onRegister,
}: AuthPageProps) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");

    if (mode === "register" && password.length < 12) {
      setError("Your password must contain at least 12 characters.");
      return;
    }

    setLoading(true);

    try {
      if (mode === "login") {
        await onLogin(email.trim(), password);
      } else {
        await onRegister(email.trim(), password);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Authentication failed."
      );
    } finally {
      setLoading(false);
    }
  }

  function switchMode() {
    setMode(previous => previous === "login" ? "register" : "login");
    setError("");
    setPassword("");
  }

  return (
    <main className="auth-page">
      <div className="auth-background-glow" />

      <section className="auth-card">
        <div className="auth-brand">
          <div className="auth-brand-icon">✦</div>

          <div>
            <h1>
              RAKSHAK<span>-AI</span>
            </h1>
            <p>DIGITAL SAFETY ECOSYSTEM</p>
          </div>
        </div>

        <div className="auth-heading">
          <div className="auth-eyebrow">
            <span />
            SECURE ACCESS
          </div>

          <h2>
            {mode === "login"
              ? "Welcome back."
              : "Create your account."}
          </h2>

          <p>
            {mode === "login"
              ? "Sign in to access your digital safety workspace."
              : "Register to start using the RAKSHAK-AI platform."}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="auth-form">
          <label htmlFor="auth-email">Email address</label>

          <input
            id="auth-email"
            type="email"
            autoComplete="email"
            placeholder="you@example.com"
            value={email}
            onChange={event => setEmail(event.target.value)}
            maxLength={254}
            required
          />

          <label htmlFor="auth-password">Password</label>

          <input
            id="auth-password"
            type="password"
            autoComplete={
              mode === "login" ? "current-password" : "new-password"
            }
            placeholder={
              mode === "register"
                ? "At least 12 characters"
                : "Enter your password"
            }
            value={password}
            onChange={event => setPassword(event.target.value)}
            minLength={mode === "register" ? 12 : 1}
            maxLength={128}
            required
          />

          {mode === "register" && (
            <p className="auth-password-hint">
              Use at least 12 characters. Avoid reusing passwords from
              other accounts.
            </p>
          )}

          {error && (
            <div className="auth-error" role="alert">
              {error}
            </div>
          )}

          <button
            type="submit"
            className="auth-submit"
            disabled={loading}
          >
            {loading
              ? "Please wait..."
              : mode === "login"
                ? "Sign in"
                : "Create account"}

            {!loading && <span>→</span>}
          </button>
        </form>

        <div className="auth-switch">
          {mode === "login"
            ? "Don't have an account?"
            : "Already have an account?"}

          <button type="button" onClick={switchMode}>
            {mode === "login" ? "Register" : "Sign in"}
          </button>
        </div>

        <div className="auth-security">
          <span>◆</span>
          Protected access · Password hashing · JWT authentication
        </div>
      </section>

      <footer className="auth-footer">
        ONE GUARDIAN. EVERY DIGITAL THREAT.
      </footer>
    </main>
  );
}