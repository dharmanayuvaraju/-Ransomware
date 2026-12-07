import React, { useState } from "react";
import { Activity, Cpu, Lock, ShieldCheck } from "lucide-react";
import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { BrandMark, Button } from "../ui";

const DEMO_ACCOUNTS = [
  { label: "Owner (Acme)", email: "owner@acme.sec", password: "SentinelDemo!2026" },
  { label: "Admin (Acme)", email: "admin@acme.sec", password: "SentinelDemo!2026" },
  { label: "Analyst (Read-only)", email: "analyst@acme.sec", password: "SentinelDemo!2026" },
];

export function LoginPage() {
  const { login, signup } = useAuth();
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("owner@acme.sec");
  const [password, setPassword] = useState("SentinelDemo!2026");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email, password);
      } else {
        await signup({ email, password, full_name: fullName, organization_name: orgName });
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="snl-login-shell">
      <section className="snl-login-left" aria-label="Platform capabilities">
        <div className="snl-row">
          <BrandMark />
          <div className="snl-brand-text">
            <span className="snl-brand-title">Sentinel</span>
            <span className="snl-brand-sub">Early-Warning Platform</span>
          </div>
        </div>

        <div>
          <h1 className="snl-login-headline">
            Detect encryption bursts before files are lost.
          </h1>
          <p className="snl-login-copy">
            Two-layer behavioural telemetry correlates Shannon entropy spikes, rapid renames,
            and ransom-note drops across your endpoints in sub-second windows.
          </p>
          <ul className="snl-login-bullets">
            <li className="snl-login-bullet">
              <Activity size={16} strokeWidth={1.5} className="snl-faint" />
              <span>5-second sliding behavioural windows with real-time WebSocket streaming</span>
            </li>
            <li className="snl-login-bullet">
              <Cpu size={16} strokeWidth={1.5} className="snl-faint" />
              <span>Heuristic thresholds paired with an edge-deployed Random Forest classifier</span>
            </li>
            <li className="snl-login-bullet">
              <Lock size={16} strokeWidth={1.5} className="snl-faint" />
              <span>Automated read-only folder containment, clean backups, and PID termination</span>
            </li>
          </ul>
        </div>

        <div className="snl-row-between snl-text-xs snl-faint">
          <span>Sentinel SOC Console · Multi-tenant RBAC</span>
          <span className="mono">Model v1.0.0</span>
        </div>
      </section>

      <main className="snl-login-right">
        <div className="snl-login-card">
          <div className="snl-stack-xs">
            <h2 className="snl-page-title">
              {mode === "login" ? "Sign in to Sentinel" : "Create organization"}
            </h2>
            <p className="snl-page-subtitle">
              {mode === "login"
                ? "Enter operator credentials to access your fleet."
                : "Provision a new isolated workspace and owner account."}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="snl-stack-md">
            {mode === "signup" && (
              <>
                <div className="snl-field">
                  <label htmlFor="full-name" className="snl-label">
                    Full name
                  </label>
                  <input
                    id="full-name"
                    className="snl-input"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Elena Vance"
                  />
                </div>
                <div className="snl-field">
                  <label htmlFor="org-name" className="snl-label">
                    Organization
                  </label>
                  <input
                    id="org-name"
                    className="snl-input"
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="Acme Security Corp"
                  />
                </div>
              </>
            )}

            <div className="snl-field">
              <label htmlFor="email" className="snl-label">
                Work email
              </label>
              <input
                id="email"
                type="email"
                className="snl-input"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@company.io"
              />
            </div>

            <div className="snl-field">
              <label htmlFor="password" className="snl-label">
                Password
              </label>
              <input
                id="password"
                type="password"
                className="snl-input"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>

            {error && (
              <div className="snl-error-box" role="alert">
                {error}
              </div>
            )}

            <Button type="submit" variant="primary" size="lg" loading={submitting}>
              <ShieldCheck size={15} strokeWidth={1.75} />
              <span>{mode === "login" ? "Sign In" : "Create Workspace"}</span>
            </Button>
          </form>

          {mode === "login" && (
            <details className="snl-details">
              <summary>
                <span>Demo environment credentials</span>
                <span className="snl-faint">Acme Corp</span>
              </summary>
              <div className="snl-stack-xs">
                {DEMO_ACCOUNTS.map((acct) => (
                  <button
                    key={acct.email}
                    type="button"
                    className="snl-demo-btn"
                    onClick={() => {
                      setEmail(acct.email);
                      setPassword(acct.password);
                      setError(null);
                    }}
                  >
                    <span>{acct.label}</span>
                    <span className="mono snl-muted">{acct.email}</span>
                  </button>
                ))}
              </div>
            </details>
          )}

          <div className="snl-row-between snl-text-xs snl-muted">
            <span>{mode === "login" ? "New deployment?" : "Already provisioned?"}</span>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setMode(mode === "login" ? "signup" : "login");
                setError(null);
              }}
            >
              {mode === "login" ? "Create organization" : "Back to sign in"}
            </Button>
          </div>
        </div>
      </main>
    </div>
  );
}
