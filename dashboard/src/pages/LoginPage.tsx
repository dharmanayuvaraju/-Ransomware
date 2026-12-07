import React, { useState } from "react";
import { Shield } from "lucide-react";
import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function LoginPage() {
  const { login, signup } = useAuth();
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email.trim(), password);
      } else {
        await signup({
          email: email.trim(),
          full_name: fullName.trim(),
          password,
          organization_name: orgName.trim(),
        });
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = (demoEmail: string) => {
    setMode("login");
    setEmail(demoEmail);
    setPassword("SentinelDemo!2026");
    setError("");
  };

  return (
    <main
      style={{
        minBlockSize: "100dvh",
        display: "grid",
        placeItems: "center",
        padding: "1.5rem",
        background:
          "radial-gradient(circle at 20% 20%, rgba(56,189,248,0.12), transparent 45%), var(--bg-canvas)",
      }}
    >
      <div className="card" style={{ inlineSize: "100%", maxInlineSize: "430px", padding: "1.75rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", marginBlockEnd: "1.25rem" }}>
          <div className="brand-icon">
            <Shield size={20} aria-hidden="true" />
          </div>
          <div>
            <h1 style={{ fontSize: "1.2rem", fontWeight: 700 }}>Sentinel SOC</h1>
            <p style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
              Ransomware Early-Warning Platform
            </p>
          </div>
        </div>

        <div
          role="tablist"
          aria-label="Authentication mode"
          style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.4rem", marginBlockEnd: "1.1rem" }}
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === "login"}
            className={`btn ${mode === "login" ? "btn-primary" : ""}`}
            onClick={() => {
              setMode("login");
              setError("");
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "signup"}
            className={`btn ${mode === "signup" ? "btn-primary" : ""}`}
            onClick={() => {
              setMode("signup");
              setError("");
            }}
          >
            Create Tenant
          </button>
        </div>

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
          {mode === "signup" && (
            <>
              <div className="field-group">
                <label htmlFor="auth-fullname" className="field-label">
                  Full Name
                </label>
                <input
                  id="auth-fullname"
                  className="input"
                  required
                  minLength={2}
                  autoComplete="name"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                />
              </div>
              <div className="field-group">
                <label htmlFor="auth-orgname" className="field-label">
                  Organization Name
                </label>
                <input
                  id="auth-orgname"
                  className="input"
                  required
                  minLength={2}
                  autoComplete="organization"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                />
              </div>
            </>
          )}

          <div className="field-group">
            <label htmlFor="auth-email" className="field-label">
              Work Email
            </label>
            <input
              id="auth-email"
              type="email"
              className="input"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label htmlFor="auth-password" className="field-label">
              Password
            </label>
            <input
              id="auth-password"
              type="password"
              className="input"
              required
              minLength={8}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>

          {error && (
            <div
              role="alert"
              style={{
                padding: "0.6rem 0.75rem",
                borderRadius: "7px",
                background: "var(--status-critical-bg)",
                color: "#fca5a5",
                fontSize: "0.82rem",
              }}
            >
              {error}
            </div>
          )}

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Authenticating..." : mode === "login" ? "Sign In to SOC" : "Provision Organization"}
          </button>
        </form>

        <div
          style={{
            marginBlockStart: "1.25rem",
            paddingBlockStart: "1rem",
            borderBlockStart: "1px solid var(--border-subtle)",
          }}
        >
          <div className="field-label" style={{ marginBlockEnd: "0.45rem" }}>
            Seeded Demo Accounts
          </div>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <button type="button" className="btn" onClick={() => fillDemo("owner@acme.sec")}>
              Fill Owner Demo
            </button>
            <button type="button" className="btn" onClick={() => fillDemo("analyst@acme.sec")}>
              Fill Analyst (Read-only)
            </button>
          </div>
        </div>
      </div>
    </main>
  );
}
