import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "../api/client";
import type { OrganizationSummary, RoleType, UserProfile } from "../api/types";

interface AuthContextValue {
  token: string | null;
  user: UserProfile | null;
  activeOrg: OrganizationSummary | null;
  loading: boolean;
  canWrite: boolean;
  isOwner: boolean;
  login: (email: string, password: string) => Promise<void>;
  signup: (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name: string;
  }) => Promise<void>;
  logout: () => void;
  switchOrg: (orgId: string) => void;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const TOKEN_KEY = "sentinel_jwt";
const ORG_KEY = "sentinel_org_id";

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [user, setUser] = useState<UserProfile | null>(null);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(() => localStorage.getItem(ORG_KEY));
  const [loading, setLoading] = useState<boolean>(Boolean(localStorage.getItem(TOKEN_KEY)));

  const applyProfile = useCallback((profile: UserProfile, preferredOrgId?: string | null) => {
    setUser(profile);
    const orgs = profile.organizations;
    if (orgs.length === 0) {
      setActiveOrgId(null);
      localStorage.removeItem(ORG_KEY);
      return;
    }
    const candidate = preferredOrgId || localStorage.getItem(ORG_KEY);
    const match = orgs.find((o) => o.id === candidate) || orgs[0];
    setActiveOrgId(match.id);
    localStorage.setItem(ORG_KEY, match.id);
  }, []);

  const refreshUser = useCallback(async () => {
    if (!token) {
      setLoading(false);
      return;
    }
    try {
      const profile = await api.me(token);
      applyProfile(profile, activeOrgId);
    } catch {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(ORG_KEY);
      setToken(null);
      setUser(null);
      setActiveOrgId(null);
    } finally {
      setLoading(false);
    }
  }, [token, activeOrgId, applyProfile]);

  useEffect(() => {
    void refreshUser();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const login = async (email: string, password: string) => {
    const res = await api.login(email, password);
    localStorage.setItem(TOKEN_KEY, res.access_token);
    setToken(res.access_token);
    applyProfile(res.user);
  };

  const signup = async (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name: string;
  }) => {
    const res = await api.signup(payload);
    localStorage.setItem(TOKEN_KEY, res.access_token);
    setToken(res.access_token);
    applyProfile(res.user);
  };

  const logout = () => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(ORG_KEY);
    setToken(null);
    setUser(null);
    setActiveOrgId(null);
  };

  const switchOrg = (orgId: string) => {
    setActiveOrgId(orgId);
    localStorage.setItem(ORG_KEY, orgId);
  };

  const activeOrg = user?.organizations.find((o) => o.id === activeOrgId) || user?.organizations[0] || null;
  const role: RoleType | undefined = activeOrg?.role;
  const canWrite = role === "owner" || role === "admin";
  const isOwner = role === "owner";

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        activeOrg,
        loading,
        canWrite,
        isOwner,
        login,
        signup,
        logout,
        switchOrg,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
