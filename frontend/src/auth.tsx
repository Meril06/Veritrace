import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { AuthUser, UNAUTH_EVENT, api } from "./api";

type Ctx = { user: AuthUser | null; authEnabled: boolean; loading: boolean; refresh: () => Promise<void>; logout: () => Promise<void> };
const AuthCtx = createContext<Ctx>({ user: null, authEnabled: true, loading: true, refresh: async () => {}, logout: async () => {} });
export const useAuth = () => useContext(AuthCtx);

const RANK = { client: 0, viewer: 1, analyst: 2, approver: 3, admin: 4 } as const;
export const can = (user: AuthUser | null, role: keyof typeof RANK) => !!user && RANK[user.role] >= RANK[role];

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authEnabled, setAuthEnabled] = useState(true);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const r = await api.me();
      setUser(r.user);
      setAuthEnabled(r.auth_enabled);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  useEffect(() => {
    const h = () => setUser(null);
    window.addEventListener(UNAUTH_EVENT, h);
    return () => window.removeEventListener(UNAUTH_EVENT, h);
  }, []);
  const logout = useCallback(async () => {
    try { await api.logout(); } finally { setUser(null); }
  }, []);
  return <AuthCtx.Provider value={{ user, authEnabled, loading, refresh, logout }}>{children}</AuthCtx.Provider>;
}
