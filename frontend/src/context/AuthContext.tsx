import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  authApi,
  clearSession,
  getStoredToken,
  getStoredUser,
  setUnauthorizedHandler,
  storeSession,
} from "../services/api";
import type { User } from "../types/api";

interface AuthContextValue {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isAdmin: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => getStoredToken());
  const [user, setUser] = useState<User | null>(() => getStoredUser());

  const logout = useCallback(() => {
    clearSession();
    setToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(logout);
    return () => setUnauthorizedHandler(null);
  }, [logout]);

  useEffect(() => {
    if (!token || user) return;
    authApi
      .me()
      .then((me) => {
        setUser(me);
        storeSession(token, me);
      })
      .catch(() => logout());
  }, [token, user, logout]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await authApi.login(username, password);
    storeSession(res.access_token, res.user);
    setToken(res.access_token);
    setUser(res.user);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: Boolean(token && user),
        isAdmin: user?.role === "admin",
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
