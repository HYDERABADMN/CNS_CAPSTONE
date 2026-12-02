import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { getSupabaseClient } from '../lib/supabase';
import { securityApi } from '../services/api';
import type { UserProfile } from '../types/security';

interface AuthContextValue {
  user: UserProfile | null;
  currentSessionHandle: string;
  loading: boolean;
  refreshUser: () => Promise<UserProfile | null>;
  setAuthenticatedUser: (user: UserProfile | null, sessionHandle?: string) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [currentSessionHandle, setCurrentSessionHandle] = useState<string>('');
  const [loading, setLoading] = useState(true);

  const setAuthenticatedUser = useCallback((nextUser: UserProfile | null, sessionHandle?: string) => {
    setUser(nextUser);
    if (sessionHandle !== undefined) {
      setCurrentSessionHandle(sessionHandle);
    }
    setLoading(false);
  }, []);

  const refreshUser = useCallback(async (): Promise<UserProfile | null> => {
    try {
      const res = await securityApi.getCurrentSession();
      setUser(res.user);
      setCurrentSessionHandle(res.currentSessionHandle ?? '');
      return res.user;
    } catch {
      setUser(null);
      setCurrentSessionHandle('');
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();
    const supabase = getSupabaseClient();
    if (!supabase) return;
    const { data: sub } = supabase.auth.onAuthStateChange(() => {
      refreshUser();
    });
    return () => {
      sub.subscription.unsubscribe();
    };
  }, [refreshUser]);

  const logout = useCallback(async () => {
    await securityApi.logout();
    setUser(null);
    setCurrentSessionHandle('');
  }, []);

  return (
    <AuthContext.Provider value={{ user, currentSessionHandle, loading, refreshUser, setAuthenticatedUser, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
