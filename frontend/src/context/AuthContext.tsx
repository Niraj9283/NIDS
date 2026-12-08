import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api, REFRESH_STORAGE_KEY, TOKEN_STORAGE_KEY } from '../services/api'
import type { AuthResponse, User } from '../types'

interface AuthContextValue {
  user: User | null
  loading: boolean
  login: (email: string, password: string) => Promise<void>
  register: (payload: { username: string; email: string; full_name: string; password: string }) => Promise<void>
  logout: () => Promise<void>
  isAdmin: boolean
  isAnalystOrAdmin: boolean
}

const DEFAULT_OPERATOR: User = {
  id: 1,
  username: 'operator',
  email: 'operator@sentinelx.local',
  full_name: 'SOC Operator',
  role: 'ADMIN',
  is_active: true,
  created_at: new Date().toISOString(),
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(DEFAULT_OPERATOR)
  const [loading] = useState(false)

  const bootstrapAuth = useCallback(async () => {
    try {
      const res = await api.get<User>('/api/auth/me')
      setUser(res.data)
    } catch {
      localStorage.removeItem(TOKEN_STORAGE_KEY)
      localStorage.removeItem(REFRESH_STORAGE_KEY)
      setUser(DEFAULT_OPERATOR)
    }
  }, [])

  useEffect(() => {
    bootstrapAuth()
  }, [bootstrapAuth])

  const login = async (email: string, password: string) => {
    const res = await api.post<AuthResponse>('/api/auth/login', { email: email.trim(), password })
    localStorage.setItem(TOKEN_STORAGE_KEY, res.data.access_token)
    localStorage.setItem(REFRESH_STORAGE_KEY, res.data.refresh_token)
    setUser(res.data.user)
  }

  const register = async (payload: { username: string; email: string; full_name: string; password: string }) => {
    const res = await api.post<AuthResponse>('/api/auth/register', payload)
    localStorage.setItem(TOKEN_STORAGE_KEY, res.data.access_token)
    localStorage.setItem(REFRESH_STORAGE_KEY, res.data.refresh_token)
    setUser(res.data.user)
  }

  const logout = async () => {
    try {
      await api.post('/api/auth/logout')
    } catch {
      // Ignore logout API error if token already expired
    } finally {
      localStorage.removeItem(TOKEN_STORAGE_KEY)
      localStorage.removeItem(REFRESH_STORAGE_KEY)
      setUser(DEFAULT_OPERATOR)
    }
  }

  const isAdmin = user?.role === 'ADMIN'
  const isAnalystOrAdmin = user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST'

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, isAdmin, isAnalystOrAdmin }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}
