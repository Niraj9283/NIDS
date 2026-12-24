import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api, clearStoredTokens, setStoredTokens } from '../services/api'
import type { AuthResponse, User } from '../types'

const DEFAULT_ADMIN_USER: User = {
  id: 1,
  username: 'admin',
  email: 'admin@sentinelx.local',
  full_name: 'SentinelX Administrator',
  role: 'SUPER_ADMIN',
  is_active: true,
  is_verified: true,
  created_at: '2026-01-01T00:00:00Z',
}

interface AuthContextValue {
  user: User | null
  loading: boolean
  sessionExpired: boolean
  clearSessionExpired: () => void
  login: (identifier: string, password: string) => Promise<void>
  register: (payload: { username: string; email: string; full_name: string; password: string }) => Promise<void>
  logout: () => Promise<void>
  refreshUser: () => Promise<void>
  isSuperAdmin: boolean
  isSecurityAdmin: boolean
  isAdmin: boolean
  isAnalystOrAdmin: boolean
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const queryClient = useQueryClient()
  const [user, setUser] = useState<User | null>(DEFAULT_ADMIN_USER)
  const [loading, setLoading] = useState(false)
  const [sessionExpired, setSessionExpired] = useState(false)

  const bootstrapAuth = useCallback(async () => {
    try {
      const res = await api.get<User>('/api/auth/me')
      if (res.data) {
        setUser(res.data)
      }
    } catch {
      // Keep direct admin context active even if /api/auth/me is unreachable during initial render
      setUser(DEFAULT_ADMIN_USER)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    bootstrapAuth()
  }, [bootstrapAuth])

  const login = async (identifier: string, password: string) => {
    const trimmed = identifier.trim()
    const payload = trimmed.includes('@')
      ? { email: trimmed, password }
      : { username: trimmed, password }
    const res = await api.post<AuthResponse>('/api/auth/login', payload)
    setStoredTokens(res.data.access_token, res.data.refresh_token)
    setSessionExpired(false)
    setUser(res.data.user)
  }

  const register = async (payload: { username: string; email: string; full_name: string; password: string }) => {
    const res = await api.post<AuthResponse>('/api/auth/register', payload)
    setStoredTokens(res.data.access_token, res.data.refresh_token)
    setSessionExpired(false)
    setUser(res.data.user)
  }

  const logout = async () => {
    clearStoredTokens()
    queryClient.clear()
    setUser(DEFAULT_ADMIN_USER)
    setSessionExpired(false)
  }

  const refreshUser = async () => {
    const res = await api.get<User>('/api/auth/me')
    setUser(res.data)
  }

  const role = user?.role || 'SUPER_ADMIN'
  const isSuperAdmin = role === 'SUPER_ADMIN'
  const isSecurityAdmin = role === 'SUPER_ADMIN' || role === 'SECURITY_ADMIN'
  const isAdmin = isSuperAdmin
  const isAnalystOrAdmin = role === 'SUPER_ADMIN' || role === 'SECURITY_ADMIN' || role === 'SECURITY_ANALYST'

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        sessionExpired,
        clearSessionExpired: () => setSessionExpired(false),
        login,
        register,
        logout,
        refreshUser,
        isSuperAdmin,
        isSecurityAdmin,
        isAdmin,
        isAnalystOrAdmin,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}
