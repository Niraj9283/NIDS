import axios from 'axios'

const API_BASE = import.meta.env.VITE_API_BASE_URL || ''

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
  withCredentials: true,
})

export const TOKEN_STORAGE_KEY = 'sentinelx_access_token'
export const REFRESH_STORAGE_KEY = 'sentinelx_refresh_token'

function safeStorage(): Storage | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage && typeof window.localStorage.getItem === 'function') {
      return window.localStorage
    }
  } catch {
    return null
  }
  return null
}

export function getStoredToken(): string | null {
  return safeStorage()?.getItem(TOKEN_STORAGE_KEY) ?? null
}

export function getStoredRefreshToken(): string | null {
  return safeStorage()?.getItem(REFRESH_STORAGE_KEY) ?? null
}

export function setStoredTokens(accessToken: string, refreshToken: string): void {
  const storage = safeStorage()
  storage?.setItem(TOKEN_STORAGE_KEY, accessToken)
  storage?.setItem(REFRESH_STORAGE_KEY, refreshToken)
}

export function clearStoredTokens(): void {
  const storage = safeStorage()
  storage?.removeItem(TOKEN_STORAGE_KEY)
  storage?.removeItem(REFRESH_STORAGE_KEY)
}

api.interceptors.request.use((config) => {
  const token = getStoredToken()
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

let isRefreshing = false
let pendingQueue: Array<(token: string | null) => void> = []

api.interceptors.response.use(
  (resp) => resp,
  async (error) => {
    const original = error.config
    if (
      error.response?.status === 401 &&
      !original?._retry &&
      !String(original?.url || '').includes('/api/auth/login') &&
      !String(original?.url || '').includes('/api/auth/refresh')
    ) {
      const refresh = getStoredRefreshToken()
      if (!refresh) {
        const hadToken = Boolean(getStoredToken())
        clearStoredTokens()
        if (hadToken && typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent('sentinelx:session-expired'))
        }
        return Promise.reject(error)
      }

      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          pendingQueue.push((newToken) => {
            if (!newToken) return reject(error)
            original.headers.Authorization = `Bearer ${newToken}`
            resolve(api(original))
          })
        })
      }

      original._retry = true
      isRefreshing = true
      try {
        const res = await axios.post(`${API_BASE}/api/auth/refresh`, { refresh_token: refresh })
        const newAccess = res.data.access_token
        setStoredTokens(newAccess, res.data.refresh_token)
        pendingQueue.forEach((cb) => cb(newAccess))
        pendingQueue = []
        original.headers.Authorization = `Bearer ${newAccess}`
        return api(original)
      } catch (refreshErr) {
        clearStoredTokens()
        if (typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent('sentinelx:session-expired'))
        }
        pendingQueue.forEach((cb) => cb(null))
        pendingQueue = []
        return Promise.reject(refreshErr)
      } finally {
        isRefreshing = false
      }
    }
    return Promise.reject(error)
  }
)

export function extractErrorMessage(err: unknown, fallback = 'Request failed'): string {
  if (axios.isAxiosError(err)) {
    if (err.response?.status === 405 && !API_BASE) {
      return 'Backend API is not connected on this static host (HTTP 405). Configure VITE_API_BASE_URL for your FastAPI backend, or open the local app at http://127.0.0.1:5173.'
    }
    const detail = err.response?.data?.detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail) && detail.length > 0) {
      return detail.map((d: { msg?: string }) => d.msg || JSON.stringify(d)).join('; ')
    }
    return err.message || fallback
  }
  return err instanceof Error ? err.message : fallback
}
