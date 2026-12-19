import { useEffect, useRef, useState } from 'react'
import { getStoredToken } from '../services/api'

export interface WebSocketMessage<T = unknown> {
  channel: string
  event: string
  timestamp?: string
  sequence_id?: string | number
  data?: T
}

export function validateWebSocketMessage<T = unknown>(raw: unknown): WebSocketMessage<T> | null {
  if (!raw || typeof raw !== 'object') return null
  const candidate = raw as Record<string, unknown>
  if (typeof candidate.event !== 'string' || candidate.event.length === 0) return null
  if (candidate.channel !== undefined && typeof candidate.channel !== 'string') return null
  return {
    channel: typeof candidate.channel === 'string' ? candidate.channel : 'unknown',
    event: candidate.event,
    timestamp: typeof candidate.timestamp === 'string' ? candidate.timestamp : undefined,
    sequence_id:
      typeof candidate.sequence_id === 'string' || typeof candidate.sequence_id === 'number'
        ? candidate.sequence_id
        : undefined,
    data: candidate.data as T,
  }
}

export function computeBackoffDelayMs(attempt: number, baseMs = 1000, maxMs = 30000): number {
  return Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt)))
}

export function useWebSocket<T = unknown>(
  channel: 'monitoring' | 'alerts' | 'dashboard',
  onMessage?: (msg: WebSocketMessage<T>) => void,
  enabled = true
) {
  const [connected, setConnected] = useState(false)
  const [reconnecting, setReconnecting] = useState(false)
  const [stale, setStale] = useState(false)
  const [reconnectAttempt, setReconnectAttempt] = useState(0)
  const [lastMessageAt, setLastMessageAt] = useState<number | null>(null)
  const onMessageRef = useRef(onMessage)
  const seenKeysRef = useRef<string[]>([])
  onMessageRef.current = onMessage

  useEffect(() => {
    if (!enabled) return
    let active = true
    let ws: WebSocket | null = null
    let pingTimer: number | null = null
    let reconnectTimer: number | null = null
    let staleTimer: number | null = null
    let attempt = 0

    const resetStaleWatch = () => {
      setStale(false)
      if (staleTimer) window.clearTimeout(staleTimer)
      staleTimer = window.setTimeout(() => {
        if (active) setStale(true)
      }, 45000)
    }

    const connect = () => {
      if (!active) return
      const apiBase = import.meta.env.VITE_API_BASE_URL as string | undefined
      let url: string
      const token = getStoredToken()
      const query = token ? `?token=${encodeURIComponent(token)}` : ''
      if (apiBase && /^https?:\/\//i.test(apiBase)) {
        const wsBase = apiBase.replace(/^http/i, 'ws').replace(/\/+$/, '')
        url = `${wsBase}/ws/${channel}${query}`
      } else {
        const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
        url = `${proto}://${window.location.host}/ws/${channel}${query}`
      }
      ws = new WebSocket(url)

      ws.onopen = () => {
        if (!active) return
        attempt = 0
        setReconnectAttempt(0)
        setConnected(true)
        setReconnecting(false)
        setLastMessageAt(Date.now())
        resetStaleWatch()
        pingTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            ws.send('ping')
          }
        }, 20000)
      }

      ws.onmessage = (evt) => {
        try {
          const parsed = validateWebSocketMessage<T>(JSON.parse(evt.data))
          if (!parsed) return
          setLastMessageAt(Date.now())
          resetStaleWatch()
          if (parsed.event === 'pong') return

          // Duplicate event prevention using bounded key cache
          const dedupKey = `${parsed.channel}:${parsed.event}:${parsed.sequence_id ?? parsed.timestamp ?? ''}`
          if (dedupKey.length > parsed.channel.length + parsed.event.length + 2) {
            if (seenKeysRef.current.includes(dedupKey)) {
              return
            }
            seenKeysRef.current = [...seenKeysRef.current.slice(-199), dedupKey]
          }
          onMessageRef.current?.(parsed)
        } catch {
          // Ignore malformed WS frames
        }
      }

      ws.onclose = () => {
        if (!active) return
        setConnected(false)
        setReconnecting(true)
        setStale(true)
        if (pingTimer) window.clearInterval(pingTimer)
        if (staleTimer) window.clearTimeout(staleTimer)
        const delay = computeBackoffDelayMs(attempt)
        attempt += 1
        setReconnectAttempt(attempt)
        reconnectTimer = window.setTimeout(connect, delay)
      }

      ws.onerror = () => {
        ws?.close()
      }
    }

    connect()
    return () => {
      active = false
      if (pingTimer) window.clearInterval(pingTimer)
      if (reconnectTimer) window.clearTimeout(reconnectTimer)
      if (staleTimer) window.clearTimeout(staleTimer)
      ws?.close()
    }
  }, [channel, enabled])

  return { connected, reconnecting, stale, reconnectAttempt, lastMessageAt }
}
