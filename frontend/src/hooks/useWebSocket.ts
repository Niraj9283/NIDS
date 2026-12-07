import { useEffect, useRef, useState } from 'react'

export interface WebSocketMessage<T = unknown> {
  channel: string
  event: string
  timestamp?: string
  data?: T
}

export function useWebSocket<T = unknown>(
  channel: 'monitoring' | 'alerts' | 'dashboard',
  onMessage?: (msg: WebSocketMessage<T>) => void,
  enabled = true
) {
  const [connected, setConnected] = useState(false)
  const onMessageRef = useRef(onMessage)
  onMessageRef.current = onMessage

  useEffect(() => {
    if (!enabled) return
    let active = true
    let ws: WebSocket | null = null
    let pingTimer: number | null = null
    let reconnectTimer: number | null = null

    const connect = () => {
      if (!active) return
      const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
      const url = `${proto}://${window.location.host}/ws/${channel}`
      ws = new WebSocket(url)

      ws.onopen = () => {
        if (!active) return
        setConnected(true)
        pingTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            ws.send('ping')
          }
        }, 20000)
      }

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data) as WebSocketMessage<T>
          if (parsed.event !== 'pong') {
            onMessageRef.current?.(parsed)
          }
        } catch {
          // Ignore malformed WS frames
        }
      }

      ws.onclose = () => {
        if (!active) return
        setConnected(false)
        if (pingTimer) window.clearInterval(pingTimer)
        reconnectTimer = window.setTimeout(connect, 3000)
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
      ws?.close()
    }
  }, [channel, enabled])

  return { connected }
}
