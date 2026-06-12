import { useEffect, useRef, useCallback } from 'react'

/**
 * Subscribes to real-time analysis status updates over WebSocket.
 *
 * @param {string|null} apkId   - The APK ID to subscribe to.
 * @param {function}    onMessage - Called with each parsed WS message.
 */
export function useAnalysisWS(apkId, onMessage) {
  const wsRef = useRef(null)
  const cbRef = useRef(onMessage)

  // Keep callback ref current without restarting the socket
  useEffect(() => {
    cbRef.current = onMessage
  }, [onMessage])

  const connect = useCallback(() => {
    if (!apkId) return

    const wsUrl = import.meta.env.VITE_WS_URL || 'ws://localhost:5000'

    let ws
    try {
      ws = new WebSocket(wsUrl)
    } catch {
      return
    }

    wsRef.current = ws

    ws.onopen = () => {
      ws.send(JSON.stringify({ subscribe: apkId }))
    }

    ws.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data)
        cbRef.current?.(data)
      } catch {
        // ignore malformed frames
      }
    }

    ws.onerror = () => {
      // connection errors are non-fatal; polling acts as fallback
    }

    ws.onclose = () => {
      wsRef.current = null
    }
  }, [apkId])

  useEffect(() => {
    connect()
    return () => {
      wsRef.current?.close()
      wsRef.current = null
    }
  }, [connect])
}