// @scope.file app.hooks.use_sound_notification
// @hash sha256:8442c855ad5b900d
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.stores.settings_store sha256:54db3770ee97b852
// @ref default sdk.core.notify_level sha256:aa8f886f98b4081b
// @ref default sdk.hooks.use_connection_status sha256:19dba8850c91c38a
// @ref default sdk.hooks.use_presence sha256:c39054f1392d78fa
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Synthesizes a two-tone chime for incoming messages with push deduplication and DND handling. Coalesces reconnect bursts and reads current room mute and sound preferences when the deferred chime plays.

import { useEffect, useRef } from 'react'
import { usePresence, useConnectionStatus, useSDKStores, resolveNotifyLevel } from '@fluux/sdk'
import { useSettingsStore } from '@/stores/settingsStore'
import { useNotificationEvents } from './useNotificationEvents'
import { announcedByPush } from './useNativePush'

/**
 * Creates a notification sound using Web Audio API.
 * Generates a pleasant two-tone "ding" sound.
 */
function createNotificationSound(): (volume: number) => void {
  let audioContext: AudioContext | null = null

  return (volume) => {
    if (typeof window === 'undefined' || typeof window.AudioContext === 'undefined') {
      return
    }

    try {
      // Create or reuse AudioContext
      if (!audioContext) {
        audioContext = new window.AudioContext()
      }

      // Resume if suspended (required after user interaction)
      if (audioContext.state === 'suspended') {
        void audioContext.resume().catch(() => {
          // Some browsers may reject resume() until user gesture is trusted
        })
      }

      const now = audioContext.currentTime

      // First tone (higher pitch)
      const osc1 = audioContext.createOscillator()
      const gain1 = audioContext.createGain()
      osc1.connect(gain1)
      gain1.connect(audioContext.destination)
      osc1.frequency.value = 830 // G#5
      osc1.type = 'sine'
      gain1.gain.setValueAtTime(0.3 * volume, now)
      gain1.gain.exponentialRampToValueAtTime(0.01 * volume, now + 0.15)
      osc1.start(now)
      osc1.stop(now + 0.15)

      // Second tone (slightly lower, delayed)
      const osc2 = audioContext.createOscillator()
      const gain2 = audioContext.createGain()
      osc2.connect(gain2)
      gain2.connect(audioContext.destination)
      osc2.frequency.value = 622 // D#5
      osc2.type = 'sine'
      gain2.gain.setValueAtTime(0, now + 0.08)
      gain2.gain.linearRampToValueAtTime(0.25 * volume, now + 0.1)
      gain2.gain.exponentialRampToValueAtTime(0.01 * volume, now + 0.3)
      osc2.start(now + 0.08)
      osc2.stop(now + 0.3)
    } catch {
      // Web Audio API not available or blocked
    }
  }
}

/** Same post-reconnect wait as the notification banner (useDesktopNotifications). */
const CATCHUP_WINDOW_MS = 3000

/**
 * A room that was set to Off while its chime waited needs no chime: the level
 * is read again when the wait ends, like the other deferred notification queues.
 */
function isSilencedRoomKey(roomStore: ReturnType<typeof useSDKStores>['room'], key: string): boolean {
  if (!key?.startsWith('room:')) return false
  return resolveNotifyLevel(roomStore.getState().getRoom(key.slice('room:'.length))) === 'none'
}

/**
 * Hook to play a sound notification for new messages and room mentions.
 * Uses the shared useNotificationEvents hook for detection logic.
 */
export function useSoundNotification(): void {
  const { room: roomStore } = useSDKStores()
  const { presenceStatus } = usePresence()
  const presenceStatusRef = useRef(presenceStatus)
  const playSoundRef = useRef<ReturnType<typeof createNotificationSound> | null>(null)

  useEffect(() => {
    presenceStatusRef.current = presenceStatus
  }, [presenceStatus])

  // Initialize sound player
  useEffect(() => {
    if (typeof window !== 'undefined' && typeof window.AudioContext !== 'undefined') {
      playSoundRef.current = createNotificationSound()
    }

    return () => {
      playSoundRef.current = null
    }
  }, [])

  // After each move into 'online', a reconnect backlog gets one chime when the wait ends.
  const { status } = useConnectionStatus()
  const prevStatusRef = useRef(status)
  const windowTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  // Conversations that arrived during the post-reconnect wait (null: no wait in progress).
  const burstPendingRef = useRef<Set<string> | null>(null)

  const playNow = () => {
    const { soundEnabled, soundVolume } = useSettingsStore.getState()
    if (presenceStatusRef.current === 'dnd' || !soundEnabled || soundVolume === 0) return
    playSoundRef.current?.(soundVolume / 100)
  }

  useEffect(() => {
    const prev = prevStatusRef.current
    prevStatusRef.current = status
    if (status === 'online' && prev !== 'online') {
      burstPendingRef.current = new Set()
      windowTimerRef.current = setTimeout(() => {
        windowTimerRef.current = null
        const pending = burstPendingRef.current
        burstPendingRef.current = null
        if (pending && [...pending].some((key) => !isSilencedRoomKey(roomStore, key))) playNow()
      }, CATCHUP_WINDOW_MS)
    } else if (status !== 'online' && prev === 'online') {
      if (windowTimerRef.current) clearTimeout(windowTimerRef.current)
      windowTimerRef.current = null
      burstPendingRef.current = null
    }
    return () => {
      if (windowTimerRef.current) clearTimeout(windowTimerRef.current)
      windowTimerRef.current = null
      burstPendingRef.current = null
    }
  }, [status, roomStore])

  const playSound = (key: string) => {
    if (burstPendingRef.current) {
      burstPendingRef.current.add(key)
      return
    }
    playNow()
  }

  // Subscribe to notification events
  useNotificationEvents({
    onConversationMessage: (conv, message) => {
      if (!announcedByPush(message)) playSound(conv.id)
    },
    onRoomMessage: (room) => playSound(`room:${room.jid}`),
    // A conversation read during the wait no longer needs its chime.
    onConversationRead: (id) => { burstPendingRef.current?.delete(id) },
    onRoomRead: (jid) => { burstPendingRef.current?.delete(`room:${jid}`) },
  })
}
