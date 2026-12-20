// @scope.file app.scroll.virtualizer_spacer
// @hash sha256:4e536c7925a778c5
// @implements spec.message_scroll sha256:dd28ca68219dcb9c
// Apply virtualizer total-height updates synchronously inside useLayoutEffect via commitLayout so live-edge pins and interaction holds reconcile before browser paint with zero gap snap.
import { useLayoutEffect, useRef, type ReactNode } from 'react'

interface VirtualizerSpacerProps {
  height: number
  commitLayout: (commit: () => void) => void
  children: ReactNode
}

export function VirtualizerSpacer({ height, commitLayout, children }: VirtualizerSpacerProps) {
  const elementRef = useRef<HTMLDivElement | null>(null)
  const initialStyle = useRef({ height, position: 'relative' as const, width: '100%' }).current

  useLayoutEffect(() => {
    const element = elementRef.current
    const nextHeight = `${height}px`
    if (!element || element.style.height === nextHeight) return
    // A spacer shrink can clamp scrollTop before a later row commit grows the range again.
    // Observe the write synchronously, while that reduced range is still visible.
    commitLayout(() => { element.style.height = nextHeight })
  }, [height, commitLayout])

  return <div ref={elementRef} data-virtualizer-spacer style={initialStyle}>{children}</div>
}
