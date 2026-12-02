// @scope.file app.hooks.use_windowed_list
// @hash sha256:d410aaa56dc8025b
// Incrementally slices large in-memory arrays (visible, hasMore, loadMore) to keep rendered DOM size bounded, resetting the window to initial whenever resetKey or the item count changes.

import { useMemo, useState, useEffect, useRef } from 'react'

interface WindowedListOptions {
  initial?: number
  step?: number
  /** Changing this (e.g. the search query or vhost) resets the window. */
  resetKey?: string
}

/**
 * Render a large in-memory list incrementally so the DOM stays bounded.
 * Returns a growing slice plus a loadMore() to advance it. The window resets
 * to `initial` whenever `resetKey` or the list length changes.
 */
export function useWindowedList<T>(items: T[], opts: WindowedListOptions = {}) {
  const initial = opts.initial ?? 50
  const step = opts.step ?? 50
  const [count, setCount] = useState(initial)
  const countRef = useRef(initial)

  // Reset when the filter key or the underlying list size changes.
  useEffect(() => {
    if (countRef.current === initial) return
    countRef.current = initial
    setCount(initial)
  }, [opts.resetKey, items.length, initial])

  const visible = useMemo(() => items.slice(0, count), [items, count])
  const hasMore = count < items.length
  const loadMore = () => {
    countRef.current = Math.min(countRef.current + step, items.length)
    setCount(countRef.current)
  }

  return { visible, hasMore, loadMore }
}
