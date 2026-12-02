// @scope.file app.admin.entity_list_view
// @hash sha256:8f49049692dfba27
// Render server-admin entity lists with search, infinite scroll, error retry, and (online/total) or (total) header counts.
import { useRef, useEffect, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Search, Loader2 } from 'lucide-react'
import { TextInput } from './ui/TextInput'
import { ListEmpty } from './ui/ListEmpty'

interface EntityListViewProps<T> {
  title: string
  items: T[]
  isLoading: boolean
  hasMore: boolean
  searchValue: string
  totalCount?: number
  /** Optional online subset shown as (online/total) alongside totalCount (e.g. Server Admin users). */
  onlineCount?: number
  onSearchChange: (value: string) => void
  onLoadMore: () => void
  renderItem: (item: T, index: number) => ReactNode
  emptyMessage: string
  keyExtractor: (item: T) => string
  /** Optional error message to show instead of emptyMessage when fetch fails */
  error?: string | null
  /** Optional retry handler rendered alongside error */
  onRetry?: () => void
  /** Optional action button (e.g., "Add User") */
  headerAction?: ReactNode
}

export function EntityListView<T>({
  title,
  items,
  isLoading,
  hasMore,
  searchValue,
  totalCount,
  onlineCount,
  onSearchChange,
  onLoadMore,
  renderItem,
  emptyMessage,
  keyExtractor,
  error,
  onRetry,
  headerAction,
}: EntityListViewProps<T>) {
  const { t } = useTranslation()
  const loadMoreRef = useRef<HTMLDivElement>(null)

  // IntersectionObserver for infinite scroll
  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries[0].isIntersecting && hasMore && !isLoading) {
          onLoadMore()
        }
      },
      { threshold: 0.1 }
    )

    if (loadMoreRef.current) {
      observer.observe(loadMoreRef.current)
    }

    return () => observer.disconnect()
  }, [hasMore, isLoading, onLoadMore])

  return (
    <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
      {/* Header with title, count, and optional action */}
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-lg font-semibold font-display text-fluux-text">
          {title}
          {totalCount !== undefined && (
            <span className="ms-2 text-sm font-normal text-fluux-muted">
              ({onlineCount !== undefined
                ? `${onlineCount.toLocaleString()}/${totalCount.toLocaleString()}`
                : totalCount.toLocaleString()})
            </span>
          )}
        </h2>
        {headerAction}
      </div>

      {/* Search input */}
      <div className="relative mb-3">
        <Search className="absolute start-3 top-1/2 -translate-y-1/2 size-4 text-fluux-muted" />
        <TextInput
          type="text"
          value={searchValue}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={t('admin.entityList.searchPlaceholder')}
          className="w-full ps-9 pe-3 py-2 text-sm bg-fluux-bg border border-fluux-hover rounded-lg
                     text-fluux-text placeholder-fluux-muted"
        />
      </div>

      {/* List container */}
      <div className="flex-1 min-h-0 overflow-y-auto space-y-1">
        {items.length === 0 && !isLoading && error ? (
          <div className="flex flex-col items-center justify-center text-center text-fluux-muted py-12 px-4 gap-3">
            <p className="text-sm text-fluux-error">{error}</p>
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="px-4 py-2 text-sm rounded-lg bg-fluux-brand text-fluux-text-on-accent hover:bg-fluux-brand/90 transition-colors"
              >
                {t('admin.overview.retry')}
              </button>
            )}
          </div>
        ) : items.length === 0 && !isLoading ? (
          <ListEmpty title={emptyMessage} />
        ) : (
          <>
            {items.map((item, index) => (
              <div key={keyExtractor(item)}>
                {renderItem(item, index)}
              </div>
            ))}

            {/* Load more trigger / loading indicator */}
            <div ref={loadMoreRef} className="py-2">
              {isLoading && (
                <div className="flex items-center justify-center gap-2 text-fluux-muted">
                  <Loader2 className="size-4 animate-spin" />
                  <span className="text-sm">{t('admin.entityList.loadingMore')}</span>
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  )
}
