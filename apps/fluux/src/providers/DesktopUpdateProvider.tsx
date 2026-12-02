// @scope.file app.updates.desktop
// @hash sha256:7cd6f2cb4dfb96ca
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref default app.hooks.use_auto_update sha256:fd9dac9026445fcb
// Preserve one update check and download across account switches.

import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { UpdateModal } from '@/components/UpdateModal'
import { useAutoUpdate } from '@/hooks/useAutoUpdate'
import { useAppUpdateStore } from '@/stores/appUpdateStore'

const DesktopUpdateContext = createContext<ReturnType<typeof useAutoUpdate> | null>(null)

export function useDesktopUpdate() {
  const shared = useContext(DesktopUpdateContext)
  const standalone = useAutoUpdate()
  return shared ?? standalone
}

export function DesktopUpdateProvider({ children }: { children: ReactNode }) {
  const update = useAutoUpdate({ autoCheck: true })
  const available = update.available && update.updaterEnabled
  const [visibility, setVisibility] = useState<'automatic' | 'open' | 'dismissed'>('automatic')

  useEffect(() => {
    const { setDesktopUpdateAvailable } = useAppUpdateStore.getState()
    setDesktopUpdateAvailable(available, () => setVisibility('open'))
    return () => setDesktopUpdateAvailable(false)
  }, [available])

  return (
    <DesktopUpdateContext.Provider value={update}>
      {children}
      {available && visibility !== 'dismissed' && (
        <UpdateModal
          state={update}
          onDownload={update.downloadAndInstall}
          onOpenRelease={update.openReleasePage}
          onRelaunch={update.relaunchApp}
          onDismiss={() => setVisibility('dismissed')}
        />
      )}
    </DesktopUpdateContext.Provider>
  )
}
