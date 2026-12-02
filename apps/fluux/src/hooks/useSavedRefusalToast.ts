// @scope.file app.hooks.use_saved_refusal_toast
// @hash sha256:332867ac2f6fb55d
// Watches the SDK saved-messages store's monotonic refusals counter and emits one translated error toast per definitive server refusal without re-firing on unchanged renders.

import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useSDKStores } from '@fluux/sdk'
import { useToastStore } from '@/stores/toastStore'

/** One error toast each time the server definitively refuses to store a saved message. */
export function useSavedRefusalToast() {
  const { saved: savedStore } = useSDKStores()
  const { t } = useTranslation()
  const addToast = useToastStore((s) => s.addToast)
  useEffect(() => {
    let seen = savedStore.getState().refusals
    return savedStore.subscribe((state) => {
      if (state.refusals === seen) return
      seen = state.refusals
      addToast('error', t('saved.refused'))
    })
  }, [t, addToast, savedStore])
}
