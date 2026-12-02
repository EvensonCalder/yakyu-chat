// @scope.file app.utils.save_action
// @hash sha256:7a4e114e3afdee5a
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Provide platform-aware translation key and icon components for file save actions, switching between Share and Download terminology where files leave the app through a native share sheet.

import { Download, Share } from 'lucide-react'
import type { LucideProps } from 'lucide-react'
import { platform } from '@/platform'

/** Translation key naming the save action: sharing where files leave through the share sheet. */
export function saveActionLabelKey(): 'common.share' | 'common.download' {
  return platform().savesThroughShareSheet ? 'common.share' : 'common.download'
}

/** Icon for the save action, matching {@link saveActionLabelKey}. */
export function SaveActionIcon(props: LucideProps) {
  return platform().savesThroughShareSheet ? <Share {...props} /> : <Download {...props} />
}
