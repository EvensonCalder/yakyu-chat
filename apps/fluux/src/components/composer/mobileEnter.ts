// @scope.file app.components.composer.mobile_enter
// @hash sha256:27cfa14b4eff5d64
// Determines whether the composer should treat Enter as a newline rather than send by combining native mobile shell detection with mobile-web viewport/input heuristics.

import { isMobileWeb } from '@/hooks/useIsMobileWeb'
import { platform } from '@/platform'

export function usesMobileEnterKey(): boolean {
  return platform().shell === 'mobile' || isMobileWeb()
}
