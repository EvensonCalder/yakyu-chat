// @scope.file app.components.composer.mobile_enter
// @hash sha256:e0528d7c8f9b47be
// @ref default app.hooks.use_is_mobile_web sha256:dad0b8d9b0b8fa50
// @ref default app.platform.index sha256:449319cfdb324843
// Determines whether the composer should treat Enter as a newline rather than send by combining native mobile shell detection with mobile-web viewport/input heuristics.

import { isMobileWeb } from '@/hooks/useIsMobileWeb'
import { platform } from '@/platform'

export function usesMobileEnterKey(): boolean {
  return platform().shell === 'mobile' || isMobileWeb()
}
