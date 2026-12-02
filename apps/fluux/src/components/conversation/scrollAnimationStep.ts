// @scope.file app.components.conversation.scroll_animation_step
// @hash sha256:44451a2edef5f936
// Stateless-interface cubic-easing step generator animating a scroll offset toward a moving target over 18 frames and snapping within 1px. Allows callers to retarget dynamically each frame as virtualized content height settles.

export function createScrollAnimation(): (current: number, target: number) => number {
  let framesLeft = 18
  return (current, target) => {
    if (framesLeft <= 1 || Math.abs(target - current) <= 1) return target
    const fraction = 1 - ((framesLeft - 1) / framesLeft) ** 3
    framesLeft -= 1
    return current + (target - current) * fraction
  }
}
