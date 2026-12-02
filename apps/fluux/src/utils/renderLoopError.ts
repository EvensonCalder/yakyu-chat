// @scope.file app.utils.render_loop_error
// @hash sha256:b6731a4b93d2e23f
// Define the canonical error prefix and type guard used to identify errors thrown by the render-loop detector across error boundaries and recovery paths.

/** Prefix of the error the render-loop detector throws to break a loop. */
export const RENDER_LOOP_ERROR_PREFIX = 'Render loop detected'

export function isRenderLoopError(error: unknown): boolean {
  return error instanceof Error && error.message.startsWith(RENDER_LOOP_ERROR_PREFIX)
}
