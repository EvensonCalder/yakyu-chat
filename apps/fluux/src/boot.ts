// @scope.file app.boot
// @hash sha256:ede3d5fab014d49d
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.utils.native_local_storage sha256:f6a54308d1106be7
// @ref default app.utils.startup_recovery sha256:be915127bb597260
// Pre-app bootstrap entry point that records the native startup attempt generation and hydrates native-backed localStorage before dynamically importing `./main`.
// Guarantees Zustand stores reading localStorage at module evaluation see durable native data.

/**
 * Entry point. Stores read localStorage when their modules are imported, so
 * native storage has to be in place before the app is.
 */
import { platform } from './platform'
import { bootNativeLocalStorage } from './utils/nativeLocalStorage'
import { startupAttempt } from './utils/startupRecovery'

// Capture native generation before importing the shell or touching storage.
void startupAttempt()

const ready = platform().nativeLocalStorage ? bootNativeLocalStorage() : Promise.resolve()
void ready.then(() => import('./main'))
