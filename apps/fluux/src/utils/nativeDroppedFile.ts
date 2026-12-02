// @scope.file app.utils.native_dropped_file
// @hash sha256:b1172618dd5bb757
// @ref default app.utils.file_utils sha256:9b5317dcd11dfa9e
// Read a native desktop drag-and-drop filesystem path into a browser File with MIME type inferred from its filename, lazily importing @tauri-apps/plugin-fs so web builds stay free of Tauri dependencies.

import { getMimeType, getFilename } from '@/utils/fileUtils'

/** Reads a file dropped on the desktop window into a File. */
export async function readNativeDroppedFile(path: string): Promise<File> {
  // Dynamic import to avoid loading the Tauri API in the browser
  const { readFile } = await import('@tauri-apps/plugin-fs')
  const filename = getFilename(path)
  const contents = await readFile(path)
  return new File([contents], filename, { type: getMimeType(filename) })
}
