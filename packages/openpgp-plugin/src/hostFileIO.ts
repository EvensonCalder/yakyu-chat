// @scope.file openpgp.host_file_io
// @hash sha256:4163fc9c46656341
// Define the host-injected OpenPGPFileIO interface for native save and file-picker dialogs used during desktop key export and import. Decouples SequoiaPgpPlugin from Tauri dialog and filesystem modules so the plugin package stays host-agnostic and testable.

/**
 * The host's file access, as the desktop OpenPGP plugin sees it.
 *
 * Exporting a key file and importing one go through native dialogs the plugin
 * cannot own. The host supplies them through this interface, so the plugin
 * imports no dialog or filesystem module.
 */
export interface OpenPGPFileIO {
  /**
   * Ask the user where to save `armored`, suggesting `defaultName`, and write
   * it there. Resolves `true` when the file was written and `false` when the
   * user dismissed the dialog without choosing a path.
   */
  saveFile(defaultName: string, armored: string): Promise<boolean>
  /**
   * Ask the user to pick a file and resolve with its text, or `null` when the
   * user cancels the picker.
   */
  pickFile(): Promise<string | null>
}
