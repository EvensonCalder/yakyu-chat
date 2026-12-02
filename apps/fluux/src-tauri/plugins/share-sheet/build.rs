// @scope.file tauri_ext.plugins.share_sheet.build
// @hash sha256:97beb24311057f6d
// Tauri plugin build script declaring the iOS share_file command and linking the Swift plugin sources under ios/.
fn main() {
    tauri_plugin::Builder::new(&["share_file"]).ios_path("ios").build();
}
