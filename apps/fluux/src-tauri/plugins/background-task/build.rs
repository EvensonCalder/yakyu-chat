// @scope.file tauri_ext.plugins.background_task.build
// @hash sha256:8d17ee36defebefb
// Tauri plugin build script declaring the iOS background-task plugin commands (begin, end) and linking the Swift plugin sources under ios/.
fn main() {
    tauri_plugin::Builder::new(&["begin", "end"]).ios_path("ios").build();
}
