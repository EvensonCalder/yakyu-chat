// @scope.file tauri_ext.plugins.ios_feedback.build
// @hash sha256:5fbdc1f2a926feb8
// Tauri plugin build script declaring the iOS feedback commands (haptic, set_appearance) and linking the Swift plugin sources under ios/.
fn main() {
    tauri_plugin::Builder::new(&["haptic", "set_appearance"])
        .ios_path("ios")
        .build();
}
