// @scope.file tauri_ext.plugins.push.build
// @hash sha256:74bac0d9a9578da1
// Tauri plugin build script registering the iOS push plugin command surface (APNs registration, tap handoff, NSE metadata/preview/badge sync, diagnostics, and listeners) against ios/.
fn main() {
    tauri_plugin::Builder::new(&[
        "register",
        "take_pending_tap",
        "set_sender_names",
        "donate_conversation",
        "remove_conversation_donations",
        "set_notification_sound",
        "set_notification_avatar",
        "set_notification_preview",
        "export_notification_diagnostic",
        "set_badge",
        "dismiss_notifications",
        "register_listener",
        "remove_listener",
    ])
    .ios_path("ios")
    .build();
}
