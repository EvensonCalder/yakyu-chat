// @scope.file tauri_ext.plugins.share_inbox.build
// @hash sha256:2a6aefea3dde1d84
// Tauri plugin build script declaring the share-inbox and iOS photo-reduction commands and linking both Android and iOS native plugin implementations.
fn main() {
    tauri_plugin::Builder::new(&[
        "list",
        "read",
        "remove",
        "stage_photo",
        "probe_photo",
        "encode_photo",
        "read_photo",
        "discard_photo",
    ])
    .android_path("android")
    .ios_path("ios")
    .build();
}
