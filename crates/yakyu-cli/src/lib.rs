// @scope.file yakyu_cli.lib
// @hash sha256:0e3de0f6dfd6af1e
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.cli sha256:9861d38b7dcec17b
// @ref default yakyu_cli.config sha256:8bf048b9cb645e5c
// @ref default yakyu_cli.commands sha256:2b7cb4b08ead6d98
// @ref default yakyu_cli.media sha256:ed37a0275bf3cd62
// @ref default yakyu_cli.secret_input sha256:e067e6f242713d3f
// @ref default yakyu_cli.tui sha256:c5cc2bf1170dcfd3
// @ref default yakyu_cli.tui_actor sha256:d0c1b807b0b5078b
// Library root for `yakyu-cli`, exposing the clap CLI parser, 0o600 account registry config, zero-echo secret input helpers, media download/decryption/preview helpers, headless command executor, background TUI runtime actor, and full-screen ratatui TUI.

pub mod cli;
pub mod commands;
pub mod config;
pub mod media;
pub mod secret_input;
pub mod tui;
pub mod tui_actor;
