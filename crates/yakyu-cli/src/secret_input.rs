// @scope.file yakyu_cli.secret_input
// @hash sha256:e067e6f242713d3f
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref.ignore yakyu_openpgp.storage : SecretField::new heuristic name collision
// Zero-echo interactive password/passphrase prompting (`rpassword`), `--password-stdin`/`--passphrase-stdin` single-line reader, `ZeroizingString`-backed mutable TUI secret input field, and masked bullet formatting.

use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{anyhow, bail, Context, Result};
use yakyu_openpgp::ZeroizingString;

/// Render a secret string strictly as Unicode bullets (`•`) of matching character count.
/// Never leaks plaintext characters into terminal widgets, logs, or snapshots.
pub fn mask_secret_chars(secret: &str) -> String {
    "•".repeat(secret.chars().count())
}

/// Mutable secret input buffer for TUI modals backed by [`ZeroizingString`].
/// Every mutation swaps out the previous buffer so old plaintext allocations are
/// immediately volatile-zeroed on drop, and `Debug` is strictly redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretField {
    inner: ZeroizingString,
}

impl Default for SecretField {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretField(\"<redacted>\")")
    }
}

impl SecretField {
    /// Construct an empty secret input field.
    pub fn new() -> Self {
        Self {
            inner: ZeroizingString::from(String::new()),
        }
    }

    /// Borrow the underlying secret string slice.
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Return `true` when the secret contains no characters.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Character count (not byte count) for cursor positioning and masking.
    pub fn char_len(&self) -> usize {
        self.inner.chars().count()
    }

    /// Return the strictly masked bullet representation (`••••••••`) for rendering.
    pub fn masked(&self) -> String {
        mask_secret_chars(self.inner.as_str())
    }

    /// Append one character, immediately dropping and zeroizing the prior allocation.
    pub fn push(&mut self, c: char) {
        let mut next = String::with_capacity(self.inner.len() + c.len_utf8());
        next.push_str(self.inner.as_str());
        next.push(c);
        self.inner = ZeroizingString::from(next);
    }

    /// Remove the last character, immediately dropping and zeroizing the prior allocation.
    pub fn pop(&mut self) {
        if self.inner.is_empty() {
            return;
        }
        let mut next = self.inner.as_str().to_owned();
        next.pop();
        self.inner = ZeroizingString::from(next);
    }

    /// Clear the field, immediately volatile-zeroizing the prior buffer.
    pub fn clear(&mut self) {
        self.inner = ZeroizingString::from(String::new());
    }

    /// Clone the underlying [`ZeroizingString`].
    pub fn to_zeroizing(&self) -> ZeroizingString {
        self.inner.clone()
    }
}

/// Read a single trimmed secret line from any [`BufRead`] source into a [`ZeroizingString`].
///
/// Strips trailing `\r`/`\n` in-place before wrapping in [`ZeroizingString`] so the original
/// allocation is volatile-zeroed on drop without extra plaintext copies.
pub fn read_secret_from_reader<R: BufRead>(
    reader: &mut R,
    label: &str,
    allow_empty: bool,
) -> Result<ZeroizingString> {
    let mut buf = String::new();
    let bytes_read = reader
        .read_line(&mut buf)
        .with_context(|| format!("failed to read {label} from stdin"))?;
    while buf.ends_with(['\r', '\n']) {
        buf.pop();
    }
    let secret = ZeroizingString::from(buf);
    if bytes_read == 0 && !allow_empty {
        bail!("{label} from stdin was empty (EOF)");
    }
    if secret.is_empty() && !allow_empty {
        bail!("{label} cannot be empty");
    }
    Ok(secret)
}

/// Read a single trimmed secret line from process `stdin` (`--password-stdin` / `--passphrase-stdin`).
pub fn read_secret_from_stdin(label: &str, allow_empty: bool) -> Result<ZeroizingString> {
    let stdin = io::stdin();
    let mut locked = stdin.lock();
    read_secret_from_reader(&mut locked, label, allow_empty)
}

/// Prompt interactively on `stderr` and read a secret from the TTY with **zero terminal echo**.
///
/// Writing the prompt to `stderr` keeps `--json` stdout output completely unpolluted.
pub fn prompt_secret_no_echo(prompt: &str) -> Result<ZeroizingString> {
    if !io::stdin().is_terminal() {
        bail!(
            "cannot prompt interactively without a TTY; use --password-stdin / --passphrase-stdin or set YAKYU_PASSWORD / YAKYU_PASSPHRASE"
        );
    }
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}").context("write secret prompt to stderr")?;
    stderr.flush().context("flush secret prompt")?;

    let mut raw = rpassword::read_password().context("read secret without terminal echo")?;
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    Ok(ZeroizingString::from(raw))
}

/// Prompt twice with zero echo and reject empty or mismatched secrets (used for `backup create`).
pub fn prompt_secret_confirmed_no_echo(
    prompt: &str,
    confirm_prompt: &str,
) -> Result<ZeroizingString> {
    let first = prompt_secret_no_echo(prompt)?;
    if first.is_empty() {
        bail!("passphrase cannot be empty");
    }
    let second = prompt_secret_no_echo(confirm_prompt)?;
    if first.as_str() != second.as_str() {
        bail!("passphrases do not match");
    }
    Ok(first)
}

/// Resolve an optional account password from `--password-stdin` or the hidden `--password`/`YAKYU_PASSWORD` flag.
///
/// Precedence: `--password-stdin` > hidden `--password` / `YAKYU_PASSWORD` > `None`
/// (allowing callers to fall back to the saved `0o600` secret file or zero-echo TTY prompt).
pub fn resolve_cli_password(
    hidden_flag: Option<&str>,
    from_stdin: bool,
) -> Result<Option<ZeroizingString>> {
    if from_stdin {
        return Ok(Some(read_secret_from_stdin("account password", false)?));
    }
    if let Some(raw) = hidden_flag {
        return Ok(Some(ZeroizingString::from(raw.to_owned())));
    }
    Ok(None)
}

/// Resolve a backup passphrase for `backup create` or `backup restore`.
///
/// Precedence:
/// 1. `--passphrase-stdin` (single trimmed line from stdin)
/// 2. Hidden `--passphrase` / `YAKYU_PASSPHRASE` env var
/// 3. Interactive zero-echo TTY prompt (with double-entry confirmation when `confirm_on_prompt` is true)
pub fn resolve_backup_passphrase(
    hidden_flag: Option<&str>,
    from_stdin: bool,
    confirm_on_prompt: bool,
    prompt: &str,
    confirm_prompt: &str,
) -> Result<ZeroizingString> {
    if from_stdin {
        return read_secret_from_stdin("backup passphrase", false);
    }
    if let Some(raw) = hidden_flag {
        if raw.is_empty() {
            bail!("backup passphrase cannot be empty");
        }
        return Ok(ZeroizingString::from(raw.to_owned()));
    }
    if io::stdin().is_terminal() {
        if confirm_on_prompt {
            return prompt_secret_confirmed_no_echo(prompt, confirm_prompt);
        }
        let secret = prompt_secret_no_echo(prompt)?;
        if secret.is_empty() {
            bail!("backup passphrase cannot be empty");
        }
        return Ok(secret);
    }
    Err(anyhow!(
        "backup passphrase required in non-interactive mode; pass --passphrase-stdin or set YAKYU_PASSPHRASE"
    ))
}

/// Resolve an optional secret-key passphrase for `keys import-secret`.
///
/// Empty passphrases are permitted because exported OpenPGP secret keys may be unencrypted.
pub fn resolve_import_passphrase(
    hidden_flag: Option<&str>,
    from_stdin: bool,
) -> Result<ZeroizingString> {
    if from_stdin {
        return read_secret_from_stdin("secret key passphrase", true);
    }
    if let Some(raw) = hidden_flag {
        return Ok(ZeroizingString::from(raw.to_owned()));
    }
    if io::stdin().is_terminal() {
        return prompt_secret_no_echo("Secret key passphrase (leave blank if unencrypted): ");
    }
    Ok(ZeroizingString::from(String::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_secret_from_reader_trims_crlf_and_rejects_empty_when_required() {
        let mut cursor = Cursor::new(b"s3cr3t-pass\r\nsecond-line\n".as_slice());
        let secret = read_secret_from_reader(&mut cursor, "password", false).unwrap();
        assert_eq!(secret.as_str(), "s3cr3t-pass");
        assert_eq!(format!("{secret:?}"), "\"<redacted>\"");

        let mut empty_line = Cursor::new(b"\n".as_slice());
        assert!(read_secret_from_reader(&mut empty_line, "password", false).is_err());

        let mut empty_allowed = Cursor::new(b"\n".as_slice());
        let ok_empty = read_secret_from_reader(&mut empty_allowed, "passphrase", true).unwrap();
        assert!(ok_empty.is_empty());

        let mut eof = Cursor::new(b"".as_slice());
        assert!(read_secret_from_reader(&mut eof, "password", false).is_err());
    }

    #[test]
    fn mask_secret_chars_handles_ascii_and_unicode() {
        assert_eq!(mask_secret_chars(""), "");
        assert_eq!(mask_secret_chars("abc123"), "••••••");
        assert_eq!(mask_secret_chars("p@ss🔑word"), "•••••••••");
    }

    #[test]
    fn secret_field_mutations_mask_and_redact_debug() {
        let mut field = SecretField::new();
        assert!(field.is_empty());
        assert_eq!(field.masked(), "");

        field.push('h');
        field.push('i');
        field.push('!');
        assert_eq!(field.as_str(), "hi!");
        assert_eq!(field.char_len(), 3);
        assert_eq!(field.masked(), "•••");
        assert_eq!(format!("{field:?}"), "SecretField(\"<redacted>\")");

        field.pop();
        assert_eq!(field.as_str(), "hi");
        assert_eq!(field.masked(), "••");

        field.clear();
        assert!(field.is_empty());
        assert_eq!(field.masked(), "");
    }

    #[test]
    fn resolve_backup_passphrase_honors_hidden_flag_and_rejects_empty() {
        let ok = resolve_backup_passphrase(
            Some("correct-horse-battery"),
            false,
            true,
            "Backup passphrase: ",
            "Confirm passphrase: ",
        )
        .unwrap();
        assert_eq!(ok.as_str(), "correct-horse-battery");

        assert!(resolve_backup_passphrase(
            Some(""),
            false,
            false,
            "Backup passphrase: ",
            "Confirm passphrase: ",
        )
        .is_err());
    }

    #[test]
    fn resolve_cli_password_returns_none_when_omitted_and_zeroizing_when_provided() {
        assert!(resolve_cli_password(None, false).unwrap().is_none());
        let pw = resolve_cli_password(Some("hunter2"), false)
            .unwrap()
            .unwrap();
        assert_eq!(pw.as_str(), "hunter2");
    }
}
