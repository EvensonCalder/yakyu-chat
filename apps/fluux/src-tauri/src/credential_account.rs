// @scope.file tauri.credential_account
// @hash sha256:02a13cd3646a7a3b
// @ref default native.credentials.account_key sha256:8f7ee666c5e9b9b5
// Validate bare-JID credential account keys independently of any OS keychain backend. Rejects resource JIDs, control/whitespace characters, overlong keys, and reserved storage names like last_user.

// @scope native.credentials.account_key
// @hash sha256:8f7ee666c5e9b9b5
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Validate logical credential keys without depending on an OS keychain backend.
pub fn validate_credential_account(jid: &str) -> Result<(), String> {
    let valid_parts = jid.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && !domain.is_empty() && !domain.contains('@')
    });
    if valid_parts
        && jid.len() <= 3071
        && !jid.contains('/')
        && !jid
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Ok(());
    }
    Err("Expected a bare JID".to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_credential_account;

    #[test]
    fn accepts_bare_account_jids_but_not_storage_keys_or_resource_addresses() {
        for account in [
            "alice@example.test",
            "alice+work@localhost",
            "some_name@例子.test",
        ] {
            assert!(validate_credential_account(account).is_ok(), "{account:?}");
        }
        for account in [
            "",
            "last_user",
            "@localhost",
            "alice@",
            "alice@@localhost",
            "alice@localhost/phone",
            "alice name@localhost",
        ] {
            assert!(validate_credential_account(account).is_err(), "{account:?}");
        }
    }
}
