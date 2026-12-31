//! `dtnpm-app-basket`: Library target re-exporting DTN Basket Protocol primitives from `dtnpm-core`
//! and shared CLI helpers for `dtnbasket` and `dtnbasket-cli`.

use anyhow::{Result, anyhow};
use dtnpm_core::secure_fs::{DEFAULT_MAX_TOKEN_FILE_BYTES, resolve_cli_token};
use dtnpm_core::{ExposeSecret, SecretString};
use std::path::Path;

pub use dtnpm_core::basket::*;

/// Resolve an optional gRPC Bearer authentication token from an inline secret or a token file.
///
/// Rejects conflicting `--token` + `--token-file` flags, then delegates to
/// [`dtnpm_core::secure_fs::resolve_cli_token`] (non-symlink regular-file open, bounded read,
/// permissive-mode warning, and `SecretString` redaction/zeroization).
pub fn resolve_auth_token(
    token: Option<SecretString>,
    token_file: Option<&Path>,
) -> Result<Option<SecretString>> {
    let has_inline = token
        .as_ref()
        .is_some_and(|s| !s.expose_secret().trim().is_empty());
    if has_inline && token_file.is_some() {
        return Err(anyhow!(
            "Cannot specify both --token (or DTN_HDY_TOKEN) and --token-file"
        ));
    }
    resolve_cli_token(token, token_file, DEFAULT_MAX_TOKEN_FILE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_auth_token_inline_and_file() -> Result<()> {
        assert!(resolve_auth_token(None, None)?.is_none());

        let inline = resolve_auth_token(Some(SecretString::from("  my-token \n")), None)?;
        assert_eq!(
            inline.as_ref().map(ExposeSecret::expose_secret),
            Some("my-token")
        );
        let dbg_inline = format!("{inline:?}");
        assert!(!dbg_inline.contains("my-token"));
        assert!(dbg_inline.contains("REDACTED"));

        assert!(resolve_auth_token(Some(SecretString::from("   ")), None)?.is_none());

        let dir = tempfile::tempdir()?;
        let tok_path = dir.path().join("token.txt");
        std::fs::write(&tok_path, "file-secret-token\n")?;
        let from_file = resolve_auth_token(None, Some(&tok_path))?;
        assert_eq!(
            from_file.as_ref().map(ExposeSecret::expose_secret),
            Some("file-secret-token")
        );

        let empty_path = dir.path().join("empty.txt");
        std::fs::write(&empty_path, "   \n")?;
        assert!(resolve_auth_token(None, Some(&empty_path)).is_err());

        let oversized_path = dir.path().join("oversized.txt");
        std::fs::write(&oversized_path, "x".repeat(4097))?;
        assert!(resolve_auth_token(None, Some(&oversized_path)).is_err());

        assert!(resolve_auth_token(Some(SecretString::from("inline")), Some(&tok_path)).is_err());

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&tok_path, &link_path)?;
            assert!(resolve_auth_token(None, Some(&link_path)).is_err());
        }

        Ok(())
    }
}
