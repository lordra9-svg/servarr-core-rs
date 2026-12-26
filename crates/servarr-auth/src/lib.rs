//! Shared authentication primitives for the Rust *arr applications.
//!
//! This crate is deliberately repository-agnostic: it owns password hashing,
//! session-token generation/hashing, credential validation, session cookie
//! formatting/parsing, and the logout same-origin check. Applications keep
//! their own persistence, revision semantics, and HTTP handlers.

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use rand::RngCore;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Default browser session lifetime in days.
pub const DEFAULT_SESSION_DAYS: i64 = 7;
/// Default browser session lifetime in seconds.
pub const DEFAULT_SESSION_MAX_AGE_SECS: i64 = 60 * 60 * 24 * DEFAULT_SESSION_DAYS;

/// Invalid credentials supplied to first-run setup or login validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("username must be between 3 and 64 characters")]
    UsernameLength,
    #[error("username must not contain whitespace")]
    UsernameWhitespace,
    #[error("password must be between 8 and 1024 characters")]
    PasswordLength,
}

/// Password hashing failed before a PHC string could be produced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("password hashing failed: {0}")]
pub struct PasswordHashError(pub String);

/// Timestamps stored for a newly created browser session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTimestamps {
    pub now: String,
    pub expires_at: String,
}

/// Validate and normalize a username for first-run setup.
pub fn validate_username(username: &str) -> Result<String, CredentialError> {
    let username = username.trim();

    if username.len() < 3 || username.len() > 64 {
        return Err(CredentialError::UsernameLength);
    }
    if username.chars().any(char::is_whitespace) {
        return Err(CredentialError::UsernameWhitespace);
    }

    Ok(username.to_string())
}

/// Validate a password for first-run setup.
pub fn validate_password(password: &str) -> Result<(), CredentialError> {
    if password.len() < 8 || password.len() > 1024 {
        return Err(CredentialError::PasswordLength);
    }
    Ok(())
}

/// Hash a password with Argon2's default PHC parameters and a fresh random salt.
pub fn hash_password(password: &str) -> Result<String, PasswordHashError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|error| PasswordHashError(error.to_string()))
}

/// Verify a password against a stored PHC hash. Malformed hashes never verify.
pub fn verify_password(password_hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };

    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Generate a 256-bit random token encoded as lowercase hexadecimal.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Hash a session or API token with SHA-256 for at-rest storage/lookup.
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Compare two byte slices without short-circuiting on the first mismatch.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Format the current UTC time as RFC 3339.
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// Compute the stored creation/expiry timestamps for a new session.
pub fn session_timestamps(now: OffsetDateTime, ttl_days: i64) -> SessionTimestamps {
    SessionTimestamps {
        now: now.format(&Rfc3339).unwrap_or_default(),
        expires_at: (now + time::Duration::days(ttl_days))
            .format(&Rfc3339)
            .unwrap_or_default(),
    }
}

/// Name of the session cookie scoped to an authentication revision.
pub fn scoped_session_cookie_name(base: &str, revision: i64) -> String {
    format!("{base}_r{revision}")
}

/// Build a `Set-Cookie` value for a browser session.
pub fn session_cookie(name: &str, token: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{name}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={DEFAULT_SESSION_MAX_AGE_SECS}{secure}"
    )
}

/// Build a `Set-Cookie` value that clears a browser session cookie.
pub fn clear_session_cookie(name: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
}

/// Extract a cookie value by exact name from a `Cookie` request header.
pub fn session_cookie_value<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    cookie_header.split(';').find_map(|cookie| {
        let (cookie_name, value) = cookie.trim().split_once('=')?;
        (cookie_name == name).then_some(value)
    })
}

/// Return true when an optional browser `Origin` matches the request `Host`.
///
/// Requests without an `Origin` header are allowed. Present origins must be
/// `http` or `https` and match the host (including port) case-insensitively.
pub fn same_origin(origin: Option<&str>, host: Option<&str>) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    let Some(host) = host else {
        return false;
    };
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }

    authority
        .trim_end_matches('/')
        .eq_ignore_ascii_case(host.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_password_hashes_created_by_argon2_0_5() {
        let hash = "$argon2id$v=19$m=19456,t=2,p=1$7ZjiRXNVm93Ku/dV+2cKBw$NOlQKKROTVvU0TluKMJGjVulFb0ISMhef55NJdM3vDA";
        assert!(verify_password(hash, "correct horse"));
        assert!(!verify_password(hash, "wrong password"));
        assert!(!verify_password("not a phc string", "correct horse"));
    }

    #[test]
    fn hash_password_round_trips_and_uses_a_fresh_salt() {
        let first = hash_password("correct horse").unwrap();
        let second = hash_password("correct horse").unwrap();
        assert_ne!(first, second);
        assert!(verify_password(&first, "correct horse"));
        assert!(verify_password(&second, "correct horse"));
        assert!(!verify_password(&first, "wrong password"));
    }

    #[test]
    fn tokens_are_hex_and_hash_deterministically() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(token, generate_token());
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn constant_time_eq_matches_only_identical_slices() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret!"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn validates_credentials_and_trims_usernames() {
        assert_eq!(validate_username("  admin  ").unwrap(), "admin");
        assert_eq!(
            validate_username("ab"),
            Err(CredentialError::UsernameLength)
        );
        assert_eq!(
            validate_username(&"a".repeat(65)),
            Err(CredentialError::UsernameLength)
        );
        assert_eq!(
            validate_username("bad name"),
            Err(CredentialError::UsernameWhitespace)
        );
        assert_eq!(validate_password("correct horse"), Ok(()));
        assert_eq!(
            validate_password("short"),
            Err(CredentialError::PasswordLength)
        );
        assert_eq!(
            validate_password(&"a".repeat(1025)),
            Err(CredentialError::PasswordLength)
        );
    }

    #[test]
    fn session_timestamps_are_rfc3339_and_ordered() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let timestamps = session_timestamps(now, DEFAULT_SESSION_DAYS);
        assert!(timestamps.now.starts_with("2023-11-14T22:13:20"));
        assert!(timestamps.expires_at.starts_with("2023-11-21T22:13:20"));
        assert!(timestamps.expires_at > timestamps.now);
    }

    #[test]
    fn cookie_helpers_format_scope_clear_and_parse_exactly() {
        assert_eq!(
            scoped_session_cookie_name("mediastack_session", 3),
            "mediastack_session_r3"
        );
        let cookie = session_cookie("arr_session", "token", false);
        assert_eq!(
            cookie,
            "arr_session=token; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800"
        );
        let secure_cookie = session_cookie("arr_session", "token", true);
        assert!(secure_cookie.ends_with("; Secure"));
        assert_eq!(
            clear_session_cookie("arr_session", false),
            "arr_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
        );
        assert!(clear_session_cookie("arr_session", true).ends_with("; Secure"));

        let header = "other=1; arr_session=token; arr_session_r0=old";
        assert_eq!(session_cookie_value(header, "arr_session"), Some("token"));
        assert_eq!(session_cookie_value(header, "arr_session_r0"), Some("old"));
        assert_eq!(session_cookie_value(header, "missing"), None);
        assert_eq!(session_cookie_value("arr_session", "arr_session"), None);
    }

    #[test]
    fn same_origin_checks_optional_origin_scheme_and_host() {
        assert!(same_origin(None, Some("example.test")));
        assert!(same_origin(
            Some("http://example.test"),
            Some("example.test")
        ));
        assert!(same_origin(
            Some("HTTPS://Example.Test:8443/"),
            Some("example.test:8443")
        ));
        assert!(!same_origin(Some("http://example.test"), None));
        assert!(!same_origin(
            Some("ftp://example.test"),
            Some("example.test")
        ));
        assert!(!same_origin(
            Some("http://example.test"),
            Some("example.test:8080")
        ));
        assert!(!same_origin(Some("not a url"), Some("example.test")));
    }
}
