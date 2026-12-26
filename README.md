# servarr-core-rs

Shared MIT-licensed, clean-room Rust primitives for the Rust *arr applications
(`prowlarr-rs`, `sonarr-rs`, `lidarr-rs`, `radarr-rs`, `readarr-rs`, and
`mediastack-rs`).

The workspace currently contains two small libraries:

- `servarr-auth`: Argon2 password hashing/verification, credential validation,
  session-token generation and SHA-256 token hashing, constant-time comparison,
  RFC 3339 session timestamps, session cookie formatting/parsing, and the
  logout `Origin`/`Host` same-origin check.
- `servarr-secret`: the `********` masked-secret placeholder and helpers used
  to preserve stored API keys when an update submits the masked value.

Persistence, authentication revisions, repository traits, and HTTP handlers
stay in each application. The shared crates only own behavior that must stay
identical across applications.

## Usage

```toml
[dependencies]
servarr-auth = { git = "https://github.com/lordra9-svg/servarr-core-rs", rev = "<commit>" }
servarr-secret = { git = "https://github.com/lordra9-svg/servarr-core-rs", rev = "<commit>" }
```

```rust
use servarr_auth::{hash_password, validate_password, verify_password};

validate_password(password)?;
let hash = hash_password(password)?;
assert!(verify_password(&hash, password));
```

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo build --workspace --release
```

## License

MIT. This project is clean-room and does not copy GPL-3 source code.
