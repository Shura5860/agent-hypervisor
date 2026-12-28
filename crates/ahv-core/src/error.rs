use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AhvError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("failed to parse policy TOML: {0}")]
    PolicyParse(#[from] toml::de::Error),

    #[error("policy validation failed: {0}")]
    PolicyValidation(String),

    #[error("runtime error: {0}")]
    Runtime(String),

    #[error("required privilege or kernel feature unavailable: {0}")]
    UnsupportedPrivilege(String),
}
