use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetstormError {
    #[error("configuration file not found at `{0}`")]
    ConfigNotFound(PathBuf),

    #[error("failed to parse configuration `{path}`: {message}")]
    InvalidConfig { path: PathBuf, message: String },

    #[error("session file `{0}` could not be loaded")]
    SessionNotFound(PathBuf),

    #[error("unknown scenario `{0}`. Run `netstorm scenarios` to list available demos.")]
    UnknownScenario(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
