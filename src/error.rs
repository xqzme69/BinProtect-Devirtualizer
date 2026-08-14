use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unable to read '{path}': {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unable to write '{path}': {source}")]
    WriteFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unable to create output directory '{path}': {source}")]
    CreateDirectory {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid PE: {0}")]
    Pe(#[from] goblin::error::Error),

    #[error("invalid protected image: {0}")]
    Malformed(String),

    #[error("unsupported input: {0}")]
    Unsupported(&'static str),

    #[error("unable to serialize analysis: {0}")]
    Json(#[from] serde_json::Error),
}
