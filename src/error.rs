//! Error types

use std::io;

/// placer's error type
#[derive(Clone, Eq, PartialEq, Debug, thiserror::Error)]
pub enum Error {
    /// Error in configuration file
    #[error("{description}")]
    Config {
        /// Description of the error
        description: String,
    },

    /// Error executing a before/after hook
    #[error("{description}")]
    Hook {
        /// Description of the error
        description: String,
    },

    /// Malformatted or otherwise invalid cryptographic key
    #[error("{description}")]
    InvalidKey {
        /// Description of the error
        description: String,
    },

    /// Input/output error
    #[error("{description}")]
    Io {
        /// Description of the error
        description: String,
    },

    /// Error with a source subprocess
    #[error("{description}")]
    Source {
        /// Description of the error
        description: String,
    },
}

impl From<io::Error> for Error {
    fn from(other: io::Error) -> Self {
        err!(Io, "{}", other)
    }
}
