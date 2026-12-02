use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("signature verification failed")]
    BadSignature,
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid key material")]
    InvalidKey,
    #[error("invalid mnemonic")]
    InvalidMnemonic,
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("mls error: {0}")]
    Mls(String),
}

impl From<postcard::Error> for CryptoError {
    fn from(e: postcard::Error) -> Self {
        CryptoError::Encoding(e.to_string())
    }
}
