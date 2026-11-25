//! What the calls of the stack fail with.

use std::fmt;

/// Why a call on the stack failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No route leads to the destination.
    NetworkUnreachable,
    /// The address is in use.
    AddressInUse,
    /// The address is not one the stack can use here.
    AddressNotAvailable,
    /// The interface is gone.
    Closed,
    /// The message is longer than what can be sent.
    MessageTooLong,
    /// An argument has a value the call cannot work with.
    InvalidInput,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::NetworkUnreachable => "the network is unreachable",
            Error::AddressInUse => "the address is in use",
            Error::AddressNotAvailable => "the address is not available",
            Error::Closed => "the interface is gone",
            Error::MessageTooLong => "the message is too long",
            Error::InvalidInput => "an argument has a value the call cannot work with",
        })
    }
}

impl std::error::Error for Error {}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> std::io::Error {
        use std::io::ErrorKind;
        let kind = match error {
            Error::NetworkUnreachable => ErrorKind::NetworkUnreachable,
            Error::AddressInUse => ErrorKind::AddrInUse,
            Error::AddressNotAvailable => ErrorKind::AddrNotAvailable,
            Error::Closed => ErrorKind::NotFound,
            Error::MessageTooLong | Error::InvalidInput => ErrorKind::InvalidInput,
        };
        std::io::Error::new(kind, error)
    }
}

/// What a call on the stack gives.
pub type Result<T> = std::result::Result<T, Error>;
