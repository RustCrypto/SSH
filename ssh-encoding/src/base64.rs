//! Base64 support.

mod reader;
mod writer;

pub use self::{reader::Base64Reader, writer::Base64Writer};
pub use base64ct::{Base64, Base64Unpadded, Encoding, Error};

/// SSH decoder for contiguous Base64 text, constructed with [`Self::from_base64`].
pub type Base64Decoder<'i> = crate::Decoder<Base64Reader<'i>>;
