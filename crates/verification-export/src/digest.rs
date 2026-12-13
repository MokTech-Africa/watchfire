use std::fmt;

use crate::Error;

/// The sum of the SHA-256 hashes of every live certificate's record, modulo
/// 2^256. A sum can be kept up as records change (take the old hash away,
/// add the new) and doesn't depend on the order they came in, so a backup
/// holding the same records always arrives at the same digest.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Digest([u8; 32]);

impl Digest {
    pub fn from_hex(hex: &str) -> Result<Self, Error> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(hex, &mut bytes).map_err(|_| Error::Malformed)?;
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn add(&mut self, hash: &str) -> Result<(), Error> {
        let other = Self::from_hex(hash)?.0;
        let mut carry = 0_u16;
        for (byte, other) in self.0.iter_mut().zip(other).rev() {
            let sum = u16::from(*byte) + u16::from(other) + carry;
            *byte = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        Ok(())
    }

    pub fn subtract(&mut self, hash: &str) -> Result<(), Error> {
        let other = Self::from_hex(hash)?.0;
        let mut borrow = 0_i16;
        for (byte, other) in self.0.iter_mut().zip(other).rev() {
            let difference = i16::from(*byte) - i16::from(other) - borrow;
            *byte = difference.rem_euclid(256).to_le_bytes()[0];
            borrow = i16::from(difference < 0);
        }
        Ok(())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Digest({})", self.hex())
    }
}
