// SPDX-License-Identifier: CC0-1.0

//! The BLAKE2b hardfork's unified signature hash.
//!
//! A signature opts in by setting [`SIGHASH_UNIFIED`] (0x20) in its hash type, so `SIGHASH_ALL`
//! becomes 0x21. The message is defined by `SignatureHashUnified` in Bitcoin Knots
//! v29.4.2.knots20260508, `src/script/interpreter.cpp`, and this port is checked against that
//! release's `src/test/data/unified_sighash.json`.

use core::fmt;

use hashes::{sha256, sha256t_hash_newtype, Hash};
use io::Write;

use super::{Annex, SighashCache, SigningDataError};
use crate::consensus::Encodable;
use crate::internal_macros::write_err;
use crate::prelude::*;
use crate::taproot::TapLeafHash;
use crate::{transaction, Script, Transaction, TxOut};

/// The opt-in bit. `SIGHASH_ALL | SIGHASH_UNIFIED` is 0x21.
pub const SIGHASH_UNIFIED: u32 = 0x20;

const SIGHASH_ALL: u32 = 0x01;
const SIGHASH_NONE: u32 = 0x02;
const SIGHASH_SINGLE: u32 = 0x03;
const SIGHASH_ANYONECANPAY: u32 = 0x80;

sha256t_hash_newtype! {
    pub struct UnifiedSighashTag = hash_str("UnifiedSighash");

    /// Tagged hash with tag \"UnifiedSighash\", the message signed under the unified sighash.
    #[hash_newtype(forward)]
    pub struct UnifiedSighash(_);
}

impl_message_from_hash!(UnifiedSighash);

/// The input being signed, and the context its script type commits to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum UnifiedSpend<'s> {
    /// Bare and P2SH inputs (Knots `SigVersion::BASE`, script type 0).
    Base {
        /// The script being executed.
        script_code: &'s Script,
    },
    /// Segwit v0 inputs (`SigVersion::WITNESS_V0`, script type 1).
    WitnessV0 {
        /// The script code, as BIP143 defines it.
        script_code: &'s Script,
    },
    /// Taproot key path (`SigVersion::TAPROOT`, script type 2).
    TaprootKey {
        /// The annex, if the witness has one.
        annex: Option<Annex<'s>>,
    },
    /// Taproot script path (`SigVersion::TAPSCRIPT`, script type 3).
    TaprootScript {
        /// The annex, if the witness has one.
        annex: Option<Annex<'s>>,
        /// Hash of the leaf being executed.
        leaf_hash: TapLeafHash,
        /// Position of the last executed `OP_CODESEPARATOR`, or `0xFFFFFFFF` if none.
        code_separator_pos: u32,
    },
}

/// Error computing a unified sighash.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnifiedError {
    /// Index out of bounds when accessing transaction input vector.
    InputsIndex(transaction::InputsIndexError),
    /// The message commits to every spent output, so all of them are required.
    PrevoutsSize {
        /// Number of transaction inputs.
        inputs: usize,
        /// Number of spent outputs given.
        prevouts: usize,
    },
    /// The hash type does not have [`SIGHASH_UNIFIED`] set.
    NotOptedIn(u32),
    /// A taproot hash type that BIP341 does not define.
    InvalidSighashType(u32),
    /// `SIGHASH_SINGLE` with no output at the input's index.
    SingleMissingOutput {
        /// Input index.
        input_index: usize,
        /// Length of the output vector.
        outputs_length: usize,
    },
}

impl fmt::Display for UnifiedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use UnifiedError::*;

        match *self {
            InputsIndex(ref e) => write_err!(f, "inputs index"; e),
            PrevoutsSize { inputs, prevouts } =>
                write!(f, "{} spent outputs given for {} inputs", prevouts, inputs),
            NotOptedIn(t) => write!(f, "hash type {:#x} does not opt in to the unified sighash", t),
            InvalidSighashType(t) => write!(f, "invalid taproot sighash type {:#x}", t),
            SingleMissingOutput { input_index, outputs_length } => write!(
                f,
                "sighash single requires an output at the same index as the input \
                 (input index: {}, outputs length: {})",
                input_index, outputs_length
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for UnifiedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            UnifiedError::InputsIndex(ref e) => Some(e),
            _ => None,
        }
    }
}

impl From<transaction::InputsIndexError> for UnifiedError {
    fn from(e: transaction::InputsIndexError) -> Self { Self::InputsIndex(e) }
}

impl<R: Borrow<Transaction>> SighashCache<R> {
    /// Encodes the unified signing data into a given object implementing the [`io::Write`] trait.
    ///
    /// `prevouts` must hold the output spent by every input, in input order.
    pub fn unified_encode_signing_data_to<W: Write + ?Sized, T: Borrow<TxOut>>(
        &mut self,
        writer: &mut W,
        input_index: usize,
        prevouts: &[T],
        spend: UnifiedSpend,
        sighash_type: u32,
    ) -> Result<(), SigningDataError<UnifiedError>> {
        let txin = self.tx.borrow().tx_in(input_index).map_err(SigningDataError::sighash)?;
        let (prevout, sequence) = (txin.previous_output, txin.sequence);
        let taproot = matches!(spend, UnifiedSpend::TaprootKey { .. } | UnifiedSpend::TaprootScript { .. });

        // Every spent output is committed to on every script type, not just taproot.
        let inputs = self.tx.borrow().input.len();
        if prevouts.len() != inputs {
            return Err(SigningDataError::Sighash(UnifiedError::PrevoutsSize {
                inputs,
                prevouts: prevouts.len(),
            }));
        }

        // This message is only defined for signatures that opted in.
        if sighash_type & SIGHASH_UNIFIED == 0 {
            return Err(SigningDataError::Sighash(UnifiedError::NotOptedIn(sighash_type)));
        }
        // Bare, P2SH and segwit v0 keep the legacy reading: SINGLE and NONE by their low bits,
        // everything else as ALL. Taproot keeps BIP341's: undefined hash types are refused.
        let output_type = sighash_type & 0x1f;
        if taproot {
            if sighash_type & !(0x1f | SIGHASH_ANYONECANPAY | SIGHASH_UNIFIED) != 0
                || !(output_type == SIGHASH_ALL
                    || output_type == SIGHASH_NONE
                    || output_type == SIGHASH_SINGLE)
            {
                return Err(SigningDataError::Sighash(UnifiedError::InvalidSighashType(
                    sighash_type,
                )));
            }
        }
        let anyone_can_pay = sighash_type & SIGHASH_ANYONECANPAY != 0;

        // Domain-separates the script types.
        let script_type: u8 = match spend {
            UnifiedSpend::Base { .. } => 0,
            UnifiedSpend::WitnessV0 { .. } => 1,
            UnifiedSpend::TaprootKey { .. } => 2,
            UnifiedSpend::TaprootScript { .. } => 3,
        };

        // epoch, then the hash type as the one byte the signature carries.
        0u8.consensus_encode(writer)?;
        (sighash_type as u8).consensus_encode(writer)?;

        // Transaction level data. The locktime is committed to as five bytes; the fifth is zero.
        self.tx.borrow().version.consensus_encode(writer)?;
        self.tx.borrow().lock_time.consensus_encode(writer)?;
        0u8.consensus_encode(writer)?;
        if !anyone_can_pay {
            self.common_cache().prevouts.consensus_encode(writer)?;
            self.taproot_cache(prevouts).amounts.consensus_encode(writer)?;
            self.taproot_cache(prevouts).script_pubkeys.consensus_encode(writer)?;
            self.common_cache().sequences.consensus_encode(writer)?;
        }
        if output_type != SIGHASH_NONE && output_type != SIGHASH_SINGLE {
            self.common_cache().outputs.consensus_encode(writer)?;
        }

        // Where BIP341 writes its spend type.
        script_type.consensus_encode(writer)?;

        // Data about the input being signed. Its position is not committed to under ANYONECANPAY.
        if anyone_can_pay {
            prevout.consensus_encode(writer)?;
            prevouts[input_index].borrow().consensus_encode(writer)?;
            sequence.consensus_encode(writer)?;
        } else {
            (input_index as u32).consensus_encode(writer)?;
        }

        match spend {
            UnifiedSpend::Base { script_code } | UnifiedSpend::WitnessV0 { script_code } => {
                script_code.consensus_encode(writer)?;
            }
            UnifiedSpend::TaprootKey { ref annex } | UnifiedSpend::TaprootScript { ref annex, .. } => {
                // The annex is committed to, or it would be malleable.
                (annex.is_some() as u8).consensus_encode(writer)?;
                if let Some(annex) = annex {
                    let mut enc = sha256::Hash::engine();
                    annex.consensus_encode(&mut enc)?;
                    sha256::Hash::from_engine(enc).consensus_encode(writer)?;
                }
            }
        }

        // The single output, where BIP341 puts it.
        if output_type == SIGHASH_SINGLE {
            let outputs = &self.tx.borrow().output;
            let output = outputs.get(input_index).ok_or(SigningDataError::Sighash(
                UnifiedError::SingleMissingOutput { input_index, outputs_length: outputs.len() },
            ))?;
            let mut enc = sha256::Hash::engine();
            output.consensus_encode(&mut enc)?;
            sha256::Hash::from_engine(enc).consensus_encode(writer)?;
        }

        if let UnifiedSpend::TaprootScript { leaf_hash, code_separator_pos, .. } = spend {
            leaf_hash.as_byte_array().consensus_encode(writer)?;
            0u8.consensus_encode(writer)?; // key version
            code_separator_pos.consensus_encode(writer)?;
        }

        Ok(())
    }

    /// Computes the unified sighash.
    pub fn unified_signature_hash<T: Borrow<TxOut>>(
        &mut self,
        input_index: usize,
        prevouts: &[T],
        spend: UnifiedSpend,
        sighash_type: u32,
    ) -> Result<UnifiedSighash, UnifiedError> {
        let mut enc = UnifiedSighash::engine();
        self.unified_encode_signing_data_to(&mut enc, input_index, prevouts, spend, sighash_type)
            .map_err(SigningDataError::unwrap_sighash)?;
        Ok(UnifiedSighash::from_engine(enc))
    }
}
