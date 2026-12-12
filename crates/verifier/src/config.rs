// Copyright 2025 Irreducible Inc.
//! Specifies standard trait implementations and parameters.

use binius_core::word::Word;
use binius_field::{BinaryField, BinaryField1b, Ghash128b, Rijndael8b};
use binius_hash::{StdDigest, TranscriptSha256};
use binius_transcript::fiat_shamir::{Challenger, HasherChallenger};
use binius_utils::checked_arithmetics::checked_log_2;

// Exports the binary fields that this system uses
pub type B1 = BinaryField1b;
pub type B128 = Ghash128b;

/// The intention of this trait is to capture the moment when a StandardChallenger type is changed.
pub trait ChallengerWithName: Challenger {
	const NAME: &'static str;
}

impl ChallengerWithName for HasherChallenger<StdDigest> {
	const NAME: &'static str = "HasherChallenger<Sha256>";
}

/// The default [`binius_transcript::fiat_shamir::Challenger`] implementation.
pub type StdChallenger = HasherChallenger<StdDigest>;

impl ChallengerWithName for HasherChallenger<TranscriptSha256> {
	const NAME: &'static str = "HasherChallenger<TranscriptSha256>";
}

/// A challenger whose every hash input starts with [`binius_hash::TRANSCRIPT_TAG`].
///
/// Each hash starts from the state after the tag, so the tag costs no compression. The
/// challenges differ from those of [`StdChallenger`], and a proof verifies only under the
/// challenger it was made with.
pub type TaggedChallenger = HasherChallenger<TranscriptSha256>;

/// log2 of the number of [`Word`]s packed into one field element.
pub const LOG_WORDS_PER_ELEM: usize = checked_log_2(B128::N_BITS) - Word::LOG_BITS;

pub const PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES: [Rijndael8b; 3] = [
	Rijndael8b::new(0x2),
	Rijndael8b::new(0x4),
	Rijndael8b::new(0x10),
];

#[cfg(test)]
mod tests {
	use binius_hash::TRANSCRIPT_TAG;
	use bytes::{Buf, BufMut};
	use digest::Digest;

	use super::*;

	/// Plain SHA-256 of the transcript tag followed by `parts`.
	fn tagged(parts: &[&[u8]]) -> [u8; 32] {
		let mut hasher = StdDigest::new();
		hasher.update(TRANSCRIPT_TAG);
		for part in parts {
			hasher.update(part);
		}
		hasher.finalize().into()
	}

	#[test]
	fn test_tagged_challenger_hashes_start_with_the_tag() {
		let mut challenger = TaggedChallenger::default();
		let mut out = [0u8; 32];

		// The initial digest is the hash of the tag alone.
		let first = tagged(&[]);
		challenger.sampler().copy_to_slice(&mut out);
		assert_eq!(out, first);

		// Observing absorbs the bytes sampled so far, as a u64, then the observed data.
		challenger.observer().put_slice(b"observed");
		challenger.sampler().copy_to_slice(&mut out);
		let second = tagged(&[&first, &32u64.to_le_bytes(), b"observed"]);
		assert_eq!(out, second);

		// Sampling past a digest rehashes it, behind the tag as well.
		challenger.sampler().copy_to_slice(&mut out);
		assert_eq!(out, tagged(&[&second]));
	}
}
