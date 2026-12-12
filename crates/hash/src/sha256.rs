// Copyright 2024-2025 Irreducible Inc.
// Copyright 2026 The Binius Developers

//! SHA-256 leaf hashes and two-to-one compression for Merkle tree constructions.
//!
//! One block compression per node, straight through the reference implementation.
//! The batched kernels a prover wants live in the prover-side crate, not here.

use std::{fmt, marker::PhantomData, mem, sync::LazyLock};

use bytemuck::{bytes_of_mut, must_cast};
use digest::{
	Digest, FixedOutput, FixedOutputReset, HashMarker, OutputSizeUser, Reset, Update,
	block_api::BlockSizeUser,
};
use sha2::{Sha256, block_api::compress256, digest::Output};

use crate::{compress::CompressionFunction, suite::HashSuite};

/// Bytes in one SHA-256 message block.
const BLOCK_LEN: usize = 64;

/// Bytes in one SHA-256 digest.
const DIGEST_LEN: usize = 32;

/// A two-to-one compression function for SHA-256 digests.
///
/// One raw block compression of `left || right`, from a domain-separated initial state.
/// This is not a full hash of the pair: there is no padding block and no length suffix.
#[derive(Debug, Clone)]
pub struct Sha256Compression {
	/// Domain-separating initial state, standing in for the SHA-256 IV.
	initial_state: [u32; 8],
}

impl Default for Sha256Compression {
	fn default() -> Self {
		let initial_state_bytes = Sha256::digest(b"BINIUS SHA-256 COMPRESS");
		let mut initial_state = [0u32; 8];
		bytes_of_mut(&mut initial_state).copy_from_slice(&initial_state_bytes);
		Self { initial_state }
	}
}

impl Sha256Compression {
	/// The domain-separated state every compression starts from.
	///
	/// A batched implementation has to seed its lanes with exactly these words to agree with
	/// this one, so the state is part of the public contract rather than an internal detail.
	pub const fn initial_state(&self) -> &[u32; 8] {
		&self.initial_state
	}
}

impl CompressionFunction<Output<Sha256>, 2> for Sha256Compression {
	fn compress(&self, input: [Output<Sha256>; 2]) -> Output<Sha256> {
		// The two 32-byte children fill one 64-byte block exactly.
		let mut block = [0u8; BLOCK_LEN];
		block[..DIGEST_LEN].copy_from_slice(input[0].as_slice());
		block[DIGEST_LEN..].copy_from_slice(input[1].as_slice());

		let mut state = self.initial_state;
		compress256(&mut state, std::slice::from_ref(&block));

		// Native word order, not the big-endian digest order.
		// The output only has to be a fixed 32-byte function of the pair.
		must_cast::<[u32; 8], [u8; DIGEST_LEN]>(state).into()
	}
}

/// SHA-256 leaves and a SHA-256 compression function for inner nodes.
#[derive(Debug, Clone, Default)]
pub struct Sha256HashSuite;

impl HashSuite for Sha256HashSuite {
	type LeafHash = Sha256;
	type Compression = Sha256Compression;
}

/// SHA-256 initial hash values, per FIPS 180-4 section 5.3.3.
const IV: [u32; 8] = [
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Pads an ASCII label with `0xFF` bytes to one full SHA-256 block.
const fn tag_block(label: &[u8]) -> [u8; BLOCK_LEN] {
	assert!(label.len() < BLOCK_LEN, "the label must leave room for padding");
	let mut block = [0xFF; BLOCK_LEN];
	let mut i = 0;
	while i < label.len() {
		block[i] = label[i];
		i += 1;
	}
	block
}

/// The block every [`LeafSha256`] input starts with.
pub const LEAF_TAG: [u8; BLOCK_LEN] = tag_block(b"binius64/sha256/v1/merkle-leaf");

/// The block every [`TranscriptSha256`] input starts with.
pub const TRANSCRIPT_TAG: [u8; BLOCK_LEN] = tag_block(b"binius64/sha256/v1/fiat-shamir");

/// SHA-256 state after compressing [`LEAF_TAG`] from the standard initial state.
static LEAF_TAG_STATE: LazyLock<[u32; 8]> = LazyLock::new(|| {
	let mut state = IV;
	compress256(&mut state, std::slice::from_ref(&LEAF_TAG));
	state
});

/// The state a batched implementation starts each leaf from, with [`LEAF_TAG`] already absorbed.
///
/// Such an implementation must also count the tag block in the padded message length.
pub fn leaf_tag_state() -> &'static [u32; 8] {
	&LEAF_TAG_STATE
}

/// The block that every input of a [`TaggedSha256`] starts with.
pub trait Sha256Tag: 'static {
	/// An ASCII label padded with `0xFF` to one block.
	const TAG: [u8; BLOCK_LEN];

	/// A SHA-256 hasher that has already absorbed [`Self::TAG`].
	fn hasher() -> &'static Sha256;
}

/// The tag of Merkle leaf hashes, [`LEAF_TAG`].
#[derive(Debug)]
pub enum MerkleLeaf {}

impl Sha256Tag for MerkleLeaf {
	const TAG: [u8; BLOCK_LEN] = LEAF_TAG;

	fn hasher() -> &'static Sha256 {
		static HASHER: LazyLock<Sha256> = LazyLock::new(|| Sha256::new_with_prefix(LEAF_TAG));
		&HASHER
	}
}

/// The tag of Fiat–Shamir transcript hashes, [`TRANSCRIPT_TAG`].
#[derive(Debug)]
pub enum Transcript {}

impl Sha256Tag for Transcript {
	const TAG: [u8; BLOCK_LEN] = TRANSCRIPT_TAG;

	fn hasher() -> &'static Sha256 {
		static HASHER: LazyLock<Sha256> = LazyLock::new(|| Sha256::new_with_prefix(TRANSCRIPT_TAG));
		&HASHER
	}
}

/// SHA-256 with the block `T::TAG` prepended to the input.
///
/// The digest of `x` is `SHA-256(T::TAG || x)`, so any SHA-256 implementation reproduces it.
/// The hasher starts from a precomputed state after the tag, which costs no compression per
/// input, and a reset returns it to that state.
pub struct TaggedSha256<T: Sha256Tag>(Sha256, PhantomData<fn() -> T>);

/// The leaf hash of [`TaggedSha256HashSuite`].
pub type LeafSha256 = TaggedSha256<MerkleLeaf>;

/// The hash of a Fiat–Shamir challenger whose inputs all start with [`TRANSCRIPT_TAG`].
pub type TranscriptSha256 = TaggedSha256<Transcript>;

impl<T: Sha256Tag> Default for TaggedSha256<T> {
	fn default() -> Self {
		Self(T::hasher().clone(), PhantomData)
	}
}

impl<T: Sha256Tag> Clone for TaggedSha256<T> {
	fn clone(&self) -> Self {
		Self(self.0.clone(), PhantomData)
	}
}

impl<T: Sha256Tag> fmt::Debug for TaggedSha256<T> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("TaggedSha256 { .. }")
	}
}

impl<T: Sha256Tag> HashMarker for TaggedSha256<T> {}

impl<T: Sha256Tag> Update for TaggedSha256<T> {
	fn update(&mut self, data: &[u8]) {
		Update::update(&mut self.0, data);
	}
}

impl<T: Sha256Tag> OutputSizeUser for TaggedSha256<T> {
	type OutputSize = <Sha256 as OutputSizeUser>::OutputSize;
}

impl<T: Sha256Tag> BlockSizeUser for TaggedSha256<T> {
	type BlockSize = <Sha256 as BlockSizeUser>::BlockSize;
}

impl<T: Sha256Tag> FixedOutput for TaggedSha256<T> {
	fn finalize_into(self, out: &mut Output<Self>) {
		FixedOutput::finalize_into(self.0, out);
	}
}

impl<T: Sha256Tag> Reset for TaggedSha256<T> {
	fn reset(&mut self) {
		*self = Self::default();
	}
}

impl<T: Sha256Tag> FixedOutputReset for TaggedSha256<T> {
	fn finalize_into_reset(&mut self, out: &mut Output<Self>) {
		FixedOutput::finalize_into(mem::take(self).0, out);
	}
}

/// Tagged SHA-256 leaves and the SHA-256 compression function for inner nodes.
///
/// Every leaf input starts with [`LEAF_TAG`], so no leaf input equals a SHA-256 input that does
/// not start with that block, such as the 32-byte digest that challenge expansion rehashes.
#[derive(Debug, Clone, Default)]
pub struct TaggedSha256HashSuite;

impl HashSuite for TaggedSha256HashSuite {
	type LeafHash = LeafSha256;
	type Compression = Sha256Compression;
}

#[cfg(test)]
mod tests {
	use rand::{Rng, SeedableRng, rngs::StdRng};

	use super::*;

	#[test]
	fn test_compression_matches_known_answer() {
		// The compression emits its state in native word order, not the big-endian digest order.
		// A Merkle path committed under one order does not verify under the other, so the
		// convention is pinned here by a vector computed from FIPS 180-4 directly.
		//
		// Left child all zero, right child the bytes 0..32, under the domain-separated state.
		let left: Output<Sha256> = [0u8; DIGEST_LEN].into();
		let right: Output<Sha256> = std::array::from_fn::<u8, DIGEST_LEN, _>(|i| i as u8).into();

		let got = Sha256Compression::default().compress([left, right]);

		let want = "4731c4e3a3190d19dace68db5752af1b4ecf26305e75e85db86217662bbeff74";
		let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
		assert_eq!(got_hex, want, "the compression byte order changed");
	}

	#[test]
	fn test_compression_is_one_block_from_the_domain_state() {
		let mut rng = StdRng::seed_from_u64(0);
		let compression = Sha256Compression::default();

		// Invariant: the compression is one raw block of `left || right` from the fixed state.
		for _ in 0..64 {
			let mut left = Output::<Sha256>::default();
			let mut right = Output::<Sha256>::default();
			rng.fill_bytes(&mut left);
			rng.fill_bytes(&mut right);

			let got = compression.compress([left, right]);

			let mut block = [0u8; BLOCK_LEN];
			block[..DIGEST_LEN].copy_from_slice(&left);
			block[DIGEST_LEN..].copy_from_slice(&right);
			let mut want = *compression.initial_state();
			compress256(&mut want, std::slice::from_ref(&block));

			assert_eq!(got.as_slice(), must_cast::<[u32; 8], [u8; DIGEST_LEN]>(want));
		}
	}

	fn check_tagged_hash_is_sha256_of_tag_and_input<T: Sha256Tag>(seed: u64) {
		let mut rng = StdRng::seed_from_u64(seed);

		// Invariant: the tagged digest equals plain SHA-256 over the tag block and the input,
		// for inputs that pad into one or two final blocks and across reuse after a reset.
		let mut hasher = TaggedSha256::<T>::default();
		for len in [0usize, 1, 32, 55, 56, 64, 100, 128, 300] {
			let mut input = vec![0u8; len];
			rng.fill_bytes(&mut input);

			let mut prefixed = T::TAG.to_vec();
			prefixed.extend_from_slice(&input);
			let want = <Sha256 as Digest>::digest(&prefixed);

			assert_eq!(<TaggedSha256<T> as Digest>::digest(&input), want, "one-shot, {len} bytes");
			Digest::update(&mut hasher, &input);
			assert_eq!(Digest::finalize_reset(&mut hasher), want, "after reset, {len} bytes");
		}
	}

	#[test]
	fn test_tagged_leaf_hash_is_sha256_of_tag_and_leaf() {
		check_tagged_hash_is_sha256_of_tag_and_input::<MerkleLeaf>(1);
	}

	#[test]
	fn test_tagged_transcript_hash_is_sha256_of_tag_and_input() {
		check_tagged_hash_is_sha256_of_tag_and_input::<Transcript>(2);
	}

	#[test]
	fn test_leaf_tag_state_is_one_block_from_the_iv() {
		let mut want = IV;
		compress256(&mut want, std::slice::from_ref(&LEAF_TAG));
		assert_eq!(*leaf_tag_state(), want);
		assert_eq!(&LEAF_TAG[..30], b"binius64/sha256/v1/merkle-leaf");
		assert!(LEAF_TAG[30..].iter().all(|&b| b == 0xFF));
	}

	#[test]
	fn test_tags_are_padded_labels() {
		assert_eq!(&TRANSCRIPT_TAG[..30], b"binius64/sha256/v1/fiat-shamir");
		assert!(TRANSCRIPT_TAG[30..].iter().all(|&b| b == 0xFF));
		assert_ne!(LEAF_TAG, TRANSCRIPT_TAG);
	}
}
