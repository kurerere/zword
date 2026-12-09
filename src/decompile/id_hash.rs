//! A fast hasher for the maps the pipeline keys by its own identifiers.
//!
//! Values, blocks, instructions, origins, variables and tree nodes are
//! numbered densely from zero as a function is built: the input chooses how
//! many there are, not which numbers they get. Hashing such a key with the
//! default SipHash costs more than the lookup it serves, so these maps use
//! one multiply per word instead (the multiply-rotate scheme `types::pdb`
//! uses for type indices). Maps keyed by addresses, constants or names read
//! from the input keep the default hasher, so crafted collisions cannot
//! make them quadratic.
//!
//! One identifier, alone or with a tag of a few values (a width, a flag),
//! is a safe key: the input decides which identifiers a map holds, but to
//! put `m` of them in one bucket it must number some `m * m` things, so the
//! lookups cost no more than the function already did. Two identifiers the
//! input pairs freely (an edge between two blocks, an address value with an
//! instruction, a list of operands) are not: among the pairs it can build
//! enough share a bucket to make the map quadratic in the function's size.
//! Those maps keep the default hasher as well.
//!
//! No result may depend on the order a map of either kind is walked in: the
//! default hasher's order changes from run to run, this one's does not.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

/// A map keyed by identifiers the pipeline numbered itself.
pub type IdMap<K, V> = HashMap<K, V, BuildHasherDefault<IdHasher>>;
/// A set of identifiers the pipeline numbered itself.
pub type IdSet<K> = HashSet<K, BuildHasherDefault<IdHasher>>;

/// Type checks for the tests that hold a map or set keyed by what the
/// input shapes to the randomly keyed default hasher.
#[cfg(test)]
pub(crate) fn randomly_keyed_map<K, V>(_: &HashMap<K, V, std::collections::hash_map::RandomState>) {
}
#[cfg(test)]
pub(crate) fn randomly_keyed_set<K>(_: &HashSet<K, std::collections::hash_map::RandomState>) {}

#[derive(Debug, Default, Clone, Copy)]
pub struct IdHasher(u64);

impl IdHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            self.add(u64::from_le_bytes(word));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            word[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(word) ^ ((rest.len() as u64) << 56));
        }
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.add(u64::from(value));
    }

    #[inline]
    fn write_u16(&mut self, value: u16) {
        self.add(u64::from(value));
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.add(u64::from(value));
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        // A table takes its index from the low bits, where a product has
        // its weakest ones: fold the high half in.
        self.0 ^ (self.0 >> 32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::BuildHasher;

    #[test]
    fn dense_identifiers_spread_over_the_low_bits() {
        // 4096 consecutive identifiers, and 4096 pairs of small ones, in a
        // table of 8192 slots: no slot may take more than a handful.
        let build = BuildHasherDefault::<IdHasher>::default();
        let mut slots = vec![0u32; 8192];
        for id in 0u32..4096 {
            slots[(build.hash_one(id) & 8191) as usize] += 1;
        }
        assert!(
            slots.iter().all(|&count| count <= 8),
            "{:?}",
            slots.iter().max()
        );
        let mut pairs = vec![0u32; 8192];
        for a in 0u32..64 {
            for b in 0u32..64 {
                pairs[(build.hash_one((a, b)) & 8191) as usize] += 1;
            }
        }
        assert!(
            pairs.iter().all(|&count| count <= 8),
            "{:?}",
            pairs.iter().max()
        );
    }

    #[test]
    fn a_map_holds_what_was_put_in() {
        let mut map: IdMap<u32, u32> = IdMap::default();
        for id in 0..10_000u32 {
            map.insert(id, id * 3);
        }
        assert_eq!(map.len(), 10_000);
        assert!((0..10_000u32).all(|id| map.get(&id) == Some(&(id * 3))));
        let set: IdSet<(u32, u16)> = (0..1000u32).map(|id| (id, id as u16)).collect();
        assert!(set.contains(&(999, 999)) && !set.contains(&(999, 1)));
    }
}
