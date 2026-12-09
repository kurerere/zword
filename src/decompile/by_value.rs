//! Lists kept for each value of a function (its readers, mostly), built
//! once and then only read.
//!
//! The entries are gathered as pairs in the order they are found and then
//! laid out in one table indexed by value: a function costs a few
//! allocations rather than a map entry and a list per value. The list of a
//! value keeps the order its entries were found in.

use super::hir::ValueId;

#[derive(Debug, Clone)]
pub(crate) struct ByValue<T> {
    /// The pairs of a value and one entry, as found; emptied by `settle`.
    found: Vec<(ValueId, T)>,
    /// Where the entries of each value start in `entries`.
    starts: Vec<u32>,
    /// How many entries each value has.
    counts: Vec<u32>,
    entries: Vec<T>,
}

impl<T> Default for ByValue<T> {
    fn default() -> Self {
        Self {
            found: Vec::new(),
            starts: Vec::new(),
            counts: Vec::new(),
            entries: Vec::new(),
        }
    }
}

impl<T: Copy + PartialEq> ByValue<T> {
    /// Add `entry` to the list of `value`. The lists are read after
    /// [`Self::settle`] or [`Self::settle_unique`].
    pub(crate) fn push(&mut self, value: ValueId, entry: T) {
        self.found.push((value, entry));
    }

    /// Lay the lists out by value.
    pub(crate) fn settle(&mut self) {
        self.lay_out(false);
    }

    /// Lay the lists out by value, keeping the first of equal entries of
    /// one value.
    pub(crate) fn settle_unique(&mut self) {
        self.lay_out(true);
    }

    fn lay_out(&mut self, unique: bool) {
        let found = std::mem::take(&mut self.found);
        let Some(&(_, filler)) = found.first() else {
            return;
        };
        let values = found
            .iter()
            .map(|&(value, _)| value as usize + 1)
            .fold(0, usize::max);
        let mut starts = vec![0u32; values];
        for &(value, _) in &found {
            starts[value as usize] += 1;
        }
        let mut next = 0u32;
        for start in &mut starts {
            let count = *start;
            *start = next;
            next += count;
        }
        let mut counts = vec![0u32; values];
        let mut entries = vec![filler; found.len()];
        for (value, entry) in found {
            let start = starts[value as usize] as usize;
            let count = &mut counts[value as usize];
            let end = start + *count as usize;
            if !unique || !entries[start..end].contains(&entry) {
                entries[end] = entry;
                *count += 1;
            }
        }
        self.starts = starts;
        self.counts = counts;
        self.entries = entries;
    }

    /// The entries of `value`; none for a value that was given none.
    pub(crate) fn of(&self, value: ValueId) -> &[T] {
        let index = value as usize;
        match (self.starts.get(index), self.counts.get(index)) {
            (Some(&start), Some(&count)) => {
                &self.entries[start as usize..start as usize + count as usize]
            }
            _ => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_keep_the_order_found_and_values_without_entries_have_none() {
        let mut lists: ByValue<u32> = ByValue::default();
        assert!(lists.of(0).is_empty());
        for (value, entry) in [(3, 30), (1, 10), (3, 31), (1, 10), (3, 30), (7, 70)] {
            lists.push(value, entry);
        }
        let mut unique = lists.clone();
        lists.settle();
        assert_eq!(lists.of(3), [30, 31, 30]);
        assert_eq!(lists.of(1), [10, 10]);
        assert_eq!(lists.of(7), [70]);
        assert!(lists.of(0).is_empty() && lists.of(2).is_empty() && lists.of(8).is_empty());
        unique.settle_unique();
        assert_eq!(unique.of(3), [30, 31]);
        assert_eq!(unique.of(1), [10]);
        assert_eq!(unique.of(7), [70]);
        let mut empty: ByValue<u32> = ByValue::default();
        empty.settle();
        assert!(empty.of(0).is_empty());
    }
}
