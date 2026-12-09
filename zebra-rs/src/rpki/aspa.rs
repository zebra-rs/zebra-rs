//! The ASPA table: the providers each customer AS names
//! (draft-ietf-sidrops-aspa-verification §5.3, draft-ietf-sidrops-8210bis
//! §5.12 and §10).
//!
//! A source — a cache, or the local configuration — has one record for a
//! customer AS at most: the set of its provider ASes (SPAS). What is in
//! effect for the customer is the union of what every source has for it
//! (U-SPAS), and "if a U-SPAS includes an AS 0 and one or more other AS
//! numbers, then the AS 0 is removed" (aspa-verification §5.3).
//!
//! A customer AS no source has a record for is not in the table. That
//! is not what a record of AS 0 alone says: the first has made no
//! statement about its providers, the second states that it has none.

use std::collections::BTreeMap;
use std::sync::Arc;

use smallvec::SmallVec;

use super::table::Sources;

/// A set of provider ASes: in increasing order, no AS twice, and never
/// empty.
pub type Providers = Arc<[u32]>;

/// What the sources say of one customer AS. Never held with no source:
/// the last source to go removes it.
#[derive(Debug, Clone)]
struct Record {
    /// What each source gave, by the source's bit.
    given: SmallVec<[(Sources, Providers); 1]>,
    /// The union of those, without AS 0 when another AS is in it.
    effective: Providers,
}

/// `providers` in increasing order, each AS once.
fn ordered(providers: &[u32]) -> Vec<u32> {
    let mut out = providers.to_vec();
    out.sort_unstable();
    out.dedup();
    out
}

/// AS 0 is a provider of nobody: it is in a set to say that there is no
/// other. A set that names another AS has no place for it.
fn without_as_zero(mut set: Vec<u32>) -> Vec<u32> {
    if set.len() > 1 && set[0] == 0 {
        set.remove(0);
    }
    set
}

/// The set in effect for a customer AS whose sources gave `given`.
fn effective(given: &[(Sources, Providers)]) -> Providers {
    let all: Vec<u32> = given
        .iter()
        .flat_map(|(_, providers)| providers.iter().copied())
        .collect();
    without_as_zero(ordered(&all)).into()
}

/// Every ASPA record in effect, by customer AS.
#[derive(Default, Clone)]
pub struct AspaTable {
    records: BTreeMap<u32, Record>,
}

impl AspaTable {
    /// `source` now names `providers` for `customer`, in the place of
    /// what it named for it before (8210bis §5.12: an announcement
    /// "replaces the previous one"). With no provider it names none, as
    /// after [`Self::remove`]. True when the set in effect for the
    /// customer is no longer the same.
    pub fn set(&mut self, customer: u32, source: Sources, providers: &[u32]) -> bool {
        let providers: Providers = without_as_zero(ordered(providers)).into();
        if providers.is_empty() {
            return self.remove(customer, source);
        }
        let Some(record) = self.records.get_mut(&customer) else {
            self.records.insert(
                customer,
                Record {
                    given: SmallVec::from_elem((source, providers.clone()), 1),
                    effective: providers,
                },
            );
            return true;
        };
        match record.given.iter_mut().find(|(held, _)| *held == source) {
            Some((_, held)) if *held == providers => return false,
            Some((_, held)) => *held = providers,
            None => {
                record.given.push((source, providers));
                record.given.sort_unstable_by_key(|(source, _)| *source);
            }
        }
        let now = effective(&record.given);
        let changed = now != record.effective;
        record.effective = now;
        changed
    }

    /// `source` has no record for `customer` any more. True when the
    /// set in effect for the customer is no longer the same, or is no
    /// more.
    pub fn remove(&mut self, customer: u32, source: Sources) -> bool {
        let Some(record) = self.records.get_mut(&customer) else {
            return false;
        };
        let before = record.given.len();
        record.given.retain(|(held, _)| *held != source);
        if record.given.len() == before {
            return false;
        }
        if record.given.is_empty() {
            self.records.remove(&customer);
            return true;
        }
        let now = effective(&record.given);
        let changed = now != record.effective;
        record.effective = now;
        changed
    }

    /// What `source` itself names for `customer`, if it has a record.
    pub fn given(&self, customer: u32, source: Sources) -> Option<&[u32]> {
        self.records.get(&customer).and_then(|record| {
            record
                .given
                .iter()
                .find(|(held, _)| *held == source)
                .map(|(_, providers)| &**providers)
        })
    }

    /// The customer ASes `source` has a record for, in increasing order.
    pub fn held_by(&self, source: Sources) -> impl Iterator<Item = u32> + '_ {
        self.records
            .iter()
            .filter(move |(_, record)| record.given.iter().any(|(held, _)| *held == source))
            .map(|(customer, _)| *customer)
    }

    /// How many customer ASes a record is in effect for.
    pub fn customers(&self) -> usize {
        self.records.len()
    }

    /// Every record in effect, by customer AS in increasing order.
    pub fn iter(&self) -> impl Iterator<Item = Entry<'_>> + '_ {
        self.records
            .iter()
            .map(|(customer, record)| Entry::new(*customer, record))
    }

    /// The record in effect for `customer`, or `None` when no source has
    /// one for it.
    pub fn get(&self, customer: u32) -> Option<Entry<'_>> {
        self.records
            .get(&customer)
            .map(|record| Entry::new(customer, record))
    }
}

/// One record in effect.
pub struct Entry<'a> {
    pub customer: u32,
    /// The providers in effect. AS 0 is among them only alone.
    pub providers: &'a [u32],
    record: &'a Record,
}

impl<'a> Entry<'a> {
    fn new(customer: u32, record: &'a Record) -> Self {
        Self {
            customer,
            providers: &record.effective,
            record,
        }
    }

    /// Every source that has a record for the customer, as one set of
    /// bits.
    pub fn sources(&self) -> Sources {
        self.record
            .given
            .iter()
            .fold(0, |all, (source, _)| all | source)
    }

    /// What each source gave, lowest source bit first.
    pub fn given(&self) -> impl Iterator<Item = (Sources, &'a [u32])> + 'a {
        self.record
            .given
            .iter()
            .map(|(source, providers)| (*source, &**providers))
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::SOURCE_STATIC;
    use super::*;

    const A: Sources = 1;
    const B: Sources = 2;

    /// The providers in effect for `customer`.
    fn providers(table: &AspaTable, customer: u32) -> Option<Vec<u32>> {
        table.get(customer).map(|entry| entry.providers.to_vec())
    }

    fn listed(table: &AspaTable) -> Vec<(u32, Vec<u32>)> {
        table
            .iter()
            .map(|entry| (entry.customer, entry.providers.to_vec()))
            .collect()
    }

    #[test]
    fn a_customer_no_source_names_is_not_in_the_table() {
        let mut table = AspaTable::default();
        assert_eq!(providers(&table, 64496), None);
        assert_eq!(table.customers(), 0);
        assert!(table.get(64496).is_none());
        // Taking away what is not there changes nothing.
        assert!(!table.remove(64496, A));

        assert!(table.set(64496, A, &[64497, 64498]));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498]));
        assert_eq!(providers(&table, 64497), None);
        assert_eq!(table.customers(), 1);
    }

    /// 8210bis §5.12: an announcement "replaces the previous one".
    #[test]
    fn a_source_has_one_record_for_a_customer() {
        let mut table = AspaTable::default();
        assert!(table.set(64496, A, &[64497, 64498]));
        // The same again is no change.
        assert!(!table.set(64496, A, &[64497, 64498]));
        // Another list takes its place whole: 64497 is gone.
        assert!(table.set(64496, A, &[64498, 64499]));
        assert_eq!(providers(&table, 64496), Some(vec![64498, 64499]));
        assert_eq!(table.given(64496, A), Some(&[64498, 64499][..]));
        assert_eq!(table.customers(), 1);

        assert!(table.remove(64496, A));
        assert_eq!(providers(&table, 64496), None);
        assert_eq!(table.customers(), 0);
        assert!(!table.remove(64496, A));
    }

    /// 8210bis §10, aspa-verification §5.3: the union over the sources.
    #[test]
    fn what_is_in_effect_is_the_union_of_the_sources() {
        let mut table = AspaTable::default();
        assert!(table.set(64496, A, &[64497, 64498]));
        // A second source that adds an AS changes the set; one that
        // adds none does not.
        assert!(table.set(64496, B, &[64498, 64499]));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498, 64499]));
        assert!(!table.set(64496, SOURCE_STATIC, &[64497]));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498, 64499]));
        assert_eq!(table.customers(), 1);

        // Each source's own list is kept apart.
        assert_eq!(table.given(64496, A), Some(&[64497, 64498][..]));
        assert_eq!(table.given(64496, B), Some(&[64498, 64499][..]));
        assert_eq!(table.given(64496, SOURCE_STATIC), Some(&[64497][..]));
        let entry = table.get(64496).unwrap();
        assert_eq!(entry.sources(), A | B | SOURCE_STATIC);
        let given: Vec<(Sources, Vec<u32>)> = entry
            .given()
            .map(|(source, providers)| (source, providers.to_vec()))
            .collect();
        assert_eq!(
            given,
            [
                (A, vec![64497, 64498]),
                (B, vec![64498, 64499]),
                (SOURCE_STATIC, vec![64497]),
            ]
        );

        // Lowest source bit first, in whatever order they came.
        let mut other = AspaTable::default();
        assert!(other.set(64496, SOURCE_STATIC, &[64497]));
        assert!(other.set(64496, B, &[64498, 64499]));
        // A names nothing the two before it did not.
        assert!(!other.set(64496, A, &[64497, 64498]));
        let order: Vec<Sources> = other
            .get(64496)
            .unwrap()
            .given()
            .map(|(source, _)| source)
            .collect();
        assert_eq!(order, [A, B, SOURCE_STATIC]);

        // A source that goes takes what only it named: 64499 was B's
        // alone, 64498 was A's too.
        assert!(table.remove(64496, B));
        // Gone once: again, it has no record to take.
        assert!(!table.remove(64496, B));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498]));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498]));
        // The static record named nothing A does not.
        assert!(!table.remove(64496, SOURCE_STATIC));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498]));
        assert_eq!(table.get(64496).unwrap().sources(), A);
        // The last source to go takes the record.
        assert!(table.remove(64496, A));
        assert!(table.get(64496).is_none());
    }

    /// "If a U-SPAS includes an AS 0 and one or more other AS numbers,
    /// then the AS 0 is removed" (aspa-verification §5.3).
    #[test]
    fn as_zero_is_in_effect_only_alone() {
        let mut table = AspaTable::default();
        assert!(table.set(64496, A, &[0]));
        // A record: the customer states that it has no provider.
        assert_eq!(providers(&table, 64496), Some(vec![0]));

        assert!(table.set(64496, B, &[64497]));
        assert_eq!(providers(&table, 64496), Some(vec![64497]));
        // What the source gave is still what it gave.
        assert_eq!(table.given(64496, A), Some(&[0][..]));

        // Back to AS 0 alone when the other source goes.
        assert!(table.remove(64496, B));
        assert_eq!(providers(&table, 64496), Some(vec![0]));

        // Two sources that both say AS 0 say it once.
        assert!(!table.set(64496, B, &[0]));
        assert_eq!(providers(&table, 64496), Some(vec![0]));
        assert!(!table.remove(64496, A));
        assert_eq!(providers(&table, 64496), Some(vec![0]));
    }

    /// A cache's list is in order by the codec's check. The table does
    /// not lean on it: the static configuration comes here too.
    #[test]
    fn a_list_is_held_in_order_with_each_as_once() {
        let mut table = AspaTable::default();
        assert!(table.set(64496, A, &[64499, 64497, 64499, 64498]));
        assert_eq!(providers(&table, 64496), Some(vec![64497, 64498, 64499]));
        assert_eq!(table.given(64496, A), Some(&[64497, 64498, 64499][..]));
        // The same set in another order is the same record.
        assert!(!table.set(64496, A, &[64498, 64499, 64497]));

        // AS 0 beside another AS in one list is not kept either.
        assert!(table.set(64500, A, &[64497, 0]));
        assert_eq!(table.given(64500, A), Some(&[64497][..]));
    }

    #[test]
    fn a_list_with_no_provider_is_no_record() {
        let mut table = AspaTable::default();
        assert!(!table.set(64496, A, &[]));
        assert_eq!(table.customers(), 0);

        assert!(table.set(64496, A, &[64497]));
        assert!(table.set(64496, A, &[]));
        assert_eq!(providers(&table, 64496), None);
        assert_eq!(table.customers(), 0);
    }

    #[test]
    fn the_customers_of_a_source_are_listed_in_order() {
        let mut table = AspaTable::default();
        table.set(64500, A, &[64497]);
        table.set(64496, A, &[64497]);
        table.set(64498, B, &[64497]);
        table.set(64496, B, &[64499]);
        assert_eq!(table.held_by(A).collect::<Vec<_>>(), [64496, 64500]);
        assert_eq!(table.held_by(B).collect::<Vec<_>>(), [64496, 64498]);
        assert_eq!(table.held_by(SOURCE_STATIC).count(), 0);
        assert_eq!(
            listed(&table),
            [
                (64496, vec![64497, 64499]),
                (64498, vec![64497]),
                (64500, vec![64497]),
            ]
        );
    }
}
