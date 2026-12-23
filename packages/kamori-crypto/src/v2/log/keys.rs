//! One ordered index from byte keys to positions, for every map and set of
//! the log layer. A `BTreeMap`, a `BTreeSet` or a sort over a key type of its
//! own adds several kilobytes to the WASM engine module for each type; this
//! one type is compiled once, and the callers keep their values in a `Vec`.

use std::collections::BTreeMap;

use uuid::Uuid;

use super::entry::{ChainId, OpRef};

#[derive(Clone, Debug, Default)]
pub(crate) struct Keys(BTreeMap<Vec<u8>, usize>);

impl Keys {
    /// Sets `key` to `value`; the value it had, if any.
    pub(crate) fn insert(&mut self, key: Vec<u8>, value: usize) -> Option<usize> {
        self.0.insert(key, value)
    }

    pub(crate) fn get(&self, key: &[u8]) -> Option<usize> {
        self.0.get(key).copied()
    }

    pub(crate) fn remove(&mut self, key: &[u8]) -> Option<usize> {
        self.0.remove(key)
    }

    /// Removes the smallest key and gives its value.
    pub(crate) fn pop_first(&mut self) -> Option<usize> {
        self.0.pop_first().map(|(_, value)| value)
    }

    /// The values in key order.
    pub(crate) fn values(&self) -> Vec<usize> {
        self.0.values().copied().collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether some key starts with `prefix`.
    pub(crate) fn has_prefix(&self, prefix: &[u8]) -> bool {
        let mut from = self.0.range(prefix.to_vec()..);
        from.next().is_some_and(|(key, _)| key.starts_with(prefix))
    }

    /// The values of the keys that start with `prefix`, in key order.
    pub(crate) fn under(&self, prefix: &[u8]) -> Vec<usize> {
        let from = self.0.range(prefix.to_vec()..);
        let under = from.take_while(|(key, _)| key.starts_with(prefix));
        under.map(|(_, value)| *value).collect()
    }

    /// The values of the keys `earlier` has not.
    pub(crate) fn new_since(&self, earlier: &Keys) -> Vec<usize> {
        let new = self.0.iter().filter(|(k, _)| earlier.get(k).is_none());
        new.map(|(_, v)| *v).collect()
    }
}

/// The key of a chain: `device_id ‖ u64(chain_segment)`, in `ChainId` order.
pub(crate) fn chain_key(chain: &ChainId) -> Vec<u8> {
    let mut key = chain.device_id.as_bytes().to_vec();
    key.extend_from_slice(&chain.chain_segment.to_be_bytes());
    key
}

/// The key of an operation: `device_id ‖ op_id`, in `OpRef` order.
pub(crate) fn op_key(op: &OpRef) -> Vec<u8> {
    let mut key = op.device_id.as_bytes().to_vec();
    key.extend_from_slice(op.op_id.as_bytes());
    key
}

/// The key of a place in a chain: chain, then position.
pub(crate) fn place_key(chain: &ChainId, position: u64) -> Vec<u8> {
    let mut key = chain_key(chain);
    key.extend_from_slice(&position.to_be_bytes());
    key
}

pub(crate) fn uuid_key(id: &Uuid) -> Vec<u8> {
    id.as_bytes().to_vec()
}

/// A position in a list, as a key that keeps the list's order.
pub(crate) fn index_key(index: usize) -> Vec<u8> {
    (index as u64).to_be_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_keep_the_order_of_their_types() {
        let chain = |d: u128, s: u64| ChainId {
            device_id: Uuid::from_u128(d),
            chain_segment: s,
        };
        let chains = [chain(1, 9), chain(2, 1), chain(2, 300), chain(3, 0)];
        for pair in chains.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(chain_key(&pair[0]) < chain_key(&pair[1]));
        }
        let op = |d: u128, o: u128| OpRef {
            device_id: Uuid::from_u128(d),
            op_id: Uuid::from_u128(o),
        };
        let ops = [op(1, 9), op(2, 1), op(2, 1 << 70)];
        for pair in ops.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(op_key(&pair[0]) < op_key(&pair[1]));
        }
        assert!(index_key(255) < index_key(256));
    }
}
