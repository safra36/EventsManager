use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

// No rand crate allowed; each RandomState gets fresh SipHash keys, which is plenty for jitter and tie-breaks
pub fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

pub fn unit() -> f64 {
    (random() >> 11) as f64 / (1u64 << 53) as f64
}
