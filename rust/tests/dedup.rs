use eventsmanager::dedup::{Dedup, WINDOW};

const ID: [u8; 8] = *b"publish1";

#[test]
fn repeats_reordering_and_window_edge() {
    let mut d = Dedup::default();
    assert!(!d.seen(ID, 10));
    assert!(d.seen(ID, 10));
    assert!(!d.seen(ID, 12));
    assert!(!d.seen(ID, 11));
    assert!(d.seen(ID, 11));
    assert!(d.seen(ID, 12));
    assert!(!d.seen(ID, 12 + WINDOW - 1));
    assert!(!d.seen(ID, 13));
    assert!(d.seen(ID, 13));
    assert!(d.seen(ID, 5), "older than the window counts as seen");
    assert!(!d.seen(*b"other---", 13), "publishers are independent");
}

#[test]
fn wraps_at_2_pow_32() {
    let mut d = Dedup::default();
    for s in [0xffff_fffe, 0xffff_ffff, 0, 1] {
        assert!(!d.seen(ID, s));
    }
    assert!(d.seen(ID, 0xffff_ffff));
    assert!(d.seen(ID, 0));
}

#[test]
fn shuffled_3000() {
    let mut order: Vec<u32> = (0..3000).collect();
    // Deterministic Fisher-Yates with an LCG, so a failure can be reproduced
    let mut x = 0x2545_f491_4f6c_dd1du64;
    for i in (1..order.len()).rev() {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        order.swap(i, (x >> 33) as usize % (i + 1));
    }
    let mut d = Dedup::default();
    order.iter().for_each(|&s| assert!(!d.seen(ID, s)));
    order.iter().for_each(|&s| assert!(d.seen(ID, s)));
}
