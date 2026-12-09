use btc_ckb_cell_rules::{
    amount_after_fee, mul_div_floor, sum_amounts, timestamp_seconds, Timestamp,
};

#[test]
fn bounded_amount_operations_preserve_every_shannon() {
    assert_eq!(sum_amounts([]), Some(0));
    assert_eq!(sum_amounts([u64::MAX - 1, 1]), Some(u64::MAX));
    assert_eq!(sum_amounts([u64::MAX, 1]), None);
    assert_eq!(amount_after_fee(100, 12, 5), Some(95));
    assert_eq!(amount_after_fee(100, 2, 5), Some(98));
    assert_eq!(amount_after_fee(5, 5, 5), Some(0));
    assert_eq!(amount_after_fee(4, 50, 5), None);
    assert_eq!(mul_div_floor(u64::MAX, u64::MAX, u64::MAX), Some(u64::MAX));
    assert_eq!(mul_div_floor(7, 3, 5), Some(4));
    assert_eq!(mul_div_floor(0, 0, 1), Some(0));
    assert_eq!(mul_div_floor(1, 1, 0), None);
    assert_eq!(mul_div_floor(u64::MAX, 2, 1), None);
}

#[test]
fn timestamp_since_requires_the_selected_metric_and_no_reserved_bits() {
    for (tag, mode) in [(0x40_u64, Timestamp::Absolute), (0xc0, Timestamp::Relative)] {
        for value in [0, 1, (1_u64 << 56) - 1] {
            assert_eq!(timestamp_seconds((tag << 56) | value, mode), Some(value));
        }
        for other in 0..=255_u64 {
            if other != tag {
                assert_eq!(timestamp_seconds((other << 56) | 5, mode), None);
            }
        }
    }
}
