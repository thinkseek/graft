//! Pure unit proofs for the #26 sorted-union conflict algorithm.
//! End-to-end Git wiring lives in `graftd/tests/train_proof_writethrough_e2e.rs`.

use graft_core::mechanical::union_sorted_lines;

#[test]
fn concurrent_additions_union_sorted_and_deduped() {
    assert_eq!(
        union_sorted_lines("a\nb\nc\n", "a\nb\nc\nd\n", "a\nb\nc\ne\n").unwrap(),
        "a\nb\nc\nd\ne\n"
    );
}

#[test]
fn additions_at_every_position_sort_globally() {
    assert_eq!(
        union_sorted_lines("z\n", "a\nz\n", "m\nz\n").unwrap(),
        "a\nm\nz\n"
    );
}

#[test]
fn identical_concurrent_addition_dedupes() {
    assert_eq!(
        union_sorted_lines("a\n", "a\nx\n", "a\nx\n").unwrap(),
        "a\nx\n"
    );
}

#[test]
fn same_key_divergent_value_is_ambiguous() {
    assert!(union_sorted_lines("m=x\n", "m=y\n", "m=z\n").is_err());
}

#[test]
fn one_side_delete_wins_over_unchanged() {
    assert_eq!(
        union_sorted_lines("a\nb\n", "a\n", "a\nb\nc\n").unwrap(),
        "a\nc\n"
    );
}

#[test]
fn delete_vs_modify_is_ambiguous() {
    assert!(union_sorted_lines("k=v\n", "", "k=w\n").is_err());
}

#[test]
fn keyed_concurrent_additions_union() {
    assert_eq!(
        union_sorted_lines("m=1\n", "m=1\nm=2\n", "m=1\nm=3\n").unwrap(),
        "m=1\nm=2\nm=3\n"
    );
}

#[test]
fn missing_blobs_are_empty_sets() {
    assert_eq!(union_sorted_lines("", "a\n", "b\n").unwrap(), "a\nb\n");
}
