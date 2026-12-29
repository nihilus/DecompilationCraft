//! Library tests for Rust v0 backreferences (`B<base-62-number>`) in
//! [`demangle`]: a backref is the byte offset, in the mangled string
//! after `_R`, at which the identical path/type/const first started.
//!
//! The long symbols below are real rustc 1.97 output
//! (`-C symbol-mangling-version=v0`, read back with `nm`) for small
//! probe crates defining `struct Pair<T>`, a `Tr<T>` trait and generic
//! callers; short ones are handcrafted from the RFC 2603 grammar.

use decompilation_craft::symbols::demangle::demangle;

#[test]
fn backref_in_path_context() {
    // Crate path reused as an `Nt` prefix (`NtB2_...` -> `C...probe2`),
    // inside inherent- and trait-impl self types.
    let cases: [(&str, &str); 4] = [
        (
            "_RNvMCsehQjG412e7r_6probe2INtB2_4PairlE4bothB2_",
            "probe2::Pair<i32>::both",
        ),
        (
            "_RNvXs_CsehQjG412e7r_6probe2INtB4_4PairlEINtB4_2TrlE9tr_methodB4_",
            "probe2::Tr<i32>::tr_method",
        ),
        (
            "_RNvXs0_CsehQjG412e7r_6probe2INtB5_4WrapxEINtB5_2TrINtB5_4PairxEE9tr_methodB5_",
            "probe2::Tr<probe2::Pair<i64>>::tr_method",
        ),
        (
            "_RNvXs1_CsehQjG412e7r_6probe2INtB5_4PairlENtNtCs4NRVxsYgnAr_4core5clone5Clone5cloneB5_",
            "core::clone::Clone::clone",
        ),
    ];
    for (mangled, want) in cases {
        assert_eq!(demangle(mangled), want, "{mangled}");
    }
    // Handcrafted: `NtB2_3baz` reuses the crate at offset 3 (`C3foo`).
    assert_eq!(
        demangle("_RINvC3foo3barNtB2_3bazlEB2_"),
        "foo::bar<foo::baz, i32>"
    );
}

#[test]
fn backref_in_type_context() {
    // Second generic argument is a backref to the first argument's
    // type (`Bw_` -> offset 33, the `I...E` Pair type).
    let cases: [(&str, &str); 3] = [
        (
            "_RINvCs3neEq8zgoVJ_6probe38take_twoINtB2_4PairlEBw_EB2_",
            "probe3::take_two<probe3::Pair<i32>, probe3::Pair<i32>>",
        ),
        // The backref target itself contains a backref (`NtB2_...`).
        (
            "_RINvCs3neEq8zgoVJ_6probe38take_twoINtB2_25VeryLongTypeNameForOffsetINtB2_4PairlEEBw_EB2_",
            "probe3::take_two<probe3::VeryLongTypeNameForOffset<probe3::Pair<i32>>, \
             probe3::VeryLongTypeNameForOffset<probe3::Pair<i32>>>",
        ),
        // Multi-digit offset: `B11_` -> 64 ("11" in base 62 is 63, plus 1).
        (
            "_RINvCsgqf77Hl6S9B_6probe538long_generic_function_name_for_offsetsINtB2_4PairlEB11_EB2_",
            "probe5::long_generic_function_name_for_offsets<probe5::Pair<i32>, probe5::Pair<i32>>",
        ),
    ];
    for (mangled, want) in cases {
        assert_eq!(demangle(mangled), want, "{mangled}");
    }
}

#[test]
fn binder_lifetime_numbers_are_indices_not_positions() {
    // `FG_RL0_lERL0_l`: one bound lifetime (`G_`), references to it
    // (`RL0_`). The `0` is a de Bruijn index, not byte offset 1; only
    // `Bw_` is a byte-position backref (to the whole `F...` type).
    assert_eq!(
        demangle("_RINvCs3neEq8zgoVJ_6probe38take_twoFG_RL0_lERL0_lBw_EB2_"),
        "probe3::take_two<fn(&i32) -> &i32, fn(&i32) -> &i32>"
    );
    // A lifetime as a bare generic argument renders as `'_`.
    assert_eq!(demangle("_RINvC3foo3barL_lE"), "foo::bar<'_, i32>");
}

#[test]
fn backref_to_array_ref_and_dyn_types() {
    let cases: [(&str, &str); 4] = [
        // `Bw_` -> the `A...` array type, const `j2_` = `[T; 2]`.
        (
            "_RINvCseb6Ef7xAVrr_6probe48take_twoAINtB2_4PairlEj2_Bw_EB2_",
            "probe4::take_two<[probe4::Pair<i32>; 2], [probe4::Pair<i32>; 2]>",
        ),
        // `Bw_` -> the `RD...` reference-to-dyn type.
        (
            "_RINvCseb6Ef7xAVrr_6probe48take_twoRDNtB2_7GreeterEL_Bw_EB2_",
            "probe4::take_two<&dyn probe4::Greeter, &dyn probe4::Greeter>",
        ),
        // `Bw_` -> the whole `Box<dyn Greeter>` path type.
        (
            "_RINvCseb6Ef7xAVrr_6probe48take_twoINtNtCscdodAO9FK5_5alloc5boxed3BoxDNtB2_7GreeterEL_EBw_EB2_",
            "probe4::take_two<alloc::boxed::Box<dyn probe4::Greeter>, \
             alloc::boxed::Box<dyn probe4::Greeter>>",
        ),
        // `p` placeholder generic argument; `B7_` -> the `Nt...` path
        // at offset 8.
        (
            "_RNvNvMs1_NtNtCs4NRVxsYgnAr_4core3ptr8non_nullINtB7_7NonNullpE13new_unchecked18precondition_checkCseb6Ef7xAVrr_6probe4",
            "core::ptr::non_null::NonNull<_>::new_unchecked::precondition_check",
        ),
    ];
    for (mangled, want) in cases {
        assert_eq!(demangle(mangled), want, "{mangled}");
    }
}

#[test]
fn backref_in_const_context() {
    // Handcrafted: `KBc_` reuses the const `j2_` starting at offset 13
    // (`c` is 12, plus 1), so both const arguments render as `2`.
    assert_eq!(demangle("_RINvC3foo3barKj2_KBc_E"), "foo::bar<2, 2>");
    // Tuple and slice types as generic arguments (handcrafted).
    assert_eq!(demangle("_RINvC3foo3barTlShEE"), "foo::bar<(i32, [u8])>");
}

#[test]
fn rfc2603_chain_example() {
    // RFC 2603's compression example:
    //   std::iter::Chain<std::iter::Zip<std::vec::IntoIter<u32>,
    //                                     std::vec::IntoIter<u32>>>
    // `B2_`/`B4_`/`Bu_` point at the `Nt...` prefix, the `C3std` crate
    // and the `INt...IntoIter...` type. (The RFC text prints `Bt_` for
    // the last one, which lands on the `p` of `Zip`; `Bu_` = 31 is the
    // offset the same example's other backrefs imply.)
    assert_eq!(
        demangle("_RINtNtC3std4iter5ChainINtB2_3ZipINtNtB4_3vec8IntoItermEBu_EE"),
        "std::iter::Chain<std::iter::Zip<std::vec::IntoIter<u32>, \
         std::vec::IntoIter<u32>>>"
    );
}

#[test]
fn invalid_backrefs_fall_back_to_mangled() {
    // Self-reference (`B_` at offset 0) and forward reference (`B9_`
    // past the `B` itself) are invalid: the symbol stays unchanged.
    for mangled in ["_RB_", "_RNvB9_3foo"] {
        assert_eq!(demangle(mangled), mangled, "{mangled}");
    }
}
