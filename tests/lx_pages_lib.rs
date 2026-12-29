//! Synthetic LX/LE object-page-table walks through
//! `decompilation_craft::formats::load`.
//!
//! Layout mirrors the `/tmp/opencode/minimal_lx.exe` fixture pattern
//! (MZ stub, `e_lfanew` at 0x3C, LX/LE header after it, object table
//! then object page table), but the page-table entries point at
//! deliberately non-sequential file pages so a loader that assumes
//! consecutive pages (the old `lx.rs` behaviour) reads wrong bytes.

use decompilation_craft::formats::load;

const HDR: usize = 0x40;
const PAGE: usize = 0x10;
const DATA_PAGES: u32 = 0x200;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn header(b: &mut [u8], sig: &[u8; 2], module_pages: u32, field_2c: u32, obj_count: u32) {
    b[0..2].copy_from_slice(b"MZ");
    put32(b, 0x3c, HDR as u32);
    b[HDR..HDR + 2].copy_from_slice(sig);
    put16(b, HDR + 0x08, 2); // CPU 80386
    put16(b, HDR + 0x0a, 1); // OS/2 (not a VxD: generic LE reaches LxLoader)
    put32(b, HDR + 0x14, module_pages);
    put32(b, HDR + 0x18, 1); // entry object
    put32(b, HDR + 0x1c, 0); // entry EIP
    put32(b, HDR + 0x28, PAGE as u32);
    put32(b, HDR + 0x2c, field_2c);
    put32(b, HDR + 0x40, 0xa0); // object table, header-relative
    put32(b, HDR + 0x44, obj_count);
    put32(b, HDR + 0x48, 0xd0); // object page table, header-relative
    put32(b, HDR + 0x80, DATA_PAGES);
}

fn object(
    b: &mut [u8],
    idx: usize,
    vsize: u32,
    base: u32,
    flags: u32,
    first_page: u32,
    pages: u32,
) {
    let e = HDR + 0xa0 + idx * 24;
    put32(b, e, vsize);
    put32(b, e + 4, base);
    put32(b, e + 8, flags);
    put32(b, e + 12, first_page);
    put32(b, e + 16, pages);
}

/// LX: 8-byte entries (u32 offset, u16 size, u16 flags), offset
/// shifted left by the page-offset shift (4 here, so units of one
/// PAGE). Two objects, five logical pages:
/// * obj0: pages 1-3, virtual size 37, so the last page is partial;
/// * obj1: pages 4-5, the second zero-filled (flags 3, no file data).
/// File order is shuffled (page3, page1, page4, page2-beyond-`size`)
/// and page 2 is resident for only 4 of its 16 bytes.
fn synthetic_lx() -> Vec<u8> {
    let mut b = vec![0u8; DATA_PAGES as usize + 4 * PAGE];
    header(&mut b, b"LX", 5, 4, 2);
    object(&mut b, 0, 37, 0x1_0000, 7, 1, 3);
    object(&mut b, 1, 32, 0x2_0000, 3, 4, 2);

    let page_table = HDR + 0xd0;
    let lx_entry = |b: &mut [u8], logical: usize, off_units: u32, size: u16, flags: u16| {
        let e = page_table + (logical - 1) * 8;
        put32(b, e, off_units);
        put16(b, e + 4, size);
        put16(b, e + 6, flags);
    };
    lx_entry(&mut b, 1, 1, PAGE as u16, 0); // file slot 1
    lx_entry(&mut b, 2, 3, 4, 0); // file slot 3, only 4 bytes resident
    lx_entry(&mut b, 3, 0, PAGE as u16, 0); // file slot 0
    lx_entry(&mut b, 4, 2, PAGE as u16, 0); // file slot 2
    lx_entry(&mut b, 5, 0, 0, 3); // zero-filled

    let slot = |fill: u8, n: usize| vec![fill; n];
    let dp = DATA_PAGES as usize;
    b[dp..dp + PAGE].copy_from_slice(&slot(0x33, PAGE)); // logical 3
    b[dp + PAGE..dp + 2 * PAGE].copy_from_slice(&slot(0x11, PAGE)); // logical 1
    b[dp + 2 * PAGE..dp + 3 * PAGE].copy_from_slice(&slot(0x44, PAGE)); // logical 4
    b[dp + 3 * PAGE..dp + 3 * PAGE + 4].copy_from_slice(&slot(0x22, 4)); // logical 2 head
    b
}

#[test]
fn lx_pages_map_to_their_file_slots() {
    let db = load(&synthetic_lx(), None).expect("synthetic LX loads");
    assert_eq!(db.format, "lx");
    assert_eq!(db.segments.len(), 2);

    let obj0 = &db.segments[0];
    assert_eq!(obj0.name, "obj0");
    assert_eq!(obj0.addr, 0x1_0000);
    assert_eq!(obj0.file_offset, DATA_PAGES as u64 + PAGE as u64);
    assert_eq!(obj0.data.len(), 37);
    assert_eq!(&obj0.data[0..PAGE], &[0x11; PAGE], "logical page 1");
    assert_eq!(
        &obj0.data[PAGE..PAGE + 4],
        &[0x22; 4],
        "logical page 2 head"
    );
    assert_eq!(
        &obj0.data[PAGE + 4..2 * PAGE],
        &[0u8; PAGE - 4],
        "logical page 2 tail is zero-filled past its data size"
    );
    assert_eq!(
        &obj0.data[2 * PAGE..37],
        &[0x33; 5],
        "logical page 3, truncated to the partial last page"
    );

    let obj1 = &db.segments[1];
    assert_eq!(obj1.name, "obj1");
    assert_eq!(obj1.addr, 0x2_0000);
    assert_eq!(obj1.file_offset, DATA_PAGES as u64 + 2 * PAGE as u64);
    assert_eq!(obj1.data.len(), 32);
    assert_eq!(&obj1.data[0..PAGE], &[0x44; PAGE], "logical page 4");
    assert_eq!(
        &obj1.data[PAGE..],
        &[0u8; PAGE],
        "logical page 5 is zero-filled"
    );
}

/// LE: 4-byte entries (24-bit big-endian physical page number,
/// flag byte). Physical page 1 belongs to logical page 3, physical
/// page 2 to logical page 1, physical page 3 (the module's last,
/// so its resident size is the `+0x2C` byte count) to logical
/// page 2, which the object's virtual size truncates anyway.
fn synthetic_le() -> Vec<u8> {
    let mut b = vec![0u8; DATA_PAGES as usize + 3 * PAGE];
    header(&mut b, b"LE", 3, PAGE as u32, 2);
    object(&mut b, 0, (PAGE + 5) as u32, 0x1_0000, 7, 1, 2);
    object(&mut b, 1, PAGE as u32, 0x2_0000, 3, 3, 1);

    let page_table = HDR + 0xd0;
    let le_entry = |b: &mut [u8], logical: usize, page_num: u32, flags: u8| {
        let e = page_table + (logical - 1) * 4;
        b[e] = (page_num >> 16) as u8;
        b[e + 1] = (page_num >> 8) as u8;
        b[e + 2] = page_num as u8;
        b[e + 3] = flags;
    };
    le_entry(&mut b, 1, 2, 0);
    le_entry(&mut b, 2, 3, 0);
    le_entry(&mut b, 3, 1, 0);

    let dp = DATA_PAGES as usize;
    b[dp..dp + PAGE].copy_from_slice(&[0x33; PAGE]); // physical 1 = logical 3
    b[dp + PAGE..dp + 2 * PAGE].copy_from_slice(&[0x11; PAGE]); // physical 2 = logical 1
    b[dp + 2 * PAGE..dp + 3 * PAGE].copy_from_slice(&[0x22; PAGE]); // physical 3 = logical 2
    b
}

#[test]
fn le_pages_use_their_big_endian_page_numbers() {
    let db = load(&synthetic_le(), None).expect("synthetic LE loads");
    assert_eq!(db.format, "lx");
    assert_eq!(db.segments.len(), 2);

    let obj0 = &db.segments[0];
    assert_eq!(obj0.data.len(), PAGE + 5);
    assert_eq!(
        &obj0.data[0..PAGE],
        &[0x11; PAGE],
        "logical page 1 = physical 2"
    );
    assert_eq!(
        &obj0.data[PAGE..],
        &[0x22; 5],
        "logical page 2 = physical 3"
    );

    let obj1 = &db.segments[1];
    assert_eq!(obj1.data.len(), PAGE);
    assert_eq!(&obj1.data[..], &[0x33; PAGE], "logical page 3 = physical 1");
}

/// LX iterated page (flags 1): records in the iterated-pages
/// section (`+0x4C`, file offset), expanded to a full page.
fn synthetic_lx_iterated() -> Vec<u8> {
    const ITER_PAGES: u32 = 0x180;
    let mut b = vec![0u8; ITER_PAGES as usize + 4 * PAGE];
    header(&mut b, b"LX", 1, 0, 1); // page-offset shift 0
    put32(&mut b, HDR + 0x4c, ITER_PAGES);
    object(&mut b, 0, PAGE as u32, 0x1_0000, 7, 1, 1);
    let pt = HDR + 0xd0;
    put32(&mut b, pt, 0); // offset into iterated section
    put16(&mut b, pt + 4, 11); // record bytes
    put16(&mut b, pt + 6, 1); // iterated
    let ip = ITER_PAGES as usize;
    put16(&mut b, ip, 4); // repeat [0x5a, 0] four times
    put16(&mut b, ip + 2, 2);
    b[ip + 4] = 0x5a;
    put16(&mut b, ip + 6, 8); // repeat [0xbb] eight times
    put16(&mut b, ip + 8, 1);
    b[ip + 10] = 0xbb;
    b
}

#[test]
fn lx_iterated_page_expands_from_iterated_section() {
    let db = load(&synthetic_lx_iterated(), None).expect("LX iterated loads");
    assert_eq!(db.format, "lx");
    assert_eq!(db.segments.len(), 1);
    let mut want = Vec::new();
    for _ in 0..4 {
        want.extend_from_slice(&[0x5a, 0]);
    }
    want.extend_from_slice(&[0xbb; 8]);
    assert_eq!(db.segments[0].data, want);
}

/// LE flag byte: type in the top two bits, low bits
/// (valid/preloaded/IE) ignored. Page 1 is iterated (`0x47`) in
/// physical slot 1; page 2 is legal (`0x07`) in physical slot 2,
/// which as the highest stored page is short (`+0x2C` = 5 bytes).
fn synthetic_le_flags() -> Vec<u8> {
    let mut b = vec![0u8; DATA_PAGES as usize + 2 * PAGE];
    header(&mut b, b"LE", 2, 5, 1);
    object(&mut b, 0, (2 * PAGE) as u32, 0x1_0000, 7, 1, 2);
    let pt = HDR + 0xd0;
    b[pt + 2] = 1;
    b[pt + 3] = 0x47;
    b[pt + 6] = 2;
    b[pt + 7] = 0x07;
    let dp = DATA_PAGES as usize;
    put16(&mut b, dp, 4);
    put16(&mut b, dp + 2, 2);
    b[dp + 4] = 0x5a;
    put16(&mut b, dp + 6, 8);
    put16(&mut b, dp + 8, 1);
    b[dp + 10] = 0xbb;
    b[dp + PAGE..dp + 2 * PAGE].copy_from_slice(&[0x77; PAGE]);
    b
}

#[test]
fn le_low_flag_bits_and_short_last_page() {
    let db = load(&synthetic_le_flags(), None).expect("LE flags load");
    assert_eq!(db.format, "lx");
    assert_eq!(db.segments.len(), 1);
    let data = &db.segments[0].data;
    assert_eq!(data.len(), 2 * PAGE);
    let mut want_first = Vec::new();
    for _ in 0..4 {
        want_first.extend_from_slice(&[0x5a, 0]);
    }
    want_first.extend_from_slice(&[0xbb; 8]);
    assert_eq!(&data[..PAGE], &want_first[..], "iterated slot 1");
    assert_eq!(&data[PAGE..PAGE + 5], &[0x77; 5], "short last page head");
    assert_eq!(
        &data[PAGE + 5..],
        &[0u8; PAGE - 5],
        "past the short page's byte count is zero-filled"
    );
}
