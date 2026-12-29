//! Content unpackers: byte transforms (packed -> unpacked) that run
//! before format loaders see the data, as opposed to `crate::formats`
//! which parse a known container layout.
//!
//! * `upx` / `lzma`: UPX detection plus native/shell-out decompression
//!   back to the inner image bytes, after which the normal format
//!   registry takes over.
//! * `deflate`: bounded gzip / zlib / raw DEFLATE decompression layer
//!   reusing the in-tree RFC 1951 decoder.
//! * `lz4`: bounded LZ4 frame/block decompression (XXH32 checksums).
//! * `packers`: signature-only identification of other PE runtime
//!   packers and protectors (MPRESS, ASPack, FSG, MEW, NSPack,
//!   PECompact, Petite, Themida, VMProtect).
//! * `launch4j`: Launch4j PE wrapper detection and bounded embedded-JAR
//!   recovery, distinct from the signature-only packer table.

pub mod deflate;
pub mod launch4j;
pub mod lz4;
pub mod lzma;
pub mod packers;
pub mod upx;
