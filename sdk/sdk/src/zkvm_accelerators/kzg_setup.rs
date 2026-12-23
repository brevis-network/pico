// Read by `kzg.rs` and by the crate's build script, which prepares the point at compile time.

/// `[τ]G2` from the Ethereum KZG ceremony: the second G2 point of the trusted setup, compressed,
/// in hex. Point evaluation needs no other setup point.
const TAU_G2_HEX: &[u8; 192] = b"b5bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d2914e5870cb452d2afaaab24f3499f72185cbfee53492714734429b7b38608e23926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2";
