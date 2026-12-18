#![no_main]
//! Mach-O parsing, section extraction, code-signature entitlements and
//! call-site attribution (debug map, stubs, indirect symbols) and constant
//! call arguments (CommonCrypto cipher calls).

use libfuzzer_sys::fuzz_target;
use pavise::binary::symbols::Origin;
use pavise::binary::{callsites, macho};
use pavise::manifest::entitlements;
use pavise::patterns::ciphers;

fuzz_target!(|data: &[u8]| {
    let _ = macho::analyze(data, "fuzz");
    let _ = macho::ustrings(data);
    let _ = macho::objc_class_names(data);
    let _ = callsites::callers(data, &["_strcpy", "_rand", "_NSLog"]);
    let _ = ciphers::scan_cipher_calls(data, "fuzz", Origin::App);
    if let Some(ent) = entitlements::extract_from_binary(data) {
        let _ = entitlements::analyze(&ent);
    }
});
