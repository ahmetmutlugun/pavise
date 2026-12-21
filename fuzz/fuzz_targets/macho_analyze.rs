#![no_main]
//! Mach-O parsing, section extraction, code-signature entitlements and
//! call-site attribution (debug map, stubs, indirect symbols) and constant
//! call arguments (CommonCrypto cipher calls).

use libfuzzer_sys::fuzz_target;
use pavise::binary::symbols::Origin;
use pavise::binary::{callsites, crypto_inventory, macho};
use pavise::manifest::entitlements;
use pavise::patterns::ciphers;

fuzz_target!(|data: &[u8]| {
    if let Ok(result) = macho::analyze(data, "fuzz") {
        let mut crypto = crypto_inventory::Collector::default();
        crypto.add_imports("fuzz", &result.imports);
        crypto.add_tls("fuzz", crypto_inventory::tls_libraries(data, &[]));
        let _ = crypto_inventory::findings(&crypto.build());
    }
    let _ = macho::ustrings(data);
    let _ = macho::objc_class_names(data);
    let _ = callsites::callers(data, &["_strcpy", "_rand", "_NSLog"]);
    let _ = ciphers::scan_cipher_calls(data, "fuzz", Origin::App);
    if let Some(ent) = entitlements::extract_from_binary(data) {
        let _ = entitlements::analyze(&ent);
    }
});
