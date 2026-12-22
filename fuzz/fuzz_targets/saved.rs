//! Records that a device reads back from its own storage, possibly damaged.
#![no_main]
use leynet_host::{Profiles, SavedDirectory};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let _ = SavedDirectory::decode(bytes);
    if let Ok(profiles) = Profiles::decode(bytes) {
        let encoded = profiles.encode().expect("a decoded profile is valid");
        let again = Profiles::decode(&encoded).expect("an encoded profile is valid");
        assert!(again.encode().is_ok_and(|same| same.as_slice() == encoded.as_slice()));
    }
});
