//! Untrusted LAN gateway port-mapping parsers (PCP, NAT-PMP, SSDP, UPnP HTTP/XML, route tables).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    leynet_host::host::portmap::fuzz_parsers(bytes);
});
