fn main() {
    // Cargo's default absolute install name makes copied SDKs depend on
    // the original checkout, even when a consumer sets its own rpath.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libleynet_ffi.dylib");
    }
}
