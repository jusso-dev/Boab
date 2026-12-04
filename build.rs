// Embeds Windows version metadata (ProductName, ProductVersion, FileVersion and so on) in
// boab.exe. Values come from Cargo.toml, so the product name and version stay consistent with
// the release. Does nothing on other platforms.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            let mut res = winresource::WindowsResource::new();
            res.compile()
                .expect("failed to embed the Windows version resource");
        }
    }
}
