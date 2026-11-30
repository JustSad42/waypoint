fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    // Icon only: GPUI already embeds the application manifest.
    winresource::WindowsResource::new().set_icon_with_id("assets/icon.ico", "1").compile().expect("icon resource");
}
