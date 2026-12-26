fn main() {
    slint_build::compile("ui/app.slint").expect("Slint build failed");

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let lib_dir = format!("{manifest_dir}/resources/bin");
    println!("cargo:rustc-link-search=native={lib_dir}");
    println!("cargo:rustc-link-lib=dylib=xray_ffi");
    #[cfg(target_os = "linux")]
    println!(
        "cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../../resources/bin:$ORIGIN/resources/bin:$ORIGIN"
    );
    println!("cargo:rerun-if-changed=resources/bin/libxray_ffi.so");
}
