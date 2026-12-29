fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/icon.ico");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon_with_id("../../assets/icon.ico", "1");
        res.set("FileDescription", "ClipDrift 跨端剪贴板设置中心");
        res.set("ProductName", "ClipDrift");
        res.compile().expect("嵌入 clipdrift-ui Windows 图标资源失败");
    }
}
