fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=assets/icon.ico");
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("assets/icon.ico");
        resource.set("ProductName", "FluxGate");
        resource.set("FileDescription", "FluxGate - SSH iptables NAT command deck");
        resource.set("LegalCopyright", "SIL OFL font · MIT software");
        if let Err(error) = resource.compile() {
            panic!("failed to embed the Windows icon: {error}");
        }
    }
}
