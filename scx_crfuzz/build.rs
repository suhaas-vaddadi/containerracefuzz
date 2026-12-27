fn main() {
    scx_cargo::BpfBuilder::new()
        .unwrap()
        .enable_skel("src/bpf/main.bpf.c", "bpf")
        .build()
        .unwrap();
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let cc = cc::Build::new().get_compiler();
    // The containerd target's mutator (static: runs inside the container's rootfs)
    // and container boundary oracle (static: self-contained host binary).
    for (src, bin, extra) in [
        ("targets/containerd/mutator_all.c", "mutator_all", &[][..]),
        ("targets/containerd/oracle_boundary.c", "oracle_boundary", &["-Wall", "-Wextra", "-Werror"][..]),
    ] {
        let out = out_dir.join(bin);
        println!("cargo:rerun-if-changed={src}");
        let st = std::process::Command::new(cc.path())
            .args(["-O2", "-static"])
            .args(extra)
            .arg("-o")
            .arg(&out)
            .arg(src)
            .status()
            .expect("run the C compiler");
        assert!(st.success(), "{src}: C compile/static link failed (needs a static libc: Fedora glibc-static, Debian/Ubuntu libc6-dev)");
    }
}
