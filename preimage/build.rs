// Preimage NG fork. This file is part of a modified distribution of upstream Preimage.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(preimage_cuda)");
    println!("cargo:rerun-if-changed=src/cloudap_cuda.cu");
    println!("cargo:rerun-if-env-changed=NVCC");
    println!("cargo:rerun-if-env-changed=PREIMAGE_REQUIRE_CUDA");
    println!("cargo:rerun-if-env-changed=PATH");

    let target = env::var("TARGET").expect("TARGET is set by Cargo");
    let host = env::var("HOST").expect("HOST is set by Cargo");
    if target != host
        || !(target == "x86_64-unknown-linux-gnu" || target == "x86_64-pc-windows-msvc")
    {
        assert!(
            !env_flag("PREIMAGE_REQUIRE_CUDA"),
            "CUDA requires a native x86_64 Linux GNU or Windows MSVC build"
        );
        return;
    }

    let Some(nvcc) = find_nvcc() else {
        if env_flag("PREIMAGE_REQUIRE_CUDA") {
            panic!("PREIMAGE_REQUIRE_CUDA is set but nvcc was not found; refusing to build a CPU-only binary");
        }
        return;
    };
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let library = out_dir.join(if cfg!(windows) {
        "preimage_cloudap_cuda.lib"
    } else {
        "libpreimage_cloudap_cuda.a"
    });
    let status = Command::new(&nvcc)
        .args(["--lib", "-O3", "--use_fast_math", "-lineinfo"])
        .arg(if cfg!(windows) {
            "-Xcompiler=/O2"
        } else {
            "-Xcompiler=-fPIC"
        })
        .arg("src/cloudap_cuda.cu")
        .arg("-o")
        .arg(&library)
        .status()
        .unwrap_or_else(|error| panic!("failed to run {}: {error}", nvcc.display()));
    if !status.success() {
        panic!("nvcc failed while building the CloudAP CUDA backend");
    }

    println!("cargo:rustc-cfg=preimage_cuda");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=preimage_cloudap_cuda");
    println!("cargo:rustc-link-lib=dylib=cudart");
    if let Some(root) = nvcc.parent().and_then(Path::parent) {
        if cfg!(target_os = "linux") {
            println!("cargo:rustc-link-lib=dylib=stdc++");
            let lib64 = root.join("lib64");
            if lib64.is_dir() {
                println!("cargo:rustc-link-search=native={}", lib64.display());
            }
        } else if cfg!(windows) {
            let lib_x64 = root.join("lib").join("x64");
            if lib_x64.is_dir() {
                println!("cargo:rustc-link-search=native={}", lib_x64.display());
            }
        }
    }
}

fn env_flag(name: &str) -> bool {
    env::var(name)
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn find_nvcc() -> Option<PathBuf> {
    if let Some(path) = env::var_os("NVCC") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
        panic!("NVCC points to a missing file: {}", path.display());
    }
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|dir| dir.join(if cfg!(windows) { "nvcc.exe" } else { "nvcc" }))
            .find(|candidate| candidate.is_file())
    })
}
