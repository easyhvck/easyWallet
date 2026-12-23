use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_embedded_ptx)");
    println!("cargo:rerun-if-changed=cuda/scanner.cu");
    println!("cargo:rerun-if-changed=cuda/bip32.cuh");
    println!("cargo:rerun-if-changed=cuda/secp256k1.cuh");
    println!("cargo:rerun-if-changed=cuda/hash160.cuh");
    println!("cargo:rerun-if-env-changed=CUDA_PATH");
    println!("cargo:rerun-if-env-changed=EASYWALLET_NVCC");
    println!("cargo:rerun-if-env-changed=EASYWALLET_PTX_ARCH");

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(_) => return,
    };
    let out_dir = match env::var("OUT_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(_) => return,
    };
    let cu_path = manifest_dir.join("cuda").join("scanner.cu");
    if !cu_path.exists() {
        println!("cargo:warning=cuda/scanner.cu not found, skipping embedded PTX build");
        return;
    }

    let Some(nvcc) = find_nvcc() else {
        println!("cargo:warning=nvcc not found; building easywallet-worker without embedded PTX (CPU fallback or external scanner.ptx)");
        return;
    };

    let ptx_out = out_dir.join("scanner.ptx");
    let arch = env::var("EASYWALLET_PTX_ARCH").unwrap_or_else(|_| "compute_75".to_string());

    let ok = compile_ptx(&nvcc, &cu_path, &ptx_out, &arch)
        || (arch != "compute_80" && compile_ptx(&nvcc, &cu_path, &ptx_out, "compute_80"))
        || (arch != "compute_89" && compile_ptx(&nvcc, &cu_path, &ptx_out, "compute_89"));

    if ok && ptx_out.exists() {
        let size = fs::metadata(&ptx_out).map(|m| m.len()).unwrap_or(0);
        if size > 1024 {
            println!("cargo:rustc-cfg=has_embedded_ptx");
            println!(
                "cargo:warning=Embedded CUDA PTX built successfully ({} bytes, arch={})",
                size, arch
            );
            return;
        }
    }
    println!(
        "cargo:warning=Failed to compile cuda/scanner.cu with nvcc ({}); GPU will look for external scanner.ptx or fall back to CPU",
        nvcc.display()
    );
}

fn find_nvcc() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("EASYWALLET_NVCC") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(cuda_path) = env::var("CUDA_PATH") {
        let exe = if cfg!(windows) { "nvcc.exe" } else { "nvcc" };
        let p = PathBuf::from(cuda_path).join("bin").join(exe);
        if p.exists() {
            return Some(p);
        }
    }
    if cfg!(windows) {
        let root = PathBuf::from(r"C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA");
        if let Ok(entries) = fs::read_dir(&root) {
            let mut versions: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("bin").join("nvcc.exe"))
                .filter(|p| p.exists())
                .collect();
            versions.sort();
            if let Some(latest) = versions.pop() {
                return Some(latest);
            }
        }
        if let Ok(status) = Command::new("nvcc.exe").arg("--version").output() {
            if status.status.success() {
                return Some(PathBuf::from("nvcc.exe"));
            }
        }
    } else {
        for cand in [
            "/usr/local/cuda/bin/nvcc",
            "/usr/bin/nvcc",
            "/opt/cuda/bin/nvcc",
        ] {
            let p = PathBuf::from(cand);
            if p.exists() {
                return Some(p);
            }
        }
        if let Ok(out) = Command::new("nvcc").arg("--version").output() {
            if out.status.success() {
                return Some(PathBuf::from("nvcc"));
            }
        }
    }
    None
}

#[cfg(windows)]
fn find_vcvars64() -> Option<PathBuf> {
    let vswhere = PathBuf::from(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    if vswhere.exists() {
        if let Ok(out) = Command::new(&vswhere)
            .args([
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ])
            .output()
        {
            if out.status.success() {
                let install = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !install.is_empty() {
                    let cand = PathBuf::from(install)
                        .join("VC")
                        .join("Auxiliary")
                        .join("Build")
                        .join("vcvars64.bat");
                    if cand.exists() {
                        return Some(cand);
                    }
                }
            }
        }
    }
    for year in ["18", "2022", "2019"] {
        for edition in ["BuildTools", "Community", "Professional", "Enterprise"] {
            let cand = PathBuf::from(format!(
                r"C:\Program Files (x86)\Microsoft Visual Studio\{year}\{edition}\VC\Auxiliary\Build\vcvars64.bat"
            ));
            if cand.exists() {
                return Some(cand);
            }
            let cand64 = PathBuf::from(format!(
                r"C:\Program Files\Microsoft Visual Studio\{year}\{edition}\VC\Auxiliary\Build\vcvars64.bat"
            ));
            if cand64.exists() {
                return Some(cand64);
            }
        }
    }
    None
}

fn compile_ptx(nvcc: &Path, cu_path: &Path, ptx_out: &Path, arch: &str) -> bool {
    let cu_dir = cu_path.parent().unwrap_or_else(|| Path::new("."));

    #[cfg(windows)]
    {
        let mut cmd = if let Some(vcvars) = find_vcvars64() {
            let bat_path = ptx_out
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("compile_ptx_{arch}.bat"));
            let bat_content = format!(
                "@echo off\r\ncall \"{}\" >nul 2>&1\r\n\"{}\" -O3 --ptx -arch={} --use_fast_math -allow-unsupported-compiler -Xcompiler /wd4819 -I \"{}\" -o \"{}\" \"{}\"\r\n",
                vcvars.display(),
                nvcc.display(),
                arch,
                cu_dir.display(),
                ptx_out.display(),
                cu_path.display()
            );
            if fs::write(&bat_path, bat_content).is_err() {
                return false;
            }
            let mut c = Command::new("cmd");
            c.args(["/C", &bat_path.display().to_string()]);
            c
        } else {
            let mut c = Command::new(nvcc);
            c.args([
                "-O3",
                "--ptx",
                &format!("-arch={arch}"),
                "--use_fast_math",
                "-allow-unsupported-compiler",
                "-Xcompiler",
                "/wd4819",
                "-I",
                &cu_dir.display().to_string(),
                "-o",
                &ptx_out.display().to_string(),
                &cu_path.display().to_string(),
            ]);
            c
        };
        match cmd.output() {
            Ok(out) => {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    println!(
                        "cargo:warning=nvcc ({arch}) failed: {} {}",
                        stdout.trim(),
                        stderr.trim()
                    );
                }
                out.status.success()
            }
            Err(e) => {
                println!("cargo:warning=failed to invoke nvcc: {e}");
                false
            }
        }
    }

    #[cfg(not(windows))]
    {
        match Command::new(nvcc)
            .args([
                "-O3",
                "--ptx",
                &format!("-arch={arch}"),
                "--use_fast_math",
                "-I",
                &cu_dir.display().to_string(),
                "-o",
                &ptx_out.display().to_string(),
                &cu_path.display().to_string(),
            ])
            .output()
        {
            Ok(out) => {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    println!("cargo:warning=nvcc ({arch}) failed: {}", stderr.trim());
                }
                out.status.success()
            }
            Err(e) => {
                println!("cargo:warning=failed to invoke nvcc: {e}");
                false
            }
        }
    }
}
