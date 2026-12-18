//! Discovers every bundled provider recipe under `recipes/providers/` at build time and emits
//! `builtin_providers.rs`, so adding a recipe file never needs a manual Rust registration.

use std::fs;
use std::path::{Path, PathBuf};

fn collect_yaml(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            collect_yaml(&path, out)?;
        } else if ty.is_file()
            && matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yaml" | "yml")
            )
        {
            out.push(path);
        }
    }
    Ok(())
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let recipes_dir = manifest_dir.join("../../recipes/providers");
    println!("cargo:rerun-if-changed={}", recipes_dir.display());

    let mut files = Vec::new();
    collect_yaml(&recipes_dir, &mut files).expect("read bundled provider recipes");
    // Deterministic load order: sorted relative path.
    let mut rel: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|p| {
            let r = p
                .strip_prefix(&recipes_dir)
                .expect("recipe under recipes dir")
                .to_string_lossy()
                .replace('\\', "/");
            (r, p)
        })
        .collect();
    rel.sort();
    assert!(!rel.is_empty(), "no bundled provider recipes found");

    let mut code = String::from("pub(crate) const BUILTIN_PROVIDER_YAMLS: &[(&str, &str)] = &[\n");
    for (name, path) in &rel {
        println!("cargo:rerun-if-changed={}", path.display());
        let abs = fs::canonicalize(path).expect("canonical recipe path");
        let abs = abs.to_string_lossy().replace('\\', "/");
        let abs = abs.strip_prefix("//?/").unwrap_or(&abs);
        code.push_str(&format!(
            "    (\"builtin:recipes/providers/{name}\", include_str!(\"{abs}\")),\n"
        ));
    }
    code.push_str("];\n");

    let out =
        PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("builtin_providers.rs");
    fs::write(out, code).expect("write builtin_providers.rs");
}
