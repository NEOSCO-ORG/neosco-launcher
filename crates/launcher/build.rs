use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_ui_dist)");
    println!("cargo:rerun-if-changed=../../ui/dist");
    println!("cargo:rerun-if-changed=../../ui/dist/index.html");

    let ui_dist = Path::new("../../ui/dist");
    if ui_dist.join("index.html").is_file() {
        println!("cargo:rustc-cfg=has_ui_dist");
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let fallback_dir = out_dir.join("ui-dist");
    fs::create_dir_all(&fallback_dir).expect("create fallback ui-dist directory");

    let placeholder_html = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Neosco Launcher</title>
  </head>
  <body>
    <main>
      <h1>Neosco Launcher</h1>
      <p>Embedded UI bundle placeholder (build ui/dist to embed the full console).</p>
    </main>
  </body>
</html>
"#;

    fs::write(fallback_dir.join("index.html"), placeholder_html)
        .expect("write fallback index.html");
}
