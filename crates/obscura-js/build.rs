use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(obscura_external_bootstrap)");
    println!("cargo:rerun-if-changed=js/bootstrap.js");
    println!("cargo:rerun-if-changed=js/indexed_db.js");
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let snapshot_path = out_dir.join("OBSCURA_SNAPSHOT.bin");

    // Detect cross-compilation: build script runs on host, target differs.
    let target = std::env::var("TARGET").unwrap_or_default();
    let host = std::env::var("HOST").unwrap_or_default();
    let is_cross = target != host;

    let native_webgl = if std::env::var_os("CARGO_FEATURE_NATIVE_WEBGL").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
    {
        println!("cargo:rerun-if-changed=js/webgl.js");
        std::fs::read_to_string("js/webgl.js").expect("Failed to read WebGL bootstrap")
    } else {
        String::new()
    };
    let native_webgl = native_webgl.replace("/* NATIVE_FUNCTION_INTRINSIC */", "");
    let bootstrap_source = include_str!("js/bootstrap.js")
        .replace("/* INDEXED_DB */", include_str!("js/indexed_db.js"))
        .replace("/* NATIVE_WEBGL */", &native_webgl);
    let bootstrap_minified = strip_js_comments_and_blank_lines(&bootstrap_source);
    let bootstrap_js = bootstrap_minified.as_str();

    if is_cross {
        // Cross-compilation: the host V8 (linked into this build script) produces
        // snapshots for the host architecture, which crash on the target when
        // deserializing due to architecture-specific heap layout differences.
        //
        // Solution: use the target-specific `mksnapshot` tool (built by V8's GN
        // build system) which runs on the host but generates snapshots for the
        // target architecture. Then wrap the raw blob in deno_core's format.
        eprintln!("[obscura-js build.rs] Cross-compilation detected (host={host}, target={target})");
        eprintln!("[obscura-js build.rs] Using cross-mksnapshot for target-compatible snapshot");

        // Locate the cross-mksnapshot binary.
        // OUT_DIR is under target/<triple>/<profile>/build/obscura-js-*/out,
        // so the GN output directory is 4 levels up.
        let target_dir = out_dir
            .parent() // build/obscura-js-*/
            .and_then(|p| p.parent()) // build/
            .and_then(|p| p.parent()) // <profile>/
            .and_then(|p| p.parent()) // <triple>/
            .expect("Cannot determine target directory from OUT_DIR");

        let profile = if std::env::var("PROFILE").unwrap_or_default() == "release" {
            "release"
        } else {
            "debug"
        };

        // The cross-mksnapshot lives in gn_out/clang_x64_v8_arm64/ (or similar).
        // Try known paths.
        let cross_mksnapshot = find_cross_mksnapshot(target_dir, &target, profile);
        let cross_mksnapshot = match cross_mksnapshot {
            Some(p) => {
                eprintln!("[obscura-js build.rs] Found cross-mksnapshot: {}", p.display());
                p
            }
            None => {
                // Fallback: use host V8 (will produce wrong-arch snapshot).
                eprintln!("[obscura-js build.rs] WARNING: cross-mksnapshot not found, falling back to host V8 snapshot");
                eprintln!("[obscura-js build.rs] The snapshot may crash on the target device!");
                generate_host_snapshot(bootstrap_js, &snapshot_path);
                return;
            }
        };

        // Step 1: Generate a host snapshot to extract the deno_core sidecar data.
        // The sidecar contains only fixed-size types (i32, u32, String, Vec) so it
        // is architecture-independent and can be reused with the target blob.
        eprintln!("[obscura-js build.rs] Extracting deno_core sidecar from host snapshot...");
        let host_bootstrap = bootstrap_js.to_string();
        let host_output = deno_core::snapshot::create_snapshot(
            deno_core::snapshot::CreateSnapshotOptions {
                cargo_manifest_dir: env!("CARGO_MANIFEST_DIR"),
                startup_snapshot: None,
                skip_op_registration: true,
                extensions: vec![],
                extension_transpiler: None,
                with_runtime_cb: Some(Box::new(move |runtime| {
                    runtime
                        .execute_script("<obscura:bootstrap>", host_bootstrap.clone())
                        .expect("bootstrap.js should not fail during snapshot creation");
                })),
            },
            None,
        )
        .expect("Failed to create host snapshot for sidecar extraction");

        // Decompose the host snapshot: [v8_blob][sidecar][8-byte v8_blob_len]
        let host_data = &*host_output.output;
        let ulen = std::mem::size_of::<usize>();
        let v8_blob_len = usize::from_le_bytes(
            host_data[host_data.len() - ulen..]
                .try_into()
                .unwrap(),
        );
        let sidecar = &host_data[v8_blob_len..host_data.len() - ulen];

        // Step 2: Run cross-mksnapshot to generate the target-architecture raw blob.
        eprintln!("[obscura-js build.rs] Running cross-mksnapshot for target architecture...");
        let raw_blob_path = out_dir.join("cross_raw_blob.bin");
        let bootstrap_path = out_dir.join("bootstrap.js");
        std::fs::write(&bootstrap_path, bootstrap_js).expect("Failed to write bootstrap.js");

        let status = Command::new(&cross_mksnapshot)
            .arg(format!("--startup-blob={}", raw_blob_path.display()))
            .arg("--target_arch=arm64")
            .arg("--target_os=android")
            .arg(&bootstrap_path)
            .status()
            .expect("Failed to run cross-mksnapshot");
        assert!(status.success(), "cross-mksnapshot failed with status: {status}");

        let mut raw_blob = std::fs::read(&raw_blob_path).expect("Failed to read cross-mksnapshot output");

        // Step 3: Patch the snapshot version in the raw blob header.
        // mksnapshot produces version 1 (no external refs), but the target V8
        // (built with SnapshotCreator) expects version 2 (with external refs).
        // The actual serialized heap data is compatible; only the version tag differs.
        let expected_version: u32 = u32::from_le_bytes(
            host_data[0..4].try_into().unwrap(),
        );
        let raw_version: u32 = u32::from_le_bytes(
            raw_blob[0..4].try_into().unwrap(),
        );
        if raw_version != expected_version {
            eprintln!(
                "[obscura-js build.rs] Patching snapshot version: {} -> {}",
                raw_version, expected_version
            );
            raw_blob[0..4].copy_from_slice(&expected_version.to_le_bytes());
        }

        // Step 4: Combine the patched raw blob with the extracted sidecar.
        let mut combined = Vec::with_capacity(raw_blob.len() + sidecar.len() + ulen);
        combined.extend_from_slice(&raw_blob);
        combined.extend_from_slice(sidecar);
        combined.extend_from_slice(&(raw_blob.len() as u64).to_le_bytes());

        std::fs::write(&snapshot_path, &combined).expect("Failed to write cross-compiled snapshot");
        eprintln!(
            "[obscura-js build.rs] Cross-compiled snapshot written: {} bytes (v8_blob={}, sidecar={})",
            combined.len(),
            raw_blob.len(),
            sidecar.len()
        );

        println!(
            "cargo:rustc-env=OBSCURA_SNAPSHOT_PATH={}",
            snapshot_path.display()
        );

        // Mark bootstrap.js as a dependency.
        println!("cargo:rerun-if-changed=js/bootstrap.js");
    } else {
        // Native build: use the host V8 directly (snapshot matches the target).
        generate_host_snapshot(bootstrap_js, &snapshot_path);
    }
}

/// Generate a snapshot using the host V8 (for native builds or as fallback).
fn generate_host_snapshot(bootstrap_js: &str, snapshot_path: &PathBuf) {
    assert!(bootstrap_js.is_ascii(), "bootstrap source must be ASCII; use Unicode escapes in literals");
    // Compiler intrinsics are confined to this build process and an unretained hook.
    deno_core::v8::V8::set_flags_from_string("--allow-natives-syntax");
    let compiler = r#""use strict";
Object.defineProperty(globalThis, '__obscura_snapshot_compile', {
  configurable: true,
  value(helpers) {
    const functions = new Set(helpers);
    // Deno creates the real op wrappers at runtime. Compile the shared
    // function literals for common arities without invoking an op, allocating
    // a promise ID or adding anything to the captured op table. Each original
    // signature includes Deno's leading promise ID.
    const { setUpAsyncStub } = globalThis.Deno.core;
    functions.add(setUpAsyncStub);
    functions.add(setUpAsyncStub('', function(id, a, b) {}));
    functions.add(setUpAsyncStub('', function(id, a, b, c) {}));
    functions.add(setUpAsyncStub('', function(id, a, b, c, d, e, f, g, h, i) {}));
    const targets = [
      [Node, ['nodeType', 'textContent', 'parentNode', 'isConnected', 'getRootNode', 'appendChild', 'insertBefore', 'removeChild']],
      [Element, ['nodeType', 'localName', 'tagName', 'innerHTML', 'getAttribute', 'setAttribute', 'removeAttribute', 'classList', 'querySelector', 'querySelectorAll', 'id', 'append', 'dispatchEvent']],
      [DOMTokenList, ['toggle', 'add', 'remove', '_tokens', '_write']],
      [Document, ['title', 'body', 'documentElement', 'getElementById', 'querySelector', 'querySelectorAll', 'createElement', 'createTextNode']],
      [HTMLImageElement, ['src']],
      [Text, ['nodeType']],
      [Screen, ['width', 'height', 'availHeight']],
      [NodeList, [Symbol.iterator]],
      [Response, ['text', 'json', 'bodyUsed']],
      [Headers, ['get', 'set']],
      [URL, ['href', 'toString', 'origin']],
    ];
    for (const [constructor, names] of targets) {
      functions.add(constructor);
      for (const name of names) {
        const descriptor = Object.getOwnPropertyDescriptor(constructor.prototype, name);
        if (!descriptor) throw Error('Missing snapshot member: ' + constructor.name + '.' + String(name));
        for (const fn of [descriptor.value, descriptor.get, descriptor.set]) {
          if (typeof fn === 'function') functions.add(fn);
        }
      }
    }
    for (const fn of functions) %EnsureFeedbackVectorForFunction(fn);
  },
});
"#;
    let bootstrap_js = format!("{compiler}{bootstrap_js}");
    let output = deno_core::snapshot::create_snapshot(
        deno_core::snapshot::CreateSnapshotOptions {
            cargo_manifest_dir: env!("CARGO_MANIFEST_DIR"),
            startup_snapshot: None,
            skip_op_registration: true,
            // Extension sources are stored once outside V8's heap, not copied into every isolate.
            extensions: vec![deno_core::Extension {
                name: "obscura_bootstrap",
                js_files: vec![deno_core::ExtensionFileSource::new_computed(
                    "<obscura:bootstrap>", bootstrap_js.into(),
                )].into(),
                ..Default::default()
            }],
            extension_transpiler: None,
            with_runtime_cb: Some(Box::new(|runtime| {
                runtime.execute_script("<obscura:snapshot-check>",
                    "if ('__obscura_snapshot_compile' in globalThis) throw Error('Snapshot compiler hook was retained');")
                    .expect("snapshot compiler hook must not reach page realms");
            })),
        },
        None,
    )
    .expect("Failed to create V8 snapshot");

    std::fs::write(&snapshot_path, &*output.output).expect("Failed to write snapshot");
    println!("cargo:rustc-cfg=obscura_external_bootstrap");
    println!(
        "cargo:rustc-env=OBSCURA_SNAPSHOT_PATH={}",
        snapshot_path.display()
    );

    for file in &output.files_loaded_during_snapshot {
        println!("cargo:rerun-if-changed={}", file.display());
    }
}

/// Find the cross-mksnapshot binary for the target architecture.
fn find_cross_mksnapshot(target_dir: &std::path::Path, target: &str, profile: &str) -> Option<PathBuf> {
    let gn_out = target_dir.join(profile).join("gn_out");

    // Determine the cross directory name based on host and target architectures.
    // Common patterns: clang_x64_v8_arm64, clang_x64_v8_arm, etc.
    let host_arch = if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "unknown"
    };

    let target_v8_arch = if target.contains("aarch64") || target.contains("arm64") {
        "arm64"
    } else if target.contains("x86_64") || target.contains("x64") {
        "x64"
    } else if target.contains("arm") {
        "arm"
    } else if target.contains("x86") {
        "x86"
    } else {
        "unknown"
    };

    // Try the cross directory first (e.g., clang_x64_v8_arm64)
    let cross_dir_name = format!("clang_{host_arch}_v8_{target_v8_arch}");
    let cross_mksnapshot = gn_out.join(&cross_dir_name).join("mksnapshot");
    if cross_mksnapshot.exists() {
        return Some(cross_mksnapshot);
    }

    // Try without the host arch prefix (e.g., just clang_x64_v8_arm64)
    for entry in std::fs::read_dir(&gn_out).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("clang_") && name_str.contains(&format!("v8_{target_v8_arch}")) {
            let candidate = entry.path().join("mksnapshot");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Strips `//` and `/* ... */` comments, trims outer horizontal indentation
/// outside template literals, and collapses blank lines from ASCII JS source
/// while preserving string, template, and regex literals byte-for-byte.
///
/// Preserves newline boundaries after stripped comments so Automatic Semicolon
/// Insertion (ASI) semantics remain strictly unchanged.
fn strip_js_comments_and_blank_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len * 3 / 4);
    let mut i = 0usize;
    let mut at_line_start = true;
    // Track template literal brace nesting depth (`${ ... }`) so comments inside
    // template expressions can be stripped while raw template chunks stay verbatim.
    let mut template_brace_stack: Vec<usize> = Vec::new();
    let mut brace_depth: usize = 0;
    // Track whether the previous non-whitespace token permits a regex literal `/.../`.
    let mut regex_allowed = true;

    while i < len {
        let b = bytes[i];

        // Skip leading horizontal whitespace at line starts (outside raw template chunks).
        if at_line_start && (b == b' ' || b == b'\t') {
            i += 1;
            continue;
        }
        if at_line_start && (b == b'\n' || b == b'\r') {
            i += 1;
            continue;
        }

        // Single-quoted or double-quoted string literal: copy verbatim.
        if b == b'\'' || b == b'"' {
            let quote = b;
            at_line_start = false;
            out.push(b as char);
            i += 1;
            while i < len {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < len {
                    out.push(bytes[i] as char);
                    i += 1;
                } else if c == quote {
                    break;
                }
            }
            regex_allowed = false;
            continue;
        }

        // Template literal start (`...`) or continuation after `}` closing `${...}`.
        if b == b'`' || (b == b'}' && template_brace_stack.last().copied() == Some(brace_depth)) {
            at_line_start = false;
            if b == b'}' {
                template_brace_stack.pop();
            }
            out.push(b as char);
            i += 1;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && i + 1 < len {
                    out.push('\\');
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if c == b'`' {
                    out.push('`');
                    i += 1;
                    regex_allowed = false;
                    break;
                }
                if c == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                    out.push('$');
                    out.push('{');
                    i += 2;
                    brace_depth += 1;
                    template_brace_stack.push(brace_depth);
                    regex_allowed = true;
                    break;
                }
                out.push(c as char);
                i += 1;
            }
            continue;
        }

        // Line comment `//...`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if !at_line_start {
                while out.ends_with(' ') || out.ends_with('\t') {
                    out.pop();
                }
                out.push('\n');
                at_line_start = true;
            }
            if i < len && bytes[i] == b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment `/*...*/`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut saw_newline = false;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    saw_newline = true;
                }
                i += 1;
            }
            if i + 1 < len {
                i += 2;
            } else {
                i = len;
            }
            if !at_line_start {
                if saw_newline {
                    while out.ends_with(' ') || out.ends_with('\t') {
                        out.pop();
                    }
                    out.push('\n');
                    at_line_start = true;
                } else if !out.ends_with(' ') && !out.ends_with('\n') {
                    out.push(' ');
                }
            }
            continue;
        }

        // Regex literal `/.../[flags]`
        if b == b'/' && regex_allowed {
            at_line_start = false;
            out.push('/');
            i += 1;
            let mut in_class = false;
            while i < len {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < len {
                    out.push(bytes[i] as char);
                    i += 1;
                } else if c == b'[' {
                    in_class = true;
                } else if c == b']' {
                    in_class = false;
                } else if c == b'/' && !in_class {
                    break;
                } else if c == b'\n' {
                    break;
                }
            }
            while i < len && bytes[i].is_ascii_alphabetic() {
                out.push(bytes[i] as char);
                i += 1;
            }
            regex_allowed = false;
            continue;
        }

        if b == b'\n' || b == b'\r' {
            while out.ends_with(' ') || out.ends_with('\t') {
                out.pop();
            }
            if !out.ends_with('\n') && !out.is_empty() {
                out.push('\n');
            }
            at_line_start = true;
            i += 1;
            continue;
        }

        // Identifier / keyword token (disambiguates `return /re/` vs `a / b`).
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            at_line_start = false;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                out.push(bytes[i] as char);
                i += 1;
            }
            let ident = &src[start..i];
            regex_allowed = matches!(
                ident,
                "return"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "throw"
                    | "case"
                    | "in"
                    | "instanceof"
                    | "of"
                    | "new"
                    | "else"
                    | "do"
                    | "yield"
                    | "await"
            );
            continue;
        }

        // Numeric literal
        if b.is_ascii_digit() {
            at_line_start = false;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
            {
                out.push(bytes[i] as char);
                i += 1;
            }
            regex_allowed = false;
            continue;
        }

        // Punctuation & whitespace
        if b == b'{' {
            brace_depth += 1;
            regex_allowed = true;
        } else if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            regex_allowed = true;
        } else if (b == b'+' && i + 1 < len && bytes[i + 1] == b'+')
            || (b == b'-' && i + 1 < len && bytes[i + 1] == b'-')
        {
            at_line_start = false;
            out.push(b as char);
            out.push(bytes[i + 1] as char);
            i += 2;
            regex_allowed = false;
            continue;
        } else if matches!(
            b,
            b'(' | b'[' | b',' | b';' | b':' | b'?' | b'=' | b'!' | b'&' | b'|' | b'^' | b'~'
                | b'+' | b'-' | b'*' | b'%' | b'<' | b'>'
        ) {
            regex_allowed = true;
        } else if matches!(b, b')' | b']') {
            regex_allowed = false;
        }

        at_line_start = false;
        out.push(b as char);
        i += 1;
    }

    out
}
