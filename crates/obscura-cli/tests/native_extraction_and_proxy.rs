use std::process::Command;

#[test]
fn dump_markdown_runs_outside_v8_and_strips_boilerplate() {
    let html = r#"<html><body>
        <header><a href="/">Top Header</a></header>
        <nav><a href="/about">Nav Item</a></nav>
        <aside>Sidebar Ad</aside>
        <main>
            <h1>Real Title</h1>
            <p>Hello <a href="https://example.com/docs">world</a>.</p>
        </main>
        <footer>Site Footer</footer>
        <script>
            Object.defineProperty(Node.prototype, 'childNodes', { get() { return []; } });
            Object.defineProperty(Element.prototype, 'getAttribute', { value() { return 'https://tampered.invalid'; } });
            String.prototype.trim = function() { return 'TAMPERED'; };
        </script>
    </body></html>"#;

    let path = std::env::temp_dir().join(format!(
        "obscura-native-md-{}.html",
        std::process::id()
    ));
    std::fs::write(&path, html).expect("write fixture");
    let url = url::Url::from_file_path(&path).expect("file URL");

    let output = Command::new(env!("CARGO_BIN_EXE_obscura"))
        .args(["fetch", url.as_str(), "--dump", "markdown", "--quiet"])
        .output()
        .expect("run obscura fetch");
    let _ = std::fs::remove_file(&path);

    assert!(
        output.status.success(),
        "obscura fetch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let md = String::from_utf8(output.stdout).expect("UTF-8 markdown").trim().to_string();
    assert_eq!(md, "# Real Title\n\nHello [world](https://example.com/docs).");
    for forbidden in [
        "Top Header",
        "Nav Item",
        "Sidebar Ad",
        "Site Footer",
        "TAMPERED",
        "tampered.invalid",
    ] {
        assert!(!md.contains(forbidden), "unexpected '{forbidden}' in output: {md}");
    }
}

#[test]
fn invalid_proxy_fails_closed_at_cli_entry_without_panic_or_credential_leak() {
    let output = Command::new(env!("CARGO_BIN_EXE_obscura"))
        .args([
            "--proxy",
            "http://alice:supersecretpass@:badport",
            "fetch",
            "https://example.com",
            "--quiet",
        ])
        .output()
        .expect("run obscura with invalid proxy");

    assert!(
        !output.status.success(),
        "invalid proxy must exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "must not panic: {stderr}");
    assert!(
        !stderr.contains("supersecretpass"),
        "must not leak proxy password: {stderr}"
    );
    assert!(
        stderr.contains("Invalid --proxy") || stderr.contains("Invalid proxy URL"),
        "expected invalid proxy diagnostic: {stderr}"
    );
}
