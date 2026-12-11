// SPDX-License-Identifier: MIT OR Apache-2.0
//! The sample configuration each installer writes must start the server it just installed,
//! and every setting in it must be one the server reads.
#![cfg(feature = "api-server")]

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use auth_framework::LayeredConfigBuilder;

const PLACEHOLDER: &str = "CHANGE_THIS_TO_A_SECURE_RANDOM_KEY";
const HEADER: &str = "# AuthFramework Configuration File";

/// The text between the config header and the line that closes the here-document.
fn sample(script: &str, terminator: &str) -> String {
    let script = script.replace("\r\n", "\n");
    let start = script.find(HEADER).expect("sample config header");
    let length = script[start..]
        .find(&format!("\n{terminator}\n"))
        .expect("end of the sample config");
    script[start..start + length].to_string()
}

fn samples() -> [(&'static str, String); 2] {
    [
        (
            "install.sh",
            sample(include_str!("../scripts/install.sh"), "EOF"),
        ),
        (
            "install.ps1",
            sample(include_str!("../scripts/install.ps1"), "\"@"),
        ),
    ]
}

/// Writes the sample as an operator would leave it: only the secret replaced.
fn write(dir: &std::path::Path, text: &str) -> std::path::PathBuf {
    let secret = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let path = dir.join("config.toml");
    std::fs::write(&path, text.replace(PLACEHOLDER, &secret)).unwrap();
    path
}

#[test]
fn the_server_starts_with_each_sample_config() {
    for (name, text) in samples() {
        let dir = tempfile::tempdir().unwrap();
        let config = write(dir.path(), &text);
        let mut command = Command::new(env!("CARGO_BIN_EXE_auth-framework"));
        command
            .arg("--config")
            .arg(&config)
            .args(["--host", "127.0.0.1", "--port", "0"])
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Only what the file says: nothing inherited from the machine running the test.
        for variable in [
            "JWT_SECRET",
            "DATABASE_URL",
            "REDIS_URL",
            "AUTH_ISSUER",
            "AUTH_AUDIENCE",
            "AUTH_STORAGE_ENCRYPTION_KEY",
            "AUTH_STORAGE_ENCRYPTION_KEYS_FILE",
            "ENVIRONMENT",
            "RUST_ENV",
            "RUST_LOG",
        ] {
            command.env_remove(variable);
        }
        let mut child = command.spawn().expect("start the server");

        let (lines, received) = mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut log = String::new();
        let mut started = false;
        while !started && Instant::now() < deadline {
            match received.recv_timeout(Duration::from_millis(100)) {
                Ok(line) => {
                    started = line.contains("Starting auth-framework API server");
                    log.push_str(&line);
                    log.push('\n');
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let mut errors = String::new();
        let _ = child.stderr.take().unwrap().read_to_string(&mut errors);
        assert!(started, "{name}: the server did not start\n{log}\n{errors}");
    }
}

/// Every key in `wanted` must appear in what the server actually parsed.
fn unread(wanted: &toml::Value, parsed: &serde_json::Value, path: &str, out: &mut Vec<String>) {
    let Some(table) = wanted.as_table() else {
        return;
    };
    for (key, value) in table {
        let here = format!("{path}{key}");
        match parsed.get(key) {
            Some(found) => unread(value, found, &format!("{here}."), out),
            None => out.push(here),
        }
    }
}

#[test]
fn every_setting_in_each_sample_config_is_read() {
    for (name, text) in samples() {
        let dir = tempfile::tempdir().unwrap();
        let config = write(dir.path(), &text);
        let settings = LayeredConfigBuilder::new()
            .add_file(&config, true)
            .build()
            .unwrap()
            .get_auth_settings()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut known = settings.clone();
        // Unknown top-level sections are collected here; they are not settings anything reads.
        known.custom.clear();
        let parsed = serde_json::to_value(&known).unwrap();
        let wanted: toml::Value = toml::from_str(&std::fs::read_to_string(&config).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut missing = Vec::new();
        unread(&wanted, &parsed, "", &mut missing);
        assert!(missing.is_empty(), "{name}: never read: {missing:?}");
    }
}
