//! Snapshot tests of `pls parse` output for every file in `test-data/`.
//!
//! Each snapshot holds the JSON, text and PEM output for one fixture. They
//! pin down the exact output so changes to the parsing backend can be checked
//! for (unintended) behavior changes.

use iocraft::prelude::*;
use regex::Regex;
use serde_json::Value;

use crate::{
    components::{
        csr::MultipleCsrView, private_key::MultiplePrivateKeyView,
        public_key::MultiplePublicKeyView, x509::MultipleCertView, ParseResult,
    },
    pem::parse_pems,
};

/// Fields that depend on the current time.
const TIME_RELATIVE_FIELDS: &[&str] = &["expires_in", "valid_in"];

fn redact_time_relative(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if TIME_RELATIVE_FIELDS.contains(&key.as_str()) {
                    *value = Value::String("[time relative]".to_string());
                } else {
                    redact_time_relative(value);
                }
            }
        }
        Value::Array(values) => values.iter_mut().for_each(redact_time_relative),
        _ => {}
    }
}

fn json(result: &ParseResult) -> String {
    let mut value = serde_json::to_value(result).unwrap();
    redact_time_relative(&mut value);
    serde_json::to_string_pretty(&value).unwrap()
}

/// Renders the text output, recording a panic (e.g. a `todo!()` for an
/// unsupported key type) as part of the output instead of failing the test.
fn text(result: &ParseResult) -> String {
    std::panic::catch_unwind(|| render_text(result)).unwrap_or_else(|panic| {
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("<non-string panic>");
        let message = message.split(':').next().unwrap_or(message);
        format!("[panicked: {message}]")
    })
}

fn render_text(result: &ParseResult) -> String {
    let mut out = String::new();

    // Mirrors the `print_*` functions in `components`.
    if !result.certs.is_empty() {
        let certs = result.certs.clone();
        out += &element! { View(margin: 1) { MultipleCertView(certs) } }.to_string();
    }
    if !result.csrs.is_empty() {
        let csrs = result.csrs.clone();
        out += &element! { View(margin: 1) { MultipleCsrView(csrs) } }.to_string();
    }
    if !result.public_keys.is_empty() {
        let pub_keys = result.public_keys.clone();
        out += &element! { View(margin: 1) { MultiplePublicKeyView(pub_keys) } }.to_string();
    }
    if !result.private_keys.is_empty() {
        let priv_keys = result.private_keys.clone();
        out += &element! { View(margin: 1) { MultiplePrivateKeyView(priv_keys) } }.to_string();
    }

    // The validity view prints spans relative to now, e.g. "(in 9y 11mo)".
    let unit = r"\d+(?:y|mo|w|d|h|m|s|ms|µs|ns)";
    let span = format!(r"-?{unit}(?: {unit})*(?: ago)?");
    let relative = Regex::new(&format!(r"\((?:in )?{span}\)|expired {span}")).unwrap();
    let out = relative.replace_all(&out, "([time relative])");

    // Padding after the relative spans differs between the past/future cases.
    out.lines()
        .map(|line| line.trim_end().to_owned() + "\n")
        .collect()
}

fn pem(result: &ParseResult) -> String {
    let certs = result.certs.iter().map(|c| c.pem.as_str());
    let csrs = result.csrs.iter().map(|c| c.pem.as_str());
    let public_keys = result.public_keys.iter().map(|k| k.pem.as_str());
    let private_keys = result.private_keys.iter().map(|k| k.pem.as_str());

    certs
        .chain(csrs)
        .chain(public_keys)
        .chain(private_keys)
        .collect()
}

#[test]
fn parse_output() {
    insta::glob!("../test-data", "**/*", |path| {
        if path.is_dir() {
            return;
        }

        let data = std::fs::read(path).unwrap();
        let result = ParseResult::from_pems(parse_pems(&data).flatten());

        let snapshot = format!(
            "--- json\n{}\n--- text\n{}\n--- pem\n{}",
            json(&result),
            text(&result),
            pem(&result),
        );
        insta::assert_snapshot!(snapshot);
    });
}
