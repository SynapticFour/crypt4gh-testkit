//! Runs the testkit against crypt4gh-rs. Usage: crypt4gh-testkit-runner <testdata> > results/rust.jsonl
//! Output: one JSON object per line, the same shape as runners/python/run.py.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use crypt4gh::{keys, Keys};
use sha2::{Digest, Sha256};

type Meta = BTreeMap<String, Vec<String>>;

fn parse(path: &Path) -> (Meta, Vec<u8>) {
	let raw = std::fs::read(path).expect("read vector");
	let split = raw.windows(2).position(|w| w == b"\n\n").expect("header/body separator");
	let mut meta = Meta::new();
	for line in std::str::from_utf8(&raw[..split]).expect("utf-8 header").lines() {
		let (k, v) = line.split_once(": ").expect("key: value");
		meta.entry(k.to_string()).or_default().push(v.to_string());
	}
	let mut body = raw[split + 2..].to_vec();
	if one(&meta, "compressed") == Some("zlib") {
		let mut out = Vec::new();
		flate2::read::ZlibDecoder::new(&body[..]).read_to_end(&mut out).expect("zlib");
		body = out;
	}
	(meta, body)
}

fn one<'a>(meta: &'a Meta, key: &str) -> Option<&'a str> {
	meta.get(key).and_then(|v| v.first()).map(String::as_str)
}

fn run_file(meta: &Meta, body: &[u8]) -> (&'static str, String) {
	let keys: Vec<Keys> = meta
		.get("secret key")
		.into_iter()
		.flatten()
		.map(|sk| Keys { method: 0, privkey: hex::decode(sk).unwrap(), recipient_pubkey: vec![] })
		.collect();
	let start: usize = one(meta, "range start").map_or(0, |s| s.parse().unwrap());
	let span: Option<usize> = one(meta, "range span").map(|s| s.parse().unwrap());
	let mut out = Vec::new();
	let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		crypt4gh::decrypt(&keys, &mut &body[..], &mut out, start, span, &None)
	}));
	let error = match caught {
		Ok(Ok(())) => None,
		Ok(Err(e)) => Some(e.to_string()),
		Err(_) => Some("panic".to_string()),
	};
	let digest = hex::encode(Sha256::digest(&out));
	let payload = one(meta, "payload").unwrap_or_default();
	if one(meta, "expect") == Some("success") {
		return match error {
			Some(e) => ("fail", format!("error: {e}")),
			None if digest != payload => ("fail", format!("wrong plaintext ({} bytes)", out.len())),
			None => ("pass", String::new()),
		};
	}
	match error {
		None => ("fail", format!("accepted ({} bytes released)", out.len())),
		Some(e) if e == "panic" => ("fail", "panic".into()),
		Some(e) if !out.is_empty() && digest != payload => {
			("fail", format!("released {} bytes that do not match the payload hash; {e}", out.len()))
		},
		Some(e) => ("pass", e),
	}
}

fn run_key(meta: &Meta, body: &[u8]) -> (&'static str, String) {
	let kind = one(meta, "kind").unwrap_or_default();
	let path: PathBuf = std::env::temp_dir().join(format!("c4gh-testkit-{}.key", std::process::id()));
	std::fs::write(&path, body).unwrap();
	let private = kind.ends_with("private key");
	let passphrase = one(meta, "passphrase").unwrap_or_default().to_string();
	let caught = std::panic::catch_unwind(|| {
		if private {
			keys::get_private_key(path.clone(), Ok(passphrase.clone()))
		} else {
			let pk = keys::get_public_key(path.clone())?;
			if one(meta, "expect") != Some("success") {
				// A bad public key may also be refused when it is used.
				let recipients = [Keys { method: 0, privkey: vec![1; 32], recipient_pubkey: pk.clone() }]
					.into_iter()
					.collect();
				crypt4gh::encrypt(&recipients, &mut &b"x"[..], &mut Vec::new(), 0, None)?;
			}
			Ok(pk)
		}
	});
	let _ = std::fs::remove_file(&path);
	let want = one(meta, if private { "secret key" } else { "public key" }).unwrap_or_default();
	let success = one(meta, "expect") == Some("success");
	match caught {
		Err(_) => ("fail", "panic".into()),
		Ok(Ok(got)) if success && hex::encode(&got[..got.len().min(32)]) == want => ("pass", String::new()),
		Ok(Ok(_)) if success => ("fail", "wrong key".into()),
		Ok(Ok(_)) => ("fail", "accepted".into()),
		Ok(Err(e)) if success => ("fail", format!("error: {e}")),
		Ok(Err(e)) => ("pass", e.to_string()),
	}
}

fn json(s: &str) -> String {
	let mut out = String::from("\"");
	for c in s.chars().take(300) {
		match c {
			'"' => out.push_str("\\\""),
			'\\' => out.push_str("\\\\"),
			c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
			c => out.push(c),
		}
	}
	out + "\""
}

fn main() {
	std::panic::set_hook(Box::new(|_| {}));
	let root = PathBuf::from(std::env::args().nth(1).expect("usage: runner <testdata>"));
	let label = std::env::var("IMPLEMENTATION").unwrap_or_else(|_| "crypt4gh-rs (SynapticFour, main)".into());
	println!("{{\"implementation\": {}}}", json(&label));
	for (sub, f) in [("file", run_file as fn(&Meta, &[u8]) -> _), ("key", run_key)] {
		let mut paths: Vec<_> = std::fs::read_dir(root.join(sub)).unwrap().map(|e| e.unwrap().path()).collect();
		paths.sort();
		for path in paths {
			let (meta, body) = parse(&path);
			let (result, detail) = f(&meta, &body);
			let name = path.file_name().unwrap().to_string_lossy();
			println!(
				"{{\"vector\": {}, \"expect\": {}, \"result\": \"{result}\", \"detail\": {}}}",
				json(&format!("{sub}/{name}")),
				json(one(&meta, "expect").unwrap_or_default()),
				json(&detail)
			);
		}
	}
}
