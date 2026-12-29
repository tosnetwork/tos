/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! A vault server on this machine that keeps its entries in memory and can
//! fail at a chosen write. It answers the requests this crate sends the way
//! the real server does, including success for a second create request.
use aes_kw::Kek;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{pkcs8::DecodePrivateKey, Signer, SigningKey};
use rsa::{
    pkcs8::{EncodePublicKey, LineEnding},
    RsaPrivateKey,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};
use tokio::sync::oneshot::{channel, Receiver, Sender};

pub const TOKEN: &str = "hidden-access-token";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The connection breaks before the server handles the request.
    RequestLost,
    /// The server answers with an error and changes nothing.
    Refused,
    /// The server does the write, and the connection breaks before the answer.
    AnswerLost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitKey {
    pub kind: String,
    pub exportable: bool,
    pub imported: bool,
    pub seeds: Vec<[u8; 32]>,
}

/// Everything the server stores.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stored {
    pub keys: BTreeMap<String, TransitKey>,
    /// The versions of each key-value entry, by path.
    pub values: BTreeMap<String, Vec<Value>>,
}

#[derive(Default)]
struct State {
    stored: Stored,
    /// The write to disturb, counted from 1, and how.
    fault: Option<(usize, Fault)>,
    /// Sent instead of handling any request.
    fixed_answer: Option<(u16, String, String)>,
    /// The request to hold back, by a part of its "METHOD path".
    pause: Option<(&'static str, Sender<()>, Receiver<()>)>,
    /// Requests that are refused, by a part of their "METHOD path".
    forbidden: Option<&'static str>,
    requests: Vec<String>,
}

#[derive(Clone)]
pub struct Server {
    pub port: u16,
    state: Arc<Mutex<State>>,
}

impl Server {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the test server");
        let port = listener.local_addr().expect("address of the test server").port();
        let server = Self { port, state: Arc::default() };
        let handler = server.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let handler = handler.clone();
                std::thread::spawn(move || handler.serve(stream));
            }
        });
        server
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn url(&self) -> String {
        format!("hashicorp://http://127.0.0.1:{}?api_key={TOKEN}", self.port)
    }

    pub fn stored(&self) -> Stored {
        self.state().stored.clone()
    }

    /// Every request so far, as "METHOD path token".
    pub fn requests(&self) -> Vec<String> {
        self.state().requests.clone()
    }

    pub fn fail_write(&self, number: usize, fault: Fault) {
        self.state().fault = Some((number, fault));
    }

    pub fn fault_is_pending(&self) -> bool {
        self.state().fault.is_some()
    }

    /// Holds back the next request with this part in its "METHOD path". The
    /// receiver tells when it has arrived, the sender lets it go on.
    pub fn pause(&self, part: &'static str) -> (Receiver<()>, Sender<()>) {
        let (arrived, on_arrival) = channel();
        let (go_on, on_release) = channel();
        self.state().pause = Some((part, arrived, on_release));
        (on_arrival, go_on)
    }

    pub fn change_type(&self, name: &str, kind: &str) {
        self.state().stored.keys.get_mut(name).expect("stored key").kind = kind.to_owned();
    }

    pub fn forbid(&self, part: &'static str) {
        self.state().forbidden = Some(part);
    }

    pub fn answer_always(&self, status: u16, headers: &str, body: &str) {
        self.state().fixed_answer = Some((status, headers.to_owned(), body.to_owned()));
    }

    fn serve(&self, mut stream: TcpStream) {
        let Some((method, path, token, body)) = read_request(&stream) else {
            return;
        };
        let line = format!("{method} {path}");
        let pause = self.state().pause.take_if(|(part, ..)| line.contains(*part));
        if let Some((_, arrived, on_release)) = pause {
            let _ = arrived.send(());
            let _ = on_release.blocking_recv();
        }
        let answer = {
            let mut state = self.state();
            state.requests.push(format!("{method} {path} {token}"));
            if let Some(answer) = state.fixed_answer.clone() {
                Some(answer)
            } else if state.forbidden.is_some_and(|part| line.contains(part)) {
                Some(error(403, "permission denied"))
            } else {
                state.answer(&method, &path, &body)
            }
        };
        // Without an answer the connection closes, as after a crash.
        let Some((status, headers, body)) = answer else {
            return;
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status} Answer\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        );
    }
}

fn read_request(stream: &TcpStream) -> Option<(String, String, String, Value)> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let (mut length, mut token) = (0usize, String::from("-"));
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let Some((name, value)) = header.trim_end().split_once(": ") else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().ok()?,
            "x-vault-token" => token = value.to_owned(),
            _ => {}
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    Some((method, path, token, serde_json::from_slice(&body).unwrap_or(Value::Null)))
}

type Answer = (u16, String, String);

fn ok(data: Value) -> Answer {
    (200, String::new(), json!({ "data": data }).to_string())
}

fn error(status: u16, message: &str) -> Answer {
    (status, String::new(), json!({ "errors": [message] }).to_string())
}

impl State {
    fn answer(&mut self, method: &str, path: &str, body: &Value) -> Option<Answer> {
        let fault = match self.fault {
            Some((number, fault)) if method == "POST" => {
                self.fault = (number > 1).then_some((number - 1, fault));
                (number == 1).then_some(fault)
            }
            _ => None,
        };
        match fault {
            Some(Fault::RequestLost) => None,
            Some(Fault::Refused) => Some(error(503, "the server is not available")),
            Some(Fault::AnswerLost) => {
                self.handle(method, path, body);
                None
            }
            None => Some(self.handle(method, path, body)),
        }
    }

    fn handle(&mut self, method: &str, path: &str, body: &Value) -> Answer {
        let path = path.strip_prefix("/v1/").unwrap_or(path);
        if let Some(path) = path.strip_prefix("transit/") {
            return self.transit(method, path, body);
        }
        if let Some(path) = path.strip_prefix("secret/") {
            return self.key_value(method, path, body);
        }
        error(404, "unknown path")
    }

    fn transit(&mut self, method: &str, path: &str, body: &Value) -> Answer {
        let keys = &mut self.stored.keys;
        let exportable = body["exportable"].as_bool().unwrap_or(false);
        match (method, path.split('/').collect::<Vec<_>>().as_slice()) {
            ("GET", ["wrapping_key"]) => ok(json!({ "public_key": wrapping_key_pem() })),
            ("LIST", ["keys"]) => ok(json!({ "keys": keys.keys().collect::<Vec<_>>() })),
            ("GET", ["keys", name]) => match keys.get(*name) {
                Some(key) => ok(describe(key)),
                None => error(404, ""),
            },
            ("POST", ["keys", name]) => {
                if keys.contains_key(*name) {
                    let warning = format!("key {name} already existed");
                    return (200, String::new(), json!({ "warnings": [warning] }).to_string());
                }
                let (kind, seeds) = ("ed25519".to_owned(), vec![rand::random()]);
                let key = TransitKey { kind, exportable, imported: false, seeds };
                keys.insert((*name).to_owned(), key);
                ok(json!({}))
            }
            ("POST", ["keys", name, "import"]) => {
                if keys.contains_key(*name) {
                    return error(500, "the import path cannot be used with an existing key");
                }
                let (kind, seeds) = ("ed25519".to_owned(), vec![unwrap_import(body)]);
                let key = TransitKey { kind, exportable, imported: true, seeds };
                keys.insert((*name).to_owned(), key);
                ok(json!({}))
            }
            ("POST", ["keys", name, "import_version"]) => match keys.get_mut(*name) {
                Some(key) if key.imported => {
                    key.seeds.push(unwrap_import(body));
                    ok(json!({}))
                }
                _ => error(500, "import_version can only be used with an imported key"),
            },
            ("POST", ["keys", name, "config"]) => match keys.get(*name) {
                Some(_) => ok(json!({})),
                None => error(400, "no existing key could be found"),
            },
            ("DELETE", ["keys", name]) => match keys.remove(*name) {
                Some(_) => (204, String::new(), String::new()),
                None => error(400, "could not delete key; not found"),
            },
            ("POST", ["sign", name]) => match keys.get(*name).and_then(|key| key.seeds.last()) {
                Some(seed) => {
                    let input = body["input"].as_str().expect("input");
                    let message = STANDARD.decode(input).expect("input encoding");
                    let signature = SigningKey::from_bytes(seed).sign(&message).to_bytes();
                    let signature = format!("vault:v1:{}", STANDARD.encode(signature));
                    ok(json!({ "signature": signature }))
                }
                None => error(400, "signing key not found"),
            },
            ("GET", ["export", "signing-key", name]) => match keys.get(*name) {
                Some(key) if key.exportable => ok(json!({ "keys": versions(key, |seed| {
                    let pair = SigningKey::from_bytes(seed).to_keypair_bytes();
                    json!(STANDARD.encode(pair))
                }) })),
                Some(_) => error(400, "key is not exportable"),
                None => error(404, ""),
            },
            _ => error(405, "unsupported operation"),
        }
    }

    fn key_value(&mut self, method: &str, path: &str, body: &Value) -> Answer {
        let values = &mut self.stored.values;
        match (method, path.split_once('/')) {
            ("LIST", Some(("metadata", folder))) => {
                let prefix = format!("{folder}/");
                let names: Vec<_> =
                    values.keys().filter_map(|path| path.strip_prefix(&prefix)).collect();
                ok(json!({ "keys": names }))
            }
            ("GET", Some(("data", path))) => match values.get(path).and_then(|v| v.last()) {
                Some(value) => ok(json!({ "data": value })),
                None => error(404, ""),
            },
            ("POST", Some(("data", path))) => {
                let versions = values.entry(path.to_owned()).or_default();
                let expected = body["options"]["cas"].as_u64();
                if expected.is_some_and(|cas| cas != versions.len() as u64) {
                    return error(400, "check-and-set parameter did not match the current version");
                }
                versions.push(body["data"].clone());
                ok(json!({}))
            }
            // Removes every version, so that the next write is the first.
            ("DELETE", Some(("metadata", path))) => {
                values.remove(path);
                (204, String::new(), String::new())
            }
            _ => error(405, "unsupported operation"),
        }
    }
}

fn versions(key: &TransitKey, value: impl Fn(&[u8; 32]) -> Value) -> Value {
    let list = key.seeds.iter().enumerate();
    Value::Object(list.map(|(index, seed)| ((index + 1).to_string(), value(seed))).collect())
}

fn describe(key: &TransitKey) -> Value {
    json!({
        "type": key.kind,
        "exportable": key.exportable,
        "imported_key": key.imported,
        "latest_version": key.seeds.len(),
        "keys": versions(key, |seed| json!({
            "creation_time": "2026-01-01T00:00:00Z",
            "public_key": STANDARD.encode(SigningKey::from_bytes(seed).verifying_key()),
        })),
    })
}

/// Small, because it protects nothing and is made for every test run.
fn wrapping_key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        RsaPrivateKey::new(&mut rand::thread_rng(), 1024).expect("test wrapping key")
    })
}

fn wrapping_key_pem() -> String {
    wrapping_key().to_public_key().to_public_key_pem(LineEnding::LF).expect("wrapping key text")
}

fn unwrap_import(body: &Value) -> [u8; 32] {
    let text = body["ciphertext"].as_str().expect("ciphertext");
    let combined = STANDARD.decode(text).expect("ciphertext encoding");
    let (wrapped_aes, wrapped_key) = combined.split_at(128);
    let aes_key = wrapping_key()
        .decrypt(rsa::Oaep::new::<sha2::Sha256>(), wrapped_aes)
        .expect("wrapped transfer key");
    let kek = Kek::<aes::Aes256>::try_from(aes_key.as_slice()).expect("transfer key");
    // The wrapping adds one block of 8 bytes.
    let mut buffer = vec![0u8; wrapped_key.len() - 8];
    let der = kek.unwrap_with_padding(wrapped_key, &mut buffer).expect("wrapped key");
    SigningKey::from_pkcs8_der(der).expect("imported key").to_bytes()
}
