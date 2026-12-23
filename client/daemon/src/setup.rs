//! Signing in during installation. Raye Setup runs
//! `raye-accountd setup-signin` in the live session: the usual browser
//! sign-in, then the tokens go to a 0600 file the installer hands to the new
//! person, and a world-readable status file tells Setup how it went. On the
//! installed system, `serve` takes that file into the keyring once.

use std::future::Future;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{ApiError, Client};
use crate::keyring::Secrets;
use crate::signin::{self, SignInError};

const USAGE: &str = "usage: raye-accountd setup-signin --server URL --device-name NAME --out FILE --status FILE";
const NAME_MAX: usize = 64;
const QUESTIONS_PATH: &str = "/v1/me/recovery-questions";

/// What the status file says. It is world-readable: nothing secret goes in.
pub enum Status<'a> {
    Working,
    SignedIn { name: &'a str, questions: bool },
    Failed,
    Cancelled,
}

/// One line, no "=", at most 64 characters.
fn clean_name(name: &str) -> String {
    let flat: String = name.chars().map(|c| if c.is_control() || c == '=' { ' ' } else { c }).collect();
    flat.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(NAME_MAX).collect()
}

pub fn status_text(s: &Status) -> String {
    match s {
        Status::Working => "state=working\n".into(),
        Status::SignedIn { name, questions } => format!(
            "state=signed-in\nname={}\nquestions={}\n",
            clean_name(name),
            if *questions { "yes" } else { "no" }
        ),
        Status::Failed => "state=failed\n".into(),
        Status::Cancelled => "state=cancelled\n".into(),
    }
}

/// Writes `bytes` to a new file next to `path`, then renames it over
/// `path`: readers see the old file or the new one, never half of one.
/// The temporary file is created exclusively (never through a link) with
/// `mode` from the start. A symlink at `path` is refused.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(std::io::Error::other("refusing to write through a symbolic link"));
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| std::io::Error::other("no file name"))?;
    let tmp = dir.join(format!(".{}.{}.tmp", name.to_string_lossy(), uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        // The umask may have taken bits away; set exactly what was asked.
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub fn write_status(path: &Path, s: &Status) -> std::io::Result<()> {
    write_atomic(path, status_text(s).as_bytes(), 0o644)
}

/// The file with the tokens: 0600 from the moment it exists.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic(path, bytes, 0o600)
}

/// What the installer reads. It copies only `server` and `secrets` to the
/// new person's `setup-signin.json`.
pub fn out_json(server: &str, secrets: &Secrets, display_name: &str, questions: Option<Value>) -> Value {
    json!({
        "server": server,
        "secrets": secrets,
        "access_token": secrets.access_token,
        "questions": questions,
        "display_name": display_name,
    })
}

/// The account's security questions: `{"ids": [...], "verifier": "..."}`,
/// or None when it has none yet (404).
pub fn fetch_questions(client: &mut Client) -> crate::api::Result<Option<Value>> {
    let v: Value = match client.json("GET", QUESTIONS_PATH, None) {
        Ok(v) => v,
        Err(ApiError::Server(404, ..)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let ids: Option<Vec<&str>> = v["ids"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect());
    let verifier = v["verifier"].as_str().filter(|s| s.starts_with("$argon2id$"));
    match (ids, verifier) {
        (Some(ids), Some(verifier)) if ids.len() == 3 && v["ids"].as_array().map(Vec::len) == Some(3) => {
            Ok(Some(json!({ "ids": ids, "verifier": verifier })))
        }
        _ => Err(ApiError::Server(200, String::new(), "unexpected security questions".into())),
    }
}

struct Args {
    server: String,
    device_name: String,
    out: PathBuf,
    status: PathBuf,
}

fn parse_args(args: &[String]) -> Option<Args> {
    let (mut server, mut device_name, mut out, mut status) = (None, String::new(), None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next()?.clone();
        match flag.as_str() {
            "--server" => server = Some(value),
            "--device-name" => device_name = value,
            "--out" => out = Some(PathBuf::from(value)),
            "--status" => status = Some(PathBuf::from(value)),
            _ => return None,
        }
    }
    let server = server?.trim_end_matches('/').to_owned();
    if !(server.starts_with("https://") || server.starts_with("http://")) {
        return None;
    }
    Some(Args { server, device_name: device_name.trim().to_owned(), out: out?, status: status? })
}

enum Outcome {
    SignedIn,
    Cancelled,
    Failed(String),
}

/// `raye-accountd setup-signin ...`: exit 0 once signed in and the file is
/// written, non-zero otherwise.
pub async fn run(args: &[String]) -> ExitCode {
    let Some(a) = parse_args(args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if let Err(e) = write_status(&a.status, &Status::Working) {
        eprintln!("raye-accountd: can't write the status file: {e}");
        return ExitCode::FAILURE;
    }
    let outcome = sign_in(&a).await;
    let status = match &outcome {
        Outcome::SignedIn => return ExitCode::SUCCESS,
        Outcome::Cancelled => Status::Cancelled,
        Outcome::Failed(why) => {
            eprintln!("raye-accountd: setup sign-in failed: {why}");
            Status::Failed
        }
    };
    if let Err(e) = write_status(&a.status, &status) {
        eprintln!("raye-accountd: can't write the status file: {e}");
    }
    ExitCode::FAILURE
}

async fn sign_in(a: &Args) -> Outcome {
    let (pending, url) = match signin::begin(&a.server, false) {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let canceller = pending.canceller();
    let on_signal = tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return };
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        canceller.cancel();
    });
    if let Err(e) = crate::service::open_browser(&url) {
        on_signal.abort();
        return Outcome::Failed(e);
    }
    let mut device = crate::device::current();
    if !a.device_name.is_empty() {
        device.name = a.device_name.chars().take(64).collect();
    }
    let server = a.server.clone();
    let done = tokio::task::spawn_blocking(move || {
        let code = pending.wait_for_code()?;
        let secrets = pending.exchange(&server, &code, &device)?;
        let mut client = Client::new(server, secrets);
        let me: raye_account_common::api::Me = client.json("GET", "/v1/me", None).map_err(SignInError::Api)?;
        let questions = fetch_questions(&mut client).map_err(SignInError::Api)?;
        // A refresh may have rotated the tokens: keep the latest ones.
        Ok::<_, SignInError>((client.secrets, me.display_name, questions))
    })
    .await;
    on_signal.abort();
    let (secrets, name, questions) = match done {
        Ok(Ok(v)) => v,
        Ok(Err(SignInError::Cancelled)) => return Outcome::Cancelled,
        Ok(Err(e)) => return Outcome::Failed(e.to_string()),
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let has_questions = questions.is_some();
    let body = out_json(&a.server, &secrets, &name, questions);
    if let Err(e) = write_private(&a.out, body.to_string().as_bytes()) {
        return Outcome::Failed(format!("can't write the sign-in file: {e}"));
    }
    match write_status(&a.status, &Status::SignedIn { name: &name, questions: has_questions }) {
        Ok(()) => Outcome::SignedIn,
        Err(e) => Outcome::Failed(format!("can't write the status file: {e}")),
    }
}

// ------------------------------------------------------------------ import

/// Left by the installer in the new person's configuration folder.
pub fn setup_file() -> PathBuf {
    crate::state::config_dir().join("raye-account/setup-signin.json")
}

#[derive(Debug, PartialEq, Eq)]
pub enum Import {
    NoFile,
    Imported,
    /// The keyring did not take it: tried again at the next start.
    KeptForRetry,
    /// Not the expected JSON: deleted.
    Malformed,
    /// Not a regular file of this user, or readable by others: not used.
    Refused,
    /// This PC is already signed in (perhaps by hand to another account):
    /// the old Setup sign-in is deleted, never taken.
    AlreadySignedIn,
}

/// `import`, unless this PC is already signed in: then Setup's file (if it
/// is this user's) is deleted without being read, so it can never replace
/// an account signed in later and mix its data on the first sync.
pub async fn import_unless_signed_in<F, Fut>(path: &Path, uid: u32, signed_in: bool, adopt: F) -> Import
where
    F: FnOnce(String, Secrets) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    if !signed_in {
        return import(path, uid, adopt).await;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() && meta.uid() == uid => {
            let _ = std::fs::remove_file(path);
            eprintln!("raye-accountd: already signed in; the sign-in from Setup was deleted, not used");
            Import::AlreadySignedIn
        }
        Ok(_) => Import::Refused,
        Err(_) => Import::NoFile,
    }
}

/// https only, except this machine (lab tests): tokens never travel in clear.
fn trusted_server(server: &str) -> bool {
    if server.starts_with("https://") {
        return true;
    }
    let Some(rest) = server.strip_prefix("http://127.0.0.1") else { return false };
    rest.is_empty() || rest.starts_with(':') || rest.starts_with('/')
}

#[derive(Deserialize)]
struct SetupFile {
    server: String,
    secrets: Secrets,
}

/// Takes the installer's sign-in into the keyring through `adopt`, then
/// deletes the file. `uid` is the user the file must belong to.
pub async fn import<F, Fut>(path: &Path, uid: u32, adopt: F) -> Import
where
    F: FnOnce(String, Secrets) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let Ok(meta) = std::fs::symlink_metadata(path) else { return Import::NoFile };
    if !meta.file_type().is_file() || meta.uid() != uid {
        eprintln!("raye-accountd: {} is not a regular file of this user; not used", path.display());
        return Import::Refused;
    }
    if meta.mode() & 0o077 != 0 {
        // Others could read the tokens: they are not trusted, and not left there.
        eprintln!("raye-accountd: {} was readable by others; deleted, not used", path.display());
        let _ = std::fs::remove_file(path);
        return Import::Refused;
    }
    let bytes = match std::fs::File::open(path).and_then(|f| {
        // The same file that was checked, not one swapped in since.
        let now = f.metadata()?;
        if (now.dev(), now.ino()) != (meta.dev(), meta.ino()) {
            return Err(std::io::Error::other("changed"));
        }
        std::io::Read::bytes(std::io::Read::take(f, 64 * 1024)).collect::<std::io::Result<Vec<u8>>>()
    }) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("raye-accountd: {} could not be read; not used", path.display());
            return Import::Refused;
        }
    };
    let parsed = serde_json::from_slice::<SetupFile>(&bytes)
        .ok()
        .filter(|f| trusted_server(&f.server))
        .filter(|f| f.secrets.signing_key().is_some());
    let Some(file) = parsed else {
        eprintln!("raye-accountd: {} is not a sign-in file; deleted", path.display());
        let _ = std::fs::remove_file(path);
        return Import::Malformed;
    };
    let server = file.server.trim_end_matches('/').to_owned();
    match adopt(server, file.secrets).await {
        Ok(()) => {
            let _ = std::fs::remove_file(path);
            Import::Imported
        }
        Err(e) => {
            eprintln!("raye-accountd: the sign-in from Setup waits for the keyring: {e}");
            Import::KeptForRetry
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn tmp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("raye-setup-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn secrets() -> Secrets {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        Secrets {
            access_token: "ACCESS-SECRET".into(),
            refresh_token: "REFRESH-SECRET".into(),
            access_expires: i64::MAX / 2,
            device_id: uuid::Uuid::nil(),
            device_key: URL_SAFE_NO_PAD.encode([7u8; 32]),
        }
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn uid() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    #[test]
    fn status_lines_carry_no_secret_and_one_clean_name() {
        assert_eq!(status_text(&Status::Working), "state=working\n");
        assert_eq!(status_text(&Status::Failed), "state=failed\n");
        assert_eq!(status_text(&Status::Cancelled), "state=cancelled\n");
        let long = format!("Ana=Tremblay\nstate=signed-in\r{}", "x".repeat(100));
        let text = status_text(&Status::SignedIn { name: &long, questions: true });
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text:?}");
        assert_eq!(lines[0], "state=signed-in");
        assert!(lines[1].starts_with("name=Ana Tremblay state signed-in "), "{text:?}");
        assert_eq!(lines[1]["name=".len()..].chars().count(), NAME_MAX);
        assert!(!lines[1]["name=".len()..].contains('='));
        assert_eq!(lines[2], "questions=yes");
        assert!(status_text(&Status::SignedIn { name: "Ana", questions: false }).ends_with("questions=no\n"));
    }

    #[test]
    fn the_status_file_is_world_readable_and_never_holds_the_secrets() {
        let d = tmp_dir();
        let (status, out) = (d.join("status"), d.join("out.json"));
        let questions = json!({"ids": ["pet", "city", "car"], "verifier": "$argon2id$v=19$m=65536,t=3,p=1$SALT$HASH"});
        let body = out_json("https://account.example", &secrets(), "Ana", Some(questions));
        write_private(&out, body.to_string().as_bytes()).unwrap();
        write_status(&status, &Status::SignedIn { name: "Ana", questions: true }).unwrap();
        let text = std::fs::read_to_string(&status).unwrap();
        for secret in ["ACCESS-SECRET", "REFRESH-SECRET", "argon2", "HASH", &secrets().device_key, "@"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert_eq!(mode(&status), 0o644);
        let out: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(out["access_token"], "ACCESS-SECRET");
        assert_eq!(out["secrets"]["refresh_token"], "REFRESH-SECRET");
        assert_eq!(out["questions"]["ids"][2], "car");
        let back: Secrets = serde_json::from_value(out["secrets"].clone()).unwrap();
        assert_eq!(back.device_key, secrets().device_key, "the secrets are exactly what keyring::store takes");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_out_file_is_0600_from_the_start_and_replaced_atomically() {
        let d = tmp_dir();
        let out = d.join("out.json");
        std::fs::write(&out, "old").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
        let old_ino = std::fs::metadata(&out).unwrap().ino();
        write_private(&out, b"{\"new\":1}").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "{\"new\":1}");
        assert_eq!(mode(&out), 0o600);
        assert_ne!(std::fs::metadata(&out).unwrap().ino(), old_ino, "a new file renamed in, not the old one rewritten");
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left.len(), 1, "no temporary file left: {left:?}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_symlink_at_the_out_path_is_refused() {
        let d = tmp_dir();
        let target = d.join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        let out = d.join("out.json");
        std::os::unix::fs::symlink(&target, &out).unwrap();
        assert!(write_private(&out, b"secret").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(std::fs::symlink_metadata(&out).unwrap().file_type().is_symlink());
        std::fs::remove_dir_all(d).unwrap();
    }

    fn setup_file_in(d: &Path, body: &str, mode: u32) -> PathBuf {
        let p = d.join("setup-signin.json");
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn good_body() -> String {
        json!({"server": "https://account.example/", "secrets": secrets()}).to_string()
    }

    type Seen = Arc<Mutex<Option<(String, String)>>>;

    fn adopt_ok(seen: Seen) -> impl FnOnce(String, Secrets) -> std::future::Ready<Result<(), String>> {
        move |server, s| {
            *seen.lock().unwrap() = Some((server, s.refresh_token));
            std::future::ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn the_setup_file_is_stored_then_deleted() {
        let d = tmp_dir();
        let p = setup_file_in(&d, &good_body(), 0o600);
        let seen: Seen = Arc::default();
        assert_eq!(import(&p, uid(), adopt_ok(seen.clone())).await, Import::Imported);
        assert_eq!(*seen.lock().unwrap(), Some(("https://account.example".into(), "REFRESH-SECRET".into())));
        assert!(!p.exists());
        assert_eq!(import(&p, uid(), adopt_ok(seen)).await, Import::NoFile);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_pc_already_signed_in_never_takes_the_setup_file() {
        let d = tmp_dir();
        let p = setup_file_in(&d, &good_body(), 0o600);
        let seen: Seen = Arc::default();
        let r = import_unless_signed_in(&p, uid(), true, adopt_ok(seen.clone())).await;
        assert_eq!(r, Import::AlreadySignedIn);
        assert_eq!(*seen.lock().unwrap(), None, "the account signed in by hand stays");
        assert!(!p.exists(), "the old Setup sign-in is not kept for later");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_pc_not_signed_in_takes_the_setup_file() {
        let d = tmp_dir();
        let p = setup_file_in(&d, &good_body(), 0o600);
        let seen: Seen = Arc::default();
        assert_eq!(import_unless_signed_in(&p, uid(), false, adopt_ok(seen.clone())).await, Import::Imported);
        assert!(seen.lock().unwrap().is_some());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_plain_http_server_in_the_setup_file_is_refused() {
        let d = tmp_dir();
        let body = good_body().replace("https://account.example", "http://account.example");
        let p = setup_file_in(&d, &body, 0o600);
        let seen: Seen = Arc::default();
        assert_eq!(import(&p, uid(), adopt_ok(seen.clone())).await, Import::Malformed);
        assert_eq!(*seen.lock().unwrap(), None);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn the_setup_file_waits_when_the_keyring_is_not_ready() {
        let d = tmp_dir();
        let p = setup_file_in(&d, &good_body(), 0o600);
        let r = import(&p, uid(), |_, _| std::future::ready(Err("keyring: not yet".to_owned()))).await;
        assert_eq!(r, Import::KeptForRetry);
        assert!(p.exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_malformed_setup_file_is_deleted_unused() {
        let d = tmp_dir();
        for body in ["not json", "{\"server\":\"https://a.example\"}", &json!({"server": "file:///x", "secrets": secrets()}).to_string()] {
            let p = setup_file_in(&d, body, 0o600);
            let seen: Seen = Arc::default();
            assert_eq!(import(&p, uid(), adopt_ok(seen.clone())).await, Import::Malformed, "{body}");
            assert!(seen.lock().unwrap().is_none() && !p.exists(), "{body}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_setup_file_others_can_read_or_that_is_not_ours_is_refused() {
        let d = tmp_dir();
        for m in [0o644, 0o640, 0o604] {
            let p = setup_file_in(&d, &good_body(), m);
            let seen: Seen = Arc::default();
            assert_eq!(import(&p, uid(), adopt_ok(seen.clone())).await, Import::Refused, "{m:o}");
            assert!(seen.lock().unwrap().is_none(), "{m:o}");
        }
        let p = setup_file_in(&d, &good_body(), 0o600);
        let seen: Seen = Arc::default();
        assert_eq!(import(&p, uid().wrapping_add(1), adopt_ok(seen.clone())).await, Import::Refused);
        assert!(seen.lock().unwrap().is_none() && p.exists(), "another user's file is left alone");
        std::fs::remove_file(&p).unwrap();
        let real = setup_file_in(&d, &good_body(), 0o600);
        let link = d.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(import(&link, uid(), adopt_ok(seen.clone())).await, Import::Refused);
        assert!(seen.lock().unwrap().is_none());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Answers one request with `status` and `body`; hands back what was asked.
    fn one_shot(status: &'static str, body: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            write!(s, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            let _ = s.read(&mut [0u8; 1]);
            head
        });
        (url, t)
    }

    #[test]
    fn the_questions_fetch_reads_200_and_takes_404_as_none() {
        let (url, t) = one_shot("200 OK", r#"{"ids":["pet","city","car"],"verifier":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"}"#);
        let mut c = Client::new(url, secrets());
        let got = fetch_questions(&mut c).unwrap().expect("questions");
        assert_eq!(got, json!({"ids": ["pet", "city", "car"], "verifier": "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"}));
        let head = t.join().unwrap();
        assert!(head.starts_with("GET /v1/me/recovery-questions "), "{head}");
        assert!(head.contains("Authorization: Bearer ACCESS-SECRET"), "{head}");

        let (url, t) = one_shot("404 Not Found", r#"{"error":"not_found","message":"not found"}"#);
        let mut c = Client::new(url, secrets());
        assert_eq!(fetch_questions(&mut c).unwrap(), None);
        t.join().unwrap();

        let (url, t) = one_shot("200 OK", r#"{"ids":["pet"],"verifier":"plain"}"#);
        let mut c = Client::new(url, secrets());
        assert!(fetch_questions(&mut c).is_err(), "a strange answer is not taken as questions");
        t.join().unwrap();

        let (url, t) = one_shot("500 Internal Server Error", r#"{"error":"internal","message":"something went wrong"}"#);
        let mut c = Client::new(url, secrets());
        assert!(fetch_questions(&mut c).is_err(), "only a 404 means none");
        t.join().unwrap();
    }

    #[test]
    fn arguments_need_server_out_and_status() {
        let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let a = parse_args(&args(&["--server", "https://a.example/", "--device-name", " Ana's PC ", "--out", "/o", "--status", "/s"])).unwrap();
        assert_eq!((a.server.as_str(), a.device_name.as_str()), ("https://a.example", "Ana's PC"));
        assert!(parse_args(&args(&["--server", "https://a.example", "--out", "/o"])).is_none());
        assert!(parse_args(&args(&["--server", "ftp://a", "--out", "/o", "--status", "/s"])).is_none());
        assert!(parse_args(&args(&["--server", "https://a", "--out", "/o", "--status"])).is_none());
        assert!(parse_args(&args(&["--bogus", "x", "--server", "https://a", "--out", "/o", "--status", "/s"])).is_none());
    }
}
