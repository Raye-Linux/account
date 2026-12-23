//! Changing the account's email address: the two calls, and what a
//! refusal means for the pages. The password and codes pass through and
//! are kept nowhere.

use serde_json::json;

use crate::api::{ApiError, Client};

/// Asks the server to mail a code to `new_email`. `totp` is empty until
/// the server has asked for the authenticator code.
pub fn start(c: &mut Client, password: &str, totp: &str, new_email: &str) -> Result<(), ApiError> {
    let mut body = json!({"password": password, "new_email": new_email});
    if !totp.is_empty() {
        body["totp"] = json!(totp);
    }
    c.no_content("POST", "/v1/me/email/change", Some(&body))
}

/// Finishes the change with the code mailed to the new address.
pub fn confirm(c: &mut Client, code: &str) -> Result<(), ApiError> {
    c.no_content("POST", "/v1/me/email/change/confirm", Some(&json!({"code": code})))
}

/// The code the pages turn into words.
pub fn reason(e: &ApiError) -> &'static str {
    match e {
        ApiError::SignedOut => "signed_out",
        ApiError::Offline(_) => "offline",
        ApiError::Server(429, ..) => "too_many",
        ApiError::Server(_, error, _) => match error.as_str() {
            "password_required" | "wrong_password" => "password",
            "totp_required" => "totp_needed",
            "wrong_totp" => "totp",
            "invalid_code" => "bad_code",
            // the only other 400: the address is not one that can be used
            "invalid_request" => "address",
            _ => "server",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::Secrets;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// Answers one request with `status`; hands back the request line and body.
    fn one_shot(status: &'static str) -> (Client, std::thread::JoinHandle<(String, String)>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let t = std::thread::spawn(move || {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut s = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(_) => assert!(std::time::Instant::now() < until, "nothing was asked"),
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            };
            s.set_nonblocking(false).unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let (mut first, mut length) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if first.is_empty() {
                    first = line.trim_end().to_owned();
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let reply = match status.strip_prefix("204") {
                Some(_) => String::new(),
                None => format!(r#"{{"error":"{}","message":"words"}}"#, status.split(' ').next_back().unwrap()),
            };
            write!(s, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
            (first, String::from_utf8(body).unwrap())
        });
        let secrets = Secrets {
            access_token: "A".into(),
            refresh_token: "R".into(),
            access_expires: i64::MAX / 2,
            device_id: uuid::Uuid::nil(),
            device_key: String::new(),
        };
        (Client::new(url, secrets), t)
    }

    #[test]
    fn start_sends_the_authenticator_code_only_when_there_is_one() {
        let (mut c, t) = one_shot("204 No Content");
        start(&mut c, "pw", "", "new@example.org").unwrap();
        let (first, body) = t.join().unwrap();
        assert_eq!(first, "POST /v1/me/email/change HTTP/1.1");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body, json!({"password": "pw", "new_email": "new@example.org"}));

        let (mut c, t) = one_shot("204 No Content");
        start(&mut c, "pw", "123456", "new@example.org").unwrap();
        let body: serde_json::Value = serde_json::from_str(&t.join().unwrap().1).unwrap();
        assert_eq!(body["totp"], json!("123456"));
    }

    #[test]
    fn confirm_sends_the_mailed_code() {
        let (mut c, t) = one_shot("204 No Content");
        confirm(&mut c, "654321").unwrap();
        let (first, body) = t.join().unwrap();
        assert_eq!(first, "POST /v1/me/email/change/confirm HTTP/1.1");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap(), json!({"code": "654321"}));
    }

    // The last word of each status line is the error code of the answer.
    #[test]
    fn each_refusal_has_its_own_reason() {
        for (status, want) in [
            ("403 Forbidden password_required", "password"),
            ("403 Forbidden wrong_password", "password"),
            ("403 Forbidden totp_required", "totp_needed"),
            ("403 Forbidden wrong_totp", "totp"),
            ("400 Bad_Request invalid_code", "bad_code"),
            ("429 Too_Many slow_down", "too_many"),
            ("400 Bad_Request invalid_request", "address"),
            ("500 Server_Error internal", "server"),
        ] {
            let (mut c, t) = one_shot(status);
            let e = start(&mut c, "pw", "", "new@example.org").unwrap_err();
            assert_eq!(reason(&e), want, "{status}");
            t.join().unwrap();
        }
        assert_eq!(reason(&ApiError::Offline("x".into())), "offline");
        assert_eq!(reason(&ApiError::SignedOut), "signed_out");
    }
}
