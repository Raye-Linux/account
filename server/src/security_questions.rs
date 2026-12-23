//! Where security questions are kept and changed: the PC's API, the form on
//! the Security page and the fields of the sign-up page. The rules (catalog,
//! normalization, verifier) are in `questions`.
//!
//! Nothing here signs in to or recovers the online account: the verifier is
//! only handed to a PC already signed in to that account.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::SemaphorePermit;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::pages::{escape, Lang};
use crate::questions::{self, Chosen, Problem, COUNT, MAX_ANSWER_CHARS};
use crate::tokens::AuthDevice;
use crate::web::{back, bad_form, csrf_field, to_signin, tr, MaybeWeb};
use crate::{ratelimit, Shared};

/// The one slot for a verifier hash, or Busy at once: a queue of 64 MiB
/// hashes would only grow, and it must never hold up sign-ins (`heavy`).
pub(crate) fn slot(app: &Shared) -> Result<SemaphorePermit<'_>> {
    app.questions_heavy.try_acquire().map_err(|_| Error::Busy)
}

/// The verifier for `chosen`, off the async threads. `_slot` is the proof
/// that the caller holds the one verifier slot.
pub(crate) async fn new_verifier(_slot: &SemaphorePermit<'_>, chosen: &Chosen) -> Result<String> {
    let chosen = chosen.clone();
    tokio::task::spawn_blocking(move || questions::hash(&chosen))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .map_err(|e| Error::Internal(e.to_string()))
}

/// The ids an account picked and when, never the verifier.
pub(crate) async fn picked(app: &Shared, account: Uuid) -> Result<Option<([String; COUNT], OffsetDateTime)>> {
    let row: Option<(String, String, String, OffsetDateTime)> =
        sqlx::query_as("SELECT q1, q2, q3, updated_at FROM recovery_questions WHERE account_id = $1")
            .bind(account)
            .fetch_optional(&app.db)
            .await?;
    Ok(row.map(|(a, b, c, at)| ([a, b, c], at)))
}

// ----------------------------------------------------------------- PC API

/// `GET /v1/me/recovery-questions`: the ids and the verifier, for a PC
/// signed in to this account; 404 when there are none yet.
pub async fn get(State(app): State<Shared>, auth: AuthDevice) -> Result<Json<serde_json::Value>> {
    if !app.limits.take("questions-read", &auth.account_id.to_string(), ratelimit::QUESTIONS_READ) {
        return Err(Error::TooMany);
    }
    let row: Option<(String, String, String, String)> =
        sqlx::query_as("SELECT q1, q2, q3, verifier FROM recovery_questions WHERE account_id = $1")
            .bind(auth.account_id)
            .fetch_optional(&app.db)
            .await?;
    let (q1, q2, q3, verifier) = row.ok_or(Error::NotFound)?;
    Ok(Json(json!({ "ids": [q1, q2, q3], "verifier": verifier })))
}

/// No Debug on purpose: answers, hash and password must not reach a log line.
#[derive(Deserialize)]
pub struct PutQuestions {
    ids: Vec<String>,
    /// The first form: the server hashes. Only while there are no questions.
    answers: Option<Vec<String>>,
    /// Hashed on the PC, so the answers never leave it.
    verifier: Option<String>,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: String,
}

/// `PUT /v1/me/recovery-questions`: a PC sends the questions its person
/// chose. The first time the device token is enough; replacing them takes a
/// hash and the account password (and the second factor when it is on).
pub async fn put(State(app): State<Shared>, auth: AuthDevice, Json(p): Json<PutQuestions>) -> Result<StatusCode> {
    match (p.answers, p.verifier) {
        (Some(answers), None) => first_from_answers(&app, auth.account_id, p.ids, answers).await,
        (None, Some(verifier)) => from_verifier(&app, auth.account_id, p.ids, verifier, p.password, p.totp).await,
        _ => Err(Error::BadRequest("answers or verifier: exactly one of them")),
    }
}

const ALREADY: &str = "security questions are already set; change them on the account website";

async fn first_from_answers(app: &Shared, account: Uuid, ids: Vec<String>, answers: Vec<String>) -> Result<StatusCode> {
    // Before the limit: a PC told "already set" has spent nothing.
    if picked(app, account).await?.is_some() {
        return Err(Error::Conflict(ALREADY));
    }
    let slot = slot(app)?;
    spend_write(app, account)?;
    let chosen = questions::validate(&ids, &answers).map_err(|e| Error::BadRequest(api_message(e)))?;
    drop(answers);
    let verifier = new_verifier(&slot, &chosen).await?;
    drop(slot);
    first(app, account, &chosen.ids, &verifier).await
}

async fn from_verifier(
    app: &Shared,
    account: Uuid,
    ids: Vec<String>,
    verifier: String,
    password: String,
    totp: String,
) -> Result<StatusCode> {
    let ids = questions::validate_ids(&ids).map_err(|e| Error::BadRequest(api_message(e)))?;
    if !questions::pc_verifier_ok(&verifier) {
        return Err(Error::BadRequest("verifier: an argon2id v=19 string, m<=262144, t<=10, p<=4"));
    }
    if picked(app, account).await?.is_none() {
        spend_write(app, account)?;
        return first(app, account, &ids, &verifier).await;
    }
    crate::me::reauth(app, account, password, totp).await?;
    spend_write(app, account)?;
    replace(app, account, &ids, &verifier).await?;
    tracing::info!(account_id = %account, "security questions changed from a PC");
    let (email,): (String,) =
        sqlx::query_as("SELECT email FROM accounts WHERE id = $1").bind(account).fetch_one(&app.db).await?;
    app.post(&email, crate::mail::questions_changed_letter());
    Ok(StatusCode::NO_CONTENT)
}

fn spend_write(app: &Shared, account: Uuid) -> Result<()> {
    match app.limits.take("questions-write", &account.to_string(), ratelimit::QUESTIONS_WRITE) {
        true => Ok(()),
        false => Err(Error::TooMany),
    }
}

/// Saves them only if there are none: two PCs at once cannot replace.
async fn first(app: &Shared, account: Uuid, [q1, q2, q3]: &[String; COUNT], verifier: &str) -> Result<StatusCode> {
    let done = sqlx::query(
        "INSERT INTO recovery_questions (account_id, q1, q2, q3, verifier) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account)
    .bind(q1)
    .bind(q2)
    .bind(q3)
    .bind(verifier)
    .execute(&app.db)
    .await?;
    if done.rows_affected() == 0 {
        return Err(Error::Conflict(ALREADY));
    }
    tracing::info!(account_id = %account, "security questions set from a PC");
    Ok(StatusCode::NO_CONTENT)
}

async fn replace(app: &Shared, account: Uuid, [q1, q2, q3]: &[String; COUNT], verifier: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO recovery_questions (account_id, q1, q2, q3, verifier) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (account_id) DO UPDATE SET q1 = $2, q2 = $3, q3 = $4, verifier = $5, updated_at = now()",
    )
    .bind(account)
    .bind(q1)
    .bind(q2)
    .bind(q3)
    .bind(verifier)
    .execute(&app.db)
    .await?;
    Ok(())
}

fn api_message(p: Problem) -> &'static str {
    match p {
        Problem::Count => "ids, answers: exactly 3 of each",
        Problem::UnknownId => "ids: not a question of the catalog",
        Problem::DuplicateId => "ids: 3 different questions",
        Problem::Empty => "answers: letters or digits in each one",
        Problem::TooLong => "answers: 100 characters at most each",
    }
}

// ------------------------------------------------------------------- website

/// What a refused set of questions is told on the sign-up page.
pub(crate) fn web_message(lang: Lang, p: Problem) -> &'static str {
    match p {
        Problem::Count | Problem::UnknownId => tr(lang, "Pick three security questions.", "Choisissez trois questions de sécurité."),
        Problem::DuplicateId => tr(lang, "Pick three different security questions.", "Choisissez trois questions de sécurité différentes."),
        Problem::Empty => tr(
            lang,
            "Answer each security question with letters or digits.",
            "Répondez à chaque question de sécurité avec des lettres ou des chiffres.",
        ),
        Problem::TooLong => tr(lang, "Each answer can have up to 100 characters.", "Chaque réponse peut compter jusqu'à 100 caractères."),
    }
}

fn hint(lang: Lang) -> &'static str {
    tr(
        lang,
        "Your Raye PCs ask these to check that it's you. Capitals and accents don't matter. They can't be used to get into this online account.",
        "Vos PC Raye les posent pour vérifier que c'est bien vous. Les majuscules et les accents ne comptent pas. Elles ne permettent pas d'entrer dans ce compte en ligne.",
    )
}

/// Three question pickers and three answer boxes. `picked` preselects ids;
/// answers are never written back into a page.
pub(crate) fn fields(lang: Lang, picked: &[String], legend: bool) -> String {
    let mut out = String::from("<fieldset class=\"questions\">");
    if legend {
        out.push_str(&format!(
            "<legend>{}</legend><p class=\"hint\">{}</p>",
            tr(lang, "Security questions", "Questions de sécurité"),
            escape(hint(lang))
        ));
    }
    for n in 1..=COUNT {
        let current = picked.get(n - 1).map(String::as_str).unwrap_or("");
        let options: String = questions::CATALOG
            .iter()
            .map(|q| {
                let sel = if q.id == current { " selected" } else { "" };
                format!("<option value=\"{}\"{sel}>{}</option>", q.id, escape(questions::text(q.id, lang)))
            })
            .collect();
        let (q_label, a_label) = match lang {
            Lang::Fr => (format!("Question {n}"), format!("Réponse {n}")),
            _ => (format!("Question {n}"), format!("Answer {n}")),
        };
        out.push_str(&format!(
            "<label for=\"q{n}\">{q_label}</label><select id=\"q{n}\" name=\"q{n}\" required>\
             <option value=\"\">{choose}</option>{options}</select>\
             <label for=\"a{n}\">{a_label}</label><input id=\"a{n}\" name=\"a{n}\" maxlength=\"{MAX_ANSWER_CHARS}\" \
             autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" required>",
            choose = tr(lang, "Choose a question", "Choisissez une question"),
        ));
    }
    out.push_str("</fieldset>");
    out
}

/// The Security page's panel: which questions are set (never the answers)
/// and the form to set or change them.
pub(crate) async fn panel(app: &Shared, w: &crate::web::Web) -> Result<String> {
    let l = w.lang;
    let now = picked(app, w.account_id).await?;
    let status = match &now {
        None => format!("<p>{}</p>", tr(l, "Not set yet.", "Pas encore définies.")),
        Some((ids, at)) => {
            let date = format!("{}-{:02}-{:02}", at.year(), at.month() as u8, at.day());
            let items: String = ids.iter().map(|id| format!("<li>{}</li>", escape(questions::text(id, l)))).collect();
            format!(
                "<p>{}</p><ol>{items}</ol>",
                escape(&match l {
                    Lang::Fr => format!("Définies le {date} :"),
                    _ => format!("Set on {date}:"),
                })
            )
        }
    };
    let ids: Vec<String> = now.map(|(ids, _)| ids.to_vec()).unwrap_or_default();
    Ok(format!(
        "<section class=\"panel\"><h2>{title}</h2><p class=\"hint\">{hint}</p>{status}\
         <form method=\"post\" action=\"/account/security/questions\">{csrf}\
         <label for=\"sq-current\">{cur}</label><input id=\"sq-current\" name=\"current\" type=\"password\" \
         autocomplete=\"current-password\" maxlength=\"1024\" required>{fields}\
         <button type=\"submit\">{save}</button></form></section>",
        title = tr(l, "Security questions", "Questions de sécurité"),
        hint = escape(hint(l)),
        csrf = csrf_field(w),
        cur = tr(l, "Current password", "Mot de passe actuel"),
        fields = fields(l, &ids, false),
        save = tr(l, "Save security questions", "Enregistrer les questions de sécurité"),
    ))
}

/// No Debug on purpose: the answers must not reach a log line.
#[derive(Deserialize)]
pub struct QuestionsForm {
    csrf: String,
    current: String,
    #[serde(default)]
    q1: String,
    #[serde(default)]
    q2: String,
    #[serde(default)]
    q3: String,
    #[serde(default)]
    a1: String,
    #[serde(default)]
    a2: String,
    #[serde(default)]
    a3: String,
}

/// `POST /account/security/questions`: set or change them, with the password.
pub async fn web_set(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Form(f): Form<QuestionsForm>) -> Response {
    let Some(w) = who else { return to_signin("/account/security") };
    if !w.csrf_ok(&f.csrf) {
        return bad_form(&app, w.lang);
    }
    // Like the other changes to what protects the account: the password
    // proven a moment ago, then the password again below.
    if !w.recent {
        return to_signin("/account/security");
    }
    let QuestionsForm { current, q1, q2, q3, a1, a2, a3, .. } = f;
    let Ok(chosen) = questions::validate(&[q1, q2, q3], &[a1, a2, a3]) else {
        return back("/account/security?done=questions-bad");
    };
    // The same bucket as the password form: both are a way to try passwords.
    let key = w.account_id.to_string();
    if !app.limits.has("web-password", &key, ratelimit::SIGN_IN_ACCOUNT) {
        return back("/account/security?done=error");
    }
    let stored: (String,) = match sqlx::query_as("SELECT password_hash FROM accounts WHERE id = $1").bind(w.account_id).fetch_one(&app.db).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    match crate::oauth::check_password(&app, current, stored.0).await {
        Ok(true) => {}
        Ok(false) => {
            app.limits.take("web-password", &key, ratelimit::SIGN_IN_ACCOUNT);
            return back("/account/security?done=error");
        }
        Err(e) => return e.into_response(),
    }
    let Ok(slot) = slot(&app) else {
        return back("/account/security?done=busy");
    };
    if !app.limits.take("questions-write", &key, ratelimit::QUESTIONS_WRITE) {
        return back("/account/security?done=error");
    }
    let verifier = match new_verifier(&slot, &chosen).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    drop(slot);
    match replace(&app, w.account_id, &chosen.ids, &verifier).await {
        Ok(()) => {
            tracing::info!(account_id = %w.account_id, "security questions changed on the website");
            app.post(&w.email, crate::mail::questions_changed_letter());
            back("/account/security?done=questions")
        }
        Err(e) => e.into_response(),
    }
}
