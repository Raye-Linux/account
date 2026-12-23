//! Security questions (Raye 3.0).
//!
//! The person picks three questions from a fixed catalog and answers them.
//! The answers are never stored: one Argon2id verifier over the three
//! normalized answers is, so a new PC can check them without asking again.
//! They are never a way to sign in to or recover the online account.
//!
//! The catalog, the normalization and the verifier are a contract shared with
//! the PC side (`data/signin/questions.json` and `answer-vectors.json` in the
//! settings repository); `tests/data` holds copies checked below.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

use crate::pages::Lang;

/// How many questions a person answers.
pub const COUNT: usize = 3;
/// Longest answer accepted, in characters, before normalization.
pub const MAX_ANSWER_CHARS: usize = 100;
/// Between two normalized answers in the hashed text.
const SEPARATOR: char = '\u{1f}';

const MEMORY_KIB: u32 = 65536;
const PASSES: u32 = 3;
const LANES: u32 = 1;
const OUTPUT_BYTES: usize = 32;

pub struct Question {
    pub id: &'static str,
    pub en: &'static str,
    pub fr: &'static str,
}

pub const CATALOG: [Question; 8] = [
    Question { id: "pet", en: "What was the name of your first pet?", fr: "Quel était le nom de votre premier animal de compagnie\u{a0}?" },
    Question { id: "city", en: "In what city were you born?", fr: "Dans quelle ville êtes-vous né ou née\u{a0}?" },
    Question { id: "teacher", en: "What was the name of your favorite teacher?", fr: "Quel était le nom de votre enseignant ou enseignante préféré\u{a0}?" },
    Question { id: "street", en: "What was the name of the street you grew up on?", fr: "Dans quelle rue avez-vous grandi\u{a0}?" },
    Question { id: "friend", en: "What is the first name of your childhood best friend?", fr: "Quel est le prénom de votre meilleur ami ou meilleure amie d'enfance\u{a0}?" },
    Question { id: "food", en: "What was your favorite food as a child?", fr: "Quel était votre plat préféré quand vous étiez enfant\u{a0}?" },
    Question { id: "car", en: "What was the make of your first car?", fr: "Quelle était la marque de votre première voiture\u{a0}?" },
    Question { id: "school", en: "What was the name of your first school?", fr: "Quel était le nom de votre première école\u{a0}?" },
];

pub fn find(id: &str) -> Option<&'static Question> {
    CATALOG.iter().find(|q| q.id == id)
}

/// The question's words in `lang`, or the id itself if it left the catalog.
pub fn text(id: &str, lang: Lang) -> &str {
    match (find(id), lang) {
        (Some(q), Lang::Fr) => q.fr,
        (Some(q), _) => q.en,
        (None, _) => id,
    }
}

/// Lowercase, NFKD, no marks, letters and digits only, one space between
/// words. Must give the same bytes as `normalize_answer` in raye_signin.py.
pub fn normalize(answer: &str) -> String {
    let kept: String = answer
        .to_lowercase()
        .nfkd()
        .filter(|c| !is_combining_mark(*c))
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// Not exactly three ids and three answers.
    Count,
    UnknownId,
    DuplicateId,
    /// Nothing left once normalized.
    Empty,
    TooLong,
}

/// Three valid, distinct ids and their normalized answers.
#[derive(Clone)]
pub struct Chosen {
    pub ids: [String; COUNT],
    normalized: [String; COUNT],
}

impl std::fmt::Debug for Chosen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The answers stay out of every log line and panic message.
        f.debug_struct("Chosen").field("ids", &self.ids).finish_non_exhaustive()
    }
}

/// Three different questions of the catalog.
pub fn validate_ids(ids: &[String]) -> Result<[String; COUNT], Problem> {
    if ids.len() != COUNT {
        return Err(Problem::Count);
    }
    if ids.iter().any(|id| find(id).is_none()) {
        return Err(Problem::UnknownId);
    }
    if ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
        return Err(Problem::DuplicateId);
    }
    Ok([ids[0].clone(), ids[1].clone(), ids[2].clone()])
}

pub fn validate(ids: &[String], answers: &[String]) -> Result<Chosen, Problem> {
    if ids.len() != COUNT || answers.len() != COUNT {
        return Err(Problem::Count);
    }
    let ids = validate_ids(ids)?;
    if answers.iter().any(|a| a.chars().count() > MAX_ANSWER_CHARS) {
        return Err(Problem::TooLong);
    }
    let normalized: Vec<String> = answers.iter().map(|a| normalize(a)).collect();
    if normalized.iter().any(String::is_empty) {
        return Err(Problem::Empty);
    }
    let [a, b, c]: [String; COUNT] = normalized.try_into().expect("three answers");
    Ok(Chosen { ids, normalized: [a, b, c] })
}

fn argon2() -> Argon2<'static> {
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(OUTPUT_BYTES)).expect("valid argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn joined(normalized: &[String]) -> String {
    normalized.join(&SEPARATOR.to_string())
}

/// The PHC string kept for these answers, with a fresh 16-byte salt.
/// Slow on purpose (64 MiB): run it off the async threads.
pub fn hash(chosen: &Chosen) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Ok(argon2().hash_password(joined(&chosen.normalized).as_bytes(), &salt)?.to_string())
}

/// True when `answers`, in the order of the chosen ids, match `verifier`.
/// Only a verifier with this contract's parameters is accepted.
pub fn verify(verifier: &str, answers: &[&str]) -> bool {
    if answers.len() != COUNT {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(verifier) else { return false };
    let Ok(params) = Params::try_from(&parsed) else { return false };
    if parsed.algorithm.as_str() != "argon2id"
        || parsed.version != Some(Version::V0x13.into())
        || (params.m_cost(), params.t_cost(), params.p_cost()) != (MEMORY_KIB, PASSES, LANES)
        || parsed.hash.map(|h| h.len()) != Some(OUTPUT_BYTES)
    {
        return false;
    }
    let normalized: Vec<String> = answers.iter().map(|a| normalize(a)).collect();
    if normalized.iter().any(String::is_empty) {
        return false;
    }
    argon2().verify_password(joined(&normalized).as_bytes(), &parsed).is_ok()
}

/// What a PC accepts when it checks a hash (`acceptable_hash` in
/// raye_signin.py): the cost it would pay is bounded before it pays it.
const PC_MAX_MEMORY_KIB: u32 = 262_144;
const PC_MAX_PASSES: u32 = 10;
const PC_MAX_LANES: u32 = 4;
/// Far above any hash of the contract (about 100 bytes).
const MAX_VERIFIER_BYTES: usize = 256;

/// True when `verifier`, made on a PC, is an Argon2id v=19 string that every
/// PC of the account can check without running out of memory or time.
pub fn pc_verifier_ok(verifier: &str) -> bool {
    if verifier.len() > MAX_VERIFIER_BYTES {
        return false;
    }
    let Some(rest) = verifier.strip_prefix("$argon2id$v=19$") else { return false };
    let [params, salt, hash] = rest.split('$').collect::<Vec<_>>()[..] else { return false };
    let [m, t, p] = params.split(',').collect::<Vec<_>>()[..] else { return false };
    let number = |field: &str, name: &str| {
        field.strip_prefix(name).filter(|v| v.bytes().all(|b| b.is_ascii_digit())).and_then(|v| v.parse::<u32>().ok())
    };
    let (Some(m), Some(t), Some(p)) = (number(m, "m="), number(t, "t="), number(p, "p=")) else { return false };
    (1..=PC_MAX_LANES).contains(&p)
        && (1..=PC_MAX_PASSES).contains(&t)
        && (8 * p..=PC_MAX_MEMORY_KIB).contains(&m)
        && salt.len() >= 11
        && hash.len() >= 16
        && PasswordHash::new(verifier).is_ok_and(|h| h.hash.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn normalization_matches_the_shared_vectors() {
        let file: Value = serde_json::from_str(include_str!("../tests/data/answer-vectors.json")).unwrap();
        let cases = file["cases"].as_array().unwrap();
        assert!(cases.len() >= 14);
        for case in cases {
            let (raw, want) = (case[0].as_str().unwrap(), case[1].as_str().unwrap());
            assert_eq!(normalize(raw), want, "normalize({raw:?})");
        }
    }

    #[test]
    fn the_catalog_is_the_shared_one() {
        let file: Value = serde_json::from_str(include_str!("../tests/data/questions.json")).unwrap();
        let shared = file["questions"].as_array().unwrap();
        assert_eq!(shared.len(), CATALOG.len());
        for (s, q) in shared.iter().zip(CATALOG.iter()) {
            assert_eq!((s["id"].as_str(), s["en"].as_str(), s["fr"].as_str()), (Some(q.id), Some(q.en), Some(q.fr)));
        }
        assert_eq!(text("car", Lang::Fr), "Quelle était la marque de votre première voiture\u{a0}?");
        assert_eq!(text("car", Lang::En), "What was the make of your first car?");
    }

    #[test]
    fn validation_refuses_what_the_contract_refuses() {
        let ok = ids(&["Rex", "Montréal", "Mme Roy"]);
        assert!(validate(&ids(&["pet", "city", "teacher"]), &ok).is_ok());
        assert_eq!(validate(&ids(&["pet", "city"]), &ok).unwrap_err(), Problem::Count);
        assert_eq!(validate(&ids(&["pet", "city", "teacher"]), &ok[..2]).unwrap_err(), Problem::Count);
        assert_eq!(validate(&ids(&["pet", "city", "teacher", "car"]), &ok).unwrap_err(), Problem::Count);
        assert_eq!(validate(&ids(&["pet", "city", "pet"]), &ok).unwrap_err(), Problem::DuplicateId);
        assert_eq!(validate(&ids(&["pet", "city", "dog"]), &ok).unwrap_err(), Problem::UnknownId);
        assert_eq!(validate(&ids(&["pet", "city", ""]), &ok).unwrap_err(), Problem::UnknownId);
        let empty = ids(&["Rex", "  !!  ", "Roy"]);
        assert_eq!(validate(&ids(&["pet", "city", "car"]), &empty).unwrap_err(), Problem::Empty);
        let long = vec!["x".repeat(MAX_ANSWER_CHARS + 1), "a".into(), "b".into()];
        assert_eq!(validate(&ids(&["pet", "city", "car"]), &long).unwrap_err(), Problem::TooLong);
        // the limit counts characters, not bytes
        let accents = vec!["é".repeat(MAX_ANSWER_CHARS), "a".into(), "b".into()];
        assert!(validate(&ids(&["pet", "city", "car"]), &accents).is_ok());
    }

    #[test]
    fn debug_output_hides_the_answers() {
        let c = validate(&ids(&["pet", "city", "car"]), &ids(&["Zorglub", "Paris", "Lada"])).unwrap();
        let shown = format!("{c:?}");
        assert!(shown.contains("pet") && !shown.to_lowercase().contains("zorglub"), "{shown}");
    }

    #[test]
    fn a_verifier_is_the_contract_phc_string_and_checks_the_answers() {
        let c = validate(&ids(&["pet", "city", "teacher"]), &ids(&["Rex", "Montréal", "Mme Roy"])).unwrap();
        let v = hash(&c).unwrap();
        let parts: Vec<&str> = v.split('$').collect();
        assert_eq!(&parts[..4], &["", "argon2id", "v=19", "m=65536,t=3,p=1"], "{v}");
        assert_eq!(parts.len(), 6, "{v}");
        assert_eq!(parts[4].len(), 22, "16-byte salt, base64 without padding: {v}");
        assert_eq!(parts[5].len(), 43, "32-byte hash, base64 without padding: {v}");
        assert!(verify(&v, &[" rex", "MONTREAL", "mme roy!"]));
        assert!(!verify(&v, &["rex", "montreal", "mme roi"]));
        assert!(!verify(&v, &["montreal", "rex", "mme roy"]), "the order is the order of the ids");
        assert!(!verify(&v, &["rex", "montreal"]));
        assert_ne!(v, hash(&c).unwrap(), "a fresh salt each time");
    }

    #[test]
    fn verify_refuses_other_parameters() {
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8, 1, 1, Some(32)).unwrap());
        let salt = SaltString::generate(&mut rand::rngs::OsRng);
        let v = weak.hash_password("rex\u{1f}montreal\u{1f}mme roy".as_bytes(), &salt).unwrap().to_string();
        assert!(!verify(&v, &["rex", "montreal", "mme roy"]));
        assert!(!verify("not a hash", &["rex", "montreal", "mme roy"]));
    }

    #[test]
    fn a_verifier_made_by_the_pc_is_accepted() {
        let file: Value = serde_json::from_str(include_str!("../tests/data/python-verifier.json")).unwrap();
        let list = |k: &str| file[k].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect::<Vec<_>>();
        let v = file["verifier"].as_str().unwrap();
        let (answers, right, wrong) = (list("answers"), list("right"), list("wrong"));
        fn refs(l: &[String]) -> Vec<&str> {
            l.iter().map(String::as_str).collect()
        }
        assert!(verify(v, &refs(&answers)));
        assert!(verify(v, &refs(&right)));
        assert!(!verify(v, &refs(&wrong)));
    }

    /// Writes a server-made verifier in the same shape as the PC's file, for
    /// the PC side to check the other direction:
    ///   RAYE_QUESTIONS_VERIFIER_OUT=/var/tmp/raye/signin30-rust-verifier.json \
    ///     cargo test -p raye-account-server write_a_verifier_for_the_pc -- --ignored
    #[test]
    #[ignore]
    fn write_a_verifier_for_the_pc() {
        let out = std::env::var("RAYE_QUESTIONS_VERIFIER_OUT").expect("RAYE_QUESTIONS_VERIFIER_OUT");
        let answers = ["Rex", "Montréal", "Mme Roy"];
        let c = validate(&ids(&["pet", "city", "teacher"]), &ids(&answers)).unwrap();
        let v = hash(&c).unwrap();
        assert!(verify(&v, &[" rex", "MONTREAL", "mme roy!"]));
        let body = serde_json::json!({
            "answers": answers,
            "right": [" rex", "MONTREAL", "mme roy!"],
            "wrong": ["rex", "montreal", "mme roi"],
            "verifier": v,
        });
        std::fs::write(out, serde_json::to_string_pretty(&body).unwrap()).unwrap();
    }
}
