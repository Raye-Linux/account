-- Security questions (Raye 3.0). The answers are never stored: one Argon2id
-- verifier over the three normalized answers is, so a new PC can check them
-- without asking again. They never sign in to or recover this account.
CREATE TABLE recovery_questions (
    account_id   uuid PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    q1           text NOT NULL,
    q2           text NOT NULL,
    q3           text NOT NULL,
    verifier     text NOT NULL CHECK (verifier LIKE '$argon2id$%'),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (q1 <> q2 AND q1 <> q3 AND q2 <> q3)
);

-- A web sign-up keeps its questions until the address is confirmed.
ALTER TABLE pending_signups
    ADD COLUMN q1 text,
    ADD COLUMN q2 text,
    ADD COLUMN q3 text,
    ADD COLUMN questions_verifier text,
    ADD CHECK (num_nulls(q1, q2, q3, questions_verifier) IN (0, 4));
