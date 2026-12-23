-- A change of email address waiting for the code mailed to the new one. One
-- per account; asking again replaces it. No unique index on new_email: a
-- request must neither hold an address nor say that someone has it.
CREATE TABLE email_changes (
    account_id   uuid PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    new_email    text NOT NULL CHECK (new_email = lower(new_email)),
    code_hash    bytea NOT NULL,
    expires_at   timestamptz NOT NULL,
    tries        integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now()
);
