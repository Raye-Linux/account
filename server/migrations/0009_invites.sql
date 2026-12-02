-- Invitations to create a Raye account, sent by the Raye Team (rayelinux.com
-- staff panel). The link proves the address, so the account is created with
-- it already confirmed. Only the token's hash is kept.
CREATE TABLE invites (
    token_hash  bytea PRIMARY KEY,
    email       text NOT NULL,
    invited_by  text NOT NULL CHECK (length(invited_by) BETWEEN 1 AND 64),
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX invites_email ON invites (email);
