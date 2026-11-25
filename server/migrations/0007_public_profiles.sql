-- Public profiles, off by default. Nothing about an account is visible to
-- anyone until its owner picks a handle AND turns the profile on; the handle
-- is then the only name shown (never the display name, never the address).
ALTER TABLE accounts
    ADD COLUMN handle text,
    ADD COLUMN profile_public boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT accounts_handle_shape
        CHECK (handle IS NULL OR handle ~ '^[a-z0-9][a-z0-9_-]{1,22}[a-z0-9]$'),
    ADD CONSTRAINT accounts_public_needs_handle
        CHECK (NOT profile_public OR handle IS NOT NULL);
CREATE UNIQUE INDEX accounts_handle ON accounts (handle);

-- Badges are given by the Raye Team only, from the server's command line;
-- no API grants one. Shown only on a public profile.
CREATE TABLE account_badges (
    account_id uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    badge      text NOT NULL CHECK (badge IN
                   ('og-tester', 'beta-tester', 'translator', 'developer', 'moderator', 'designer', 'raye-team')),
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, badge)
);
