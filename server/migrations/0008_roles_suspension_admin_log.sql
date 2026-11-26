-- Roles, suspension and the log of what the staff did.
--
-- One role per account. "staff" is given only from the server's command line
-- (raye-account-server role set ...); the admin panel can only make someone a
-- moderator or a member again. Raye Community takes its roles from here.
ALTER TABLE accounts
    ADD COLUMN role text NOT NULL DEFAULT 'member'
        CHECK (role IN ('member', 'moderator', 'staff')),
    -- A suspended account cannot sign in or use a token; nothing is deleted.
    ADD COLUMN suspended_at timestamptz,
    ADD COLUMN suspend_reason text CHECK (length(suspend_reason) <= 200);

-- Who did what, when. No foreign keys: the log outlives the accounts it
-- names (a closed account leaves only its id here, never its address).
-- actor NULL means the server's command line.
CREATE TABLE admin_log (
    id      bigserial PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    actor   uuid,
    target  uuid NOT NULL,
    action  text NOT NULL CHECK (action IN ('badge-grant', 'badge-revoke', 'suspend', 'restore', 'role')),
    detail  text NOT NULL DEFAULT '' CHECK (length(detail) <= 200)
);
CREATE INDEX admin_log_at ON admin_log (at DESC);
CREATE INDEX admin_log_target ON admin_log (target);
