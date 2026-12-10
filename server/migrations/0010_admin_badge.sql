-- Allow assigning the Admin badge from the Raye Account admin panel.
ALTER TABLE account_badges DROP CONSTRAINT IF EXISTS account_badges_badge_check;
ALTER TABLE account_badges ADD CONSTRAINT account_badges_badge_check CHECK (
    badge = ANY (ARRAY[
        'og-tester'::text,
        'beta-tester'::text,
        'translator'::text,
        'developer'::text,
        'moderator'::text,
        'admin'::text,
        'designer'::text,
        'raye-team'::text
    ])
);
