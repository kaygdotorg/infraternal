-- Existing rotations kept the original inviter. Restore the issuer of each latest link
-- from the audit written in the same transaction as its rotation (#643).
UPDATE people_invites AS invite
SET inviter = COALESCE((
    SELECT audit.user_id
    FROM mesh_audit AS audit
    WHERE audit.action = 'people.invite.rotated' AND audit.resource = invite.id
    ORDER BY audit.id DESC
    LIMIT 1
), invite.inviter);
