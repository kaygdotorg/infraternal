-- The join link's start fields on a pending host join (contracts/join-link.md §5, §7; D498, #801).
-- A host request now carries its exact offer bytes, its raw 1,984-byte identity key and
-- tag_machine. The server stores them unchanged and returns them unchanged to the approver.
-- They live only as long as the approval row (at most 10 minutes, deleted at expiry), so
-- they add no lasting state: at most about 2.2 KiB for each of the 1,024 pending approvals.
-- A host request without them can no longer be approved (§7 "Downgrade is closed").
ALTER TABLE approvals ADD COLUMN link_offer BLOB
    CHECK (link_offer IS NULL OR length(link_offer) BETWEEN 58 AND 221);
ALTER TABLE approvals ADD COLUMN link_identity_key BLOB
    CHECK (link_identity_key IS NULL OR length(link_identity_key) = 1984);
ALTER TABLE approvals ADD COLUMN link_tag BLOB
    CHECK (link_tag IS NULL OR length(link_tag) = 32);
