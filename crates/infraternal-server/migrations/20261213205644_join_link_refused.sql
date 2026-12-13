-- A join-link request the server refused for good (#801 L1 slice c, Astra slice c r4).
-- The approver's answer was an anchor alone, which L1 refuses: nothing ties it to the host that
-- owns the live record. The refusal used to live only in the request's relay, in memory, which a
-- full relay table can evict while the request row is still pending; a later tap then started
-- afresh. Kept here, with the row, a later tap reads the same refusal and nothing is served.
-- NULL for every other request. The row's expiry still removes it (at most 10 minutes).
ALTER TABLE approvals ADD COLUMN link_refused TEXT
    CHECK (link_refused IS NULL OR link_refused = 'anchor_refused');
