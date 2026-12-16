-- Key the user table on the k_log label and store no numbers (issue #87, docs/03 section 7.4).
-- Destructive: staging held only test data when this landed (NodleCode/infra#1456), and the old
-- rows carry the numbers this migration exists to remove, so nothing is carried over.
DROP TABLE enrollments;

-- One row per generation of a label's enrollment chain. Append-only.
CREATE TABLE enrollments (
    label         BYTEA    NOT NULL CHECK (octet_length(label) = 32),
    generation    BIGINT   NOT NULL CHECK (generation BETWEEN 0 AND 4294967295),
    suite         SMALLINT NOT NULL,
    kind          SMALLINT NOT NULL,
    prev          BYTEA    NOT NULL CHECK (octet_length(prev) = 32),
    discovery_key BYTEA    NOT NULL CHECK (octet_length(discovery_key) = 32),
    enroll_key    BYTEA    NOT NULL CHECK (octet_length(enroll_key) = 32),
    sig           BYTEA    NOT NULL CHECK (octet_length(sig) = 64),
    -- The insert that loses on this key is the compare-and-set.
    PRIMARY KEY (label, generation)
);

-- A label's k_epoch output per key epoch, written for the directory's key epoch and the next
-- three on every accepted enrollment. The builder reads its own key epoch's row.
CREATE TABLE oprf_outputs (
    label     BYTEA  NOT NULL CHECK (octet_length(label) = 32),
    key_epoch BIGINT NOT NULL CHECK (key_epoch BETWEEN 0 AND 4294967295),
    out       BYTEA  NOT NULL CHECK (octet_length(out) = 64),
    PRIMARY KEY (label, key_epoch)
);
