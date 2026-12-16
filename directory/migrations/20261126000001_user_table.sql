-- The L1 user table (issue #51). One row per generation of a number's enrollment chain
-- (docs/03-l1-artifact-formats.md section 7.4). Rows are never updated or deleted: the chain is
-- what auditors check. The builder reads the highest generation per number.
CREATE TABLE enrollments (
    e164          TEXT     NOT NULL,
    generation    BIGINT   NOT NULL CHECK (generation BETWEEN 0 AND 4294967295),
    suite         SMALLINT NOT NULL,
    kind          SMALLINT NOT NULL,
    prev          BYTEA    NOT NULL CHECK (octet_length(prev) = 32),
    discovery_key BYTEA    NOT NULL CHECK (octet_length(discovery_key) = 32),
    enroll_key    BYTEA    NOT NULL CHECK (octet_length(enroll_key) = 32),
    sig           BYTEA    NOT NULL CHECK (octet_length(sig) = 64),
    -- The grant behind a root or re-root, kept for audit. It carries the number: never published.
    grant_jwt     TEXT,
    -- The insert that loses on this key is the compare-and-set.
    PRIMARY KEY (e164, generation)
);

-- Single-use enrollment grants, held until their `exp` (Unix seconds) and swept after it.
CREATE TABLE spent_grants (
    jti TEXT   PRIMARY KEY,
    exp BIGINT NOT NULL
);
CREATE INDEX spent_grants_exp ON spent_grants (exp);
