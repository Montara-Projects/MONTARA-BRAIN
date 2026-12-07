# Exact schema DDL from 5895e883e21d3cb3e59f154c832cb8e6016428a1 blob f98cdb61b2a90831237cf72feab3111cd8218ff1
SCHEMA_VERSION = 5

_MIGRATION_1 = (
    """CREATE TABLE accounts (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36)
    )""",
    """CREATE TABLE projects (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        owner_id TEXT NOT NULL REFERENCES accounts(id),
        name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120 AND name = trim(name))
    )""",
    "CREATE INDEX projects_owner_id_idx ON projects(owner_id, id)",
)

_MIGRATION_2 = (
    """CREATE TABLE jobs (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        project_id TEXT NOT NULL REFERENCES projects(id),
        request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 1 AND 120),
        state TEXT NOT NULL CHECK(state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
        generation INTEGER NOT NULL CHECK(generation >= 0),
        result TEXT,
        UNIQUE(project_id, request_key),
        CHECK((state = 'succeeded' AND result IS NOT NULL) OR
              (state <> 'succeeded' AND result IS NULL)),
        CHECK(state IN ('queued', 'cancelled') OR generation > 0)
    )""",
    """CREATE TABLE attempts (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        job_id TEXT NOT NULL REFERENCES jobs(id),
        generation INTEGER NOT NULL CHECK(generation > 0),
        state TEXT NOT NULL CHECK(state IN ('running', 'succeeded', 'failed', 'cancelled', 'interrupted')),
        UNIQUE(job_id, generation)
    )""",
    "CREATE UNIQUE INDEX jobs_one_running_idx ON jobs(state) WHERE state = 'running'",
    "CREATE UNIQUE INDEX attempts_one_running_idx ON attempts(job_id) WHERE state = 'running'",
)


# v3 introduces original revisions, local copies, immutable recipes and one
# Task per Job. The old attempt rows are copied into the new Task relationship.
_MEDIA_DDL = (
    """CREATE TABLE assets (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        project_id TEXT NOT NULL REFERENCES projects(id),
        kind TEXT NOT NULL CHECK(kind IN ('video', 'audio'))
    )""",
    """CREATE TABLE representations (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        asset_id TEXT NOT NULL REFERENCES assets(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
        size_bytes INTEGER NOT NULL CHECK(size_bytes > 0),
        UNIQUE(asset_id, revision)
    )""",
    """CREATE TABLE media_locations (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        representation_id TEXT NOT NULL REFERENCES representations(id),
        locator TEXT NOT NULL,
        UNIQUE(representation_id, locator)
    )""",
    """CREATE TABLE recipe_revisions (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        project_id TEXT NOT NULL REFERENCES projects(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        parent_id TEXT REFERENCES recipe_revisions(id),
        master_id TEXT NOT NULL REFERENCES representations(id),
        shots_json TEXT NOT NULL,
        profile_json TEXT NOT NULL,
        UNIQUE(project_id, revision)
    )""",
    """CREATE TABLE recipe_inputs (
        recipe_id TEXT NOT NULL REFERENCES recipe_revisions(id),
        representation_id TEXT NOT NULL REFERENCES representations(id),
        PRIMARY KEY(recipe_id, representation_id)
    )""",
    """CREATE TABLE tasks (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        job_id TEXT NOT NULL UNIQUE REFERENCES jobs(id),
        kind TEXT NOT NULL CHECK(kind IN ('synthetic', 'export')),
        recipe_id TEXT REFERENCES recipe_revisions(id),
        state TEXT NOT NULL CHECK(state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
        UNIQUE(id, job_id),
        CHECK((kind = 'synthetic' AND recipe_id IS NULL) OR
              (kind = 'export' AND recipe_id IS NOT NULL))
    )""",
)
_ATTEMPTS_V3 = """CREATE TABLE attempts (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        job_id TEXT NOT NULL REFERENCES jobs(id),
        task_id TEXT NOT NULL,
        generation INTEGER NOT NULL CHECK(generation > 0),
        state TEXT NOT NULL CHECK(state IN ('running', 'succeeded', 'failed', 'cancelled', 'interrupted')),
        UNIQUE(job_id, generation),
        FOREIGN KEY(task_id, job_id) REFERENCES tasks(id, job_id)
    )"""
_ATTEMPTS_INDEX_V3 = "CREATE UNIQUE INDEX attempts_one_running_idx ON attempts(task_id) WHERE state = 'running'"
_SCHEMA_3 = _MIGRATION_1 + (_MIGRATION_2[0], _MIGRATION_2[2]) + _MEDIA_DDL + (
    _ATTEMPTS_V3, _ATTEMPTS_INDEX_V3,
)


# v4 is additive: historical v3 exports have no attributed execution contract.
_PUBLICATION_DDL = (
    """CREATE TABLE export_snapshots (
        task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(id),
        document TEXT NOT NULL
    )""",
    """CREATE TABLE artifact_publications (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES attempts(id),
        job_id TEXT NOT NULL REFERENCES jobs(id),
        manifest_json TEXT NOT NULL,
        staging_token TEXT NOT NULL CHECK(length(staging_token) = 36),
        committed INTEGER NOT NULL CHECK(committed IN (0, 1))
    )""",
    "CREATE UNIQUE INDEX artifact_one_committed_idx ON artifact_publications(job_id) WHERE committed = 1",
)
_SCHEMA_4 = _SCHEMA_3 + _PUBLICATION_DDL


_IDENTITY_DDL = (
    """CREATE TABLE oidc_identities (
        issuer TEXT NOT NULL,
        subject TEXT NOT NULL,
        account_id TEXT NOT NULL REFERENCES accounts(id),
        PRIMARY KEY(issuer, subject),
        UNIQUE(account_id)
    )""",
)
_SCHEMA_5 = _SCHEMA_4 + _IDENTITY_DDL

# Explicit H3.2 opt-in, isolated DB only. Existing pilot stays schema 5.
_COMPANION_DDL = (
    """CREATE TABLE companion_tasks (
        task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(id)
    )""",
    """CREATE TABLE companion_deliveries (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES attempts(id),
        request_id TEXT NOT NULL UNIQUE,
        envelope TEXT NOT NULL,
        receipt TEXT,
        location_id TEXT UNIQUE,
        CHECK((receipt IS NULL) = (location_id IS NULL))
    )""",
    """CREATE TABLE companion_grants (
        token_sha256 TEXT PRIMARY KEY NOT NULL CHECK(length(token_sha256) = 64),
        attempt_id TEXT NOT NULL REFERENCES companion_deliveries(attempt_id),
        operation TEXT NOT NULL CHECK(operation IN ('execute','receipt')),
        expires INTEGER NOT NULL,
        revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
    )""",
)
_SCHEMA_6 = _SCHEMA_5 + _COMPANION_DDL

_CHANNEL_DDL = (
    """CREATE TABLE channel_devices (
        id TEXT PRIMARY KEY NOT NULL,
        owner_id TEXT NOT NULL REFERENCES accounts(id),
        project_id TEXT NOT NULL REFERENCES projects(id),
        origin TEXT NOT NULL,
        environment TEXT NOT NULL,
        revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
    )""",
    """CREATE TABLE channel_credentials (
        fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint)=64),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        expires INTEGER NOT NULL,
        revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
    )""",
    """CREATE UNIQUE INDEX channel_active_credential ON channel_credentials(device_id) WHERE revoked=0""",
    """CREATE TABLE channel_assignments (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES attempts(id),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        request_id TEXT NOT NULL UNIQUE
    )""",
    """CREATE TABLE channel_nonces (
        fingerprint TEXT NOT NULL REFERENCES channel_credentials(fingerprint),
        nonce TEXT NOT NULL,
        PRIMARY KEY(fingerprint,nonce)
    )""",
)
_SCHEMA_7 = _SCHEMA_6 + _CHANNEL_DDL

_PAIRING_DDL = (
    """CREATE TABLE pairing_scope (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        origin TEXT NOT NULL,
        environment TEXT NOT NULL
    )""",
    """CREATE TABLE pairing_requests (
        code_hash TEXT PRIMARY KEY NOT NULL CHECK(length(code_hash)=64),
        fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
        start_nonce TEXT NOT NULL,
        expires INTEGER NOT NULL,
        owner_id TEXT REFERENCES accounts(id),
        session_hash TEXT,
        project_id TEXT REFERENCES projects(id),
        device_id TEXT,
        previous_fingerprint TEXT REFERENCES channel_credentials(fingerprint),
        confirmation_hash TEXT,
        confirm_nonce TEXT,
        UNIQUE(fingerprint,start_nonce),
        UNIQUE(fingerprint,confirm_nonce)
    )""",
)
_SCHEMA_8 = _SCHEMA_7 + _PAIRING_DDL

_LIFECYCLE_DDL = (
    """CREATE TABLE lifecycle_originals (
        location_id TEXT PRIMARY KEY NOT NULL,
        representation_id TEXT NOT NULL UNIQUE REFERENCES representations(id),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        selection_id TEXT NOT NULL,
        UNIQUE(device_id,selection_id)
    )""",
    """CREATE TABLE lifecycle_nonces (
        fingerprint TEXT NOT NULL REFERENCES channel_credentials(fingerprint),
        nonce TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        PRIMARY KEY(fingerprint,nonce)
    )""",
    """CREATE TABLE lifecycle_clock (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        high_water INTEGER NOT NULL
    )""",
    """CREATE TABLE pairing_nonce_history (
        fingerprint TEXT NOT NULL,
        nonce TEXT NOT NULL,
        PRIMARY KEY(fingerprint,nonce)
    )""",
)
_SCHEMA_9 = _SCHEMA_8 + _LIFECYCLE_DDL

_INVITATION_DDL = (
    """CREATE TABLE remote_invitations (
        code_hash TEXT PRIMARY KEY NOT NULL CHECK(length(code_hash)=64),
        owner_id TEXT NOT NULL REFERENCES accounts(id),
        session_hash TEXT NOT NULL CHECK(length(session_hash)=64),
        project_id TEXT NOT NULL REFERENCES projects(id),
        device_id TEXT NOT NULL,
        previous_fingerprint TEXT REFERENCES channel_credentials(fingerprint),
        expires INTEGER NOT NULL,
        csr_sha256 TEXT,
        confirmation_hash TEXT,
        certificate_sha256 TEXT REFERENCES remote_issued_keys(fingerprint),
        certificate TEXT,
        confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN (0,1))
    )""",
    """CREATE TABLE remote_issued_keys (
        fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint)=64),
        spki_sha256 TEXT NOT NULL UNIQUE CHECK(length(spki_sha256)=64),
        expires INTEGER NOT NULL
    )""",
)
_SCHEMA_10 = _SCHEMA_9 + _INVITATION_DDL

# H4.2 isolated MIX experiment. Fresh DB only; never rebuild live tasks,
# invalidate existing foreign keys or weaken the sealed H3 schema10 guard.
_MIX_DDL = (
    """CREATE TABLE mix_revisions (
        id TEXT PRIMARY KEY NOT NULL,
        project_id TEXT NOT NULL REFERENCES projects(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        parent_id TEXT REFERENCES mix_revisions(id),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        plan TEXT NOT NULL,
        plan_sha256 TEXT NOT NULL CHECK(length(plan_sha256)=64),
        UNIQUE(project_id,revision)
    )""",
    """CREATE TABLE mix_tasks (
        task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(id),
        mix_revision_id TEXT NOT NULL UNIQUE REFERENCES mix_revisions(id),
        representation_id TEXT UNIQUE REFERENCES representations(id),
        manifest_json TEXT,
        CHECK((representation_id IS NULL) = (manifest_json IS NULL))
    )""",
)

def _mix_schema(invitations):
    base = _SCHEMA_10 if invitations else _SCHEMA_9
    return tuple(s.replace("kind IN ('synthetic', 'export')","kind IN ('synthetic', 'export', 'mix')")
                   .replace("kind = 'synthetic' AND recipe_id IS NULL","kind IN ('synthetic', 'mix') AND recipe_id IS NULL")
                 if s.startswith("CREATE TABLE tasks (") else s for s in base) + _MIX_DDL

