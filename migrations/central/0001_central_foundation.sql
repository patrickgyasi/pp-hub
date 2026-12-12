-- PP HUB Central Foundation
-- Development schema: authentication and owner registry.
-- Does not include E-commerce or World Atlas tables.

CREATE TABLE pph_users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'owner',
    active INTEGER NOT NULL DEFAULT 1
        CHECK (active IN (0, 1))
);

CREATE TABLE pph_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (user_id) REFERENCES pph_users(id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT
);

CREATE INDEX idx_pph_sessions_user
    ON pph_sessions(user_id);

CREATE INDEX idx_pph_sessions_expiry
    ON pph_sessions(expires_at);

CREATE TABLE pph_login_attempts (
    scope TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    failure_count INTEGER NOT NULL DEFAULT 0
        CHECK (failure_count >= 0),
    window_started_at INTEGER NOT NULL,
    locked_until INTEGER,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (scope, key_hash)
);

CREATE TABLE pph_divisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    division_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    description TEXT CHECK (
        description IS NULL OR length(description) <= 2000
    ),
    development_status TEXT NOT NULL DEFAULT 'planned'
        CHECK (development_status IN ('planned', 'building', 'testing', 'ready')),
    publication_status TEXT NOT NULL DEFAULT 'private'
        CHECK (publication_status IN ('private', 'public', 'suspended')),
    visitor_access TEXT NOT NULL DEFAULT 'restricted'
        CHECK (visitor_access IN ('open', 'restricted', 'maintenance')),
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE pph_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    division_id INTEGER NOT NULL,
    application_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    description TEXT CHECK (
        description IS NULL OR length(description) <= 2000
    ),
    route TEXT NOT NULL UNIQUE,
    development_status TEXT NOT NULL DEFAULT 'planned'
        CHECK (development_status IN ('planned', 'building', 'testing', 'ready')),
    publication_status TEXT NOT NULL DEFAULT 'private'
        CHECK (publication_status IN ('private', 'public', 'suspended')),
    visitor_access TEXT NOT NULL DEFAULT 'restricted'
        CHECK (visitor_access IN ('open', 'restricted', 'maintenance')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (division_id) REFERENCES pph_divisions(id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT
);

CREATE INDEX idx_pph_applications_division
    ON pph_applications(division_id);

CREATE TABLE pph_registry_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id INTEGER NOT NULL,
    before_json TEXT,
    after_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (actor_user_id) REFERENCES pph_users(id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT
);

CREATE INDEX idx_pph_registry_audit_entity
    ON pph_registry_audit(entity_type, entity_id);

CREATE INDEX idx_pph_registry_audit_actor
    ON pph_registry_audit(actor_user_id);
