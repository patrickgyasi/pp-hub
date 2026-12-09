
-- ============================================================
-- PP HUB WORLD ATLAS
-- Migration: 0001_world_atlas_foundation.sql
-- Version: 1.0
-- Purpose: Independent World Atlas database foundation
-- Namespace: wa_
-- ============================================================

-- 1. INTELLIGENCE LAYERS
CREATE TABLE IF NOT EXISTS wa_intelligence_layers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    layer_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT,
    is_active INTEGER NOT NULL DEFAULT 1
        CHECK (is_active IN (0, 1)),
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO wa_intelligence_layers
(layer_key, name, description, sort_order)
VALUES
('geography', 'Geography', 'Physical geography, countries, boundaries and locations.', 1),
('history', 'History', 'Historical events, civilizations, wars, treaties and timelines.', 2),
('vegetation', 'Vegetation', 'Forests, ecosystems, biodiversity and land cover.', 3),
('climate', 'Climate', 'Climate zones, seasonal patterns and climate change.', 4),
('weather', 'Weather', 'Weather observations, forecasts and atmospheric events.', 5),
('hydrology', 'Hydrology', 'Rivers, lakes, oceans, watersheds and water resources.', 6),
('population', 'Population', 'Demographics, settlements and migration.', 7),
('economy', 'Economy', 'Economic indicators, industries, trade and resources.', 8),
('government', 'Government', 'Political systems, administrations and institutions.', 9),
('international-relations', 'International Relations', 'Diplomacy, treaties and international organizations.', 10),
('geographic-events', 'Geographic Events', 'Earthquakes, volcanoes, floods and other geographic events.', 11);


-- 2. GEOGRAPHIC UNITS
CREATE TABLE IF NOT EXISTS wa_geographic_units (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_id INTEGER,
    unit_type TEXT NOT NULL,
    admin_level INTEGER,
    name TEXT NOT NULL,
    local_name TEXT,
    slug TEXT NOT NULL,
    administrative_code TEXT,
    iso2 TEXT,
    iso3 TEXT,
    country_iso2 TEXT,
    latitude REAL,
    longitude REAL,
    geometry_json TEXT,
    properties_json TEXT,
    valid_from TEXT,
    valid_to TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (parent_id)
        REFERENCES wa_geographic_units(id)
        ON DELETE RESTRICT,

    CHECK (latitude IS NULL OR latitude BETWEEN -90 AND 90),
    CHECK (longitude IS NULL OR longitude BETWEEN -180 AND 180),
    CHECK (admin_level IS NULL OR admin_level >= 0),
    CHECK (valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from)
);

CREATE UNIQUE INDEX IF NOT EXISTS wa_geo_root_slug_unique
ON wa_geographic_units(slug)
WHERE parent_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS wa_geo_child_slug_unique
ON wa_geographic_units(parent_id, slug)
WHERE parent_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS wa_geo_iso2_unique
ON wa_geographic_units(iso2)
WHERE iso2 IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS wa_geo_iso3_unique
ON wa_geographic_units(iso3)
WHERE iso3 IS NOT NULL;

CREATE INDEX IF NOT EXISTS wa_geo_parent_idx
ON wa_geographic_units(parent_id);

CREATE INDEX IF NOT EXISTS wa_geo_type_idx
ON wa_geographic_units(unit_type);

CREATE INDEX IF NOT EXISTS wa_geo_country_idx
ON wa_geographic_units(country_iso2);


-- 3. GEOGRAPHIC VERSIONS
CREATE TABLE IF NOT EXISTS wa_geographic_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    geographic_unit_id INTEGER NOT NULL,
    version_number INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL,
    change_summary TEXT,
    changed_by_user_id INTEGER,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (geographic_unit_id)
        REFERENCES wa_geographic_units(id)
        ON DELETE RESTRICT,

    UNIQUE (geographic_unit_id, version_number)
);

CREATE INDEX IF NOT EXISTS wa_geo_versions_unit_idx
ON wa_geographic_versions(geographic_unit_id);


-- 4. INTELLIGENCE RECORDS
CREATE TABLE IF NOT EXISTS wa_intelligence_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    geographic_unit_id INTEGER,
    layer_id INTEGER NOT NULL,
    record_type TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT,
    content TEXT,
    content_json TEXT,

    occurred_at TEXT,
    observed_at TEXT,
    valid_from TEXT,
    valid_to TEXT,
    published_at TEXT,

    latitude REAL,
    longitude REAL,

    publication_status TEXT NOT NULL DEFAULT 'draft'
        CHECK (publication_status IN (
            'draft', 'review', 'published', 'archived'
        )),

    verification_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (verification_status IN (
            'unverified', 'under_review', 'verified',
            'official', 'disputed'
        )),

    confidence_score REAL,
    created_by_user_id INTEGER,
    updated_by_user_id INTEGER,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (geographic_unit_id)
        REFERENCES wa_geographic_units(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (layer_id)
        REFERENCES wa_intelligence_layers(id)
        ON DELETE RESTRICT,

    CHECK (latitude IS NULL OR latitude BETWEEN -90 AND 90),
    CHECK (longitude IS NULL OR longitude BETWEEN -180 AND 180),
    CHECK (confidence_score IS NULL OR confidence_score BETWEEN 0 AND 1),
    CHECK (valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from)
);

CREATE INDEX IF NOT EXISTS wa_records_geo_idx
ON wa_intelligence_records(geographic_unit_id);

CREATE INDEX IF NOT EXISTS wa_records_layer_idx
ON wa_intelligence_records(layer_id);

CREATE INDEX IF NOT EXISTS wa_records_status_idx
ON wa_intelligence_records(publication_status, verification_status);

CREATE INDEX IF NOT EXISTS wa_records_occurred_idx
ON wa_intelligence_records(occurred_at);


-- 5. INTELLIGENCE VERSIONS
CREATE TABLE IF NOT EXISTS wa_intelligence_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL,
    version_number INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL,
    change_summary TEXT,
    changed_by_user_id INTEGER,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (record_id)
        REFERENCES wa_intelligence_records(id)
        ON DELETE RESTRICT,

    UNIQUE (record_id, version_number)
);

CREATE INDEX IF NOT EXISTS wa_intelligence_versions_record_idx
ON wa_intelligence_versions(record_id);


-- 6. INTELLIGENCE SOURCES
CREATE TABLE IF NOT EXISTS wa_intelligence_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_name TEXT NOT NULL,
    source_url TEXT,
    source_type TEXT,
    publisher TEXT,
    attribution TEXT,

    trust_level TEXT NOT NULL DEFAULT 'unassessed'
        CHECK (trust_level IN (
            'unassessed', 'low', 'medium', 'high', 'official'
        )),

    verification_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (verification_status IN (
            'unverified', 'under_review', 'verified', 'rejected'
        )),

    last_checked_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS wa_sources_status_idx
ON wa_intelligence_sources(verification_status);


-- 7. RECORD-SOURCE RELATIONSHIPS
CREATE TABLE IF NOT EXISTS wa_record_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    source_reference TEXT,
    accessed_at TEXT,
    source_published_at TEXT,
    notes TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (record_id)
        REFERENCES wa_intelligence_records(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (source_id)
        REFERENCES wa_intelligence_sources(id)
        ON DELETE RESTRICT,

    UNIQUE (record_id, source_id)
);

CREATE INDEX IF NOT EXISTS wa_record_sources_source_idx
ON wa_record_sources(source_id);


-- 8. SOURCE POLICIES
CREATE TABLE IF NOT EXISTS wa_source_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_name TEXT NOT NULL UNIQUE,
    source_type TEXT,
    minimum_trust_level TEXT NOT NULL DEFAULT 'unassessed',
    automatic_publication_allowed INTEGER NOT NULL DEFAULT 0
        CHECK (automatic_publication_allowed IN (0, 1)),
    requires_owner_approval INTEGER NOT NULL DEFAULT 1
        CHECK (requires_owner_approval IN (0, 1)),
    active INTEGER NOT NULL DEFAULT 1
        CHECK (active IN (0, 1)),
    policy_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- 9. PUBLICATION APPROVALS
CREATE TABLE IF NOT EXISTS wa_publication_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL,
    reviewer_user_id INTEGER,
    decision TEXT NOT NULL DEFAULT 'pending'
        CHECK (decision IN ('pending', 'approved', 'rejected')),
    review_notes TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (record_id)
        REFERENCES wa_intelligence_records(id)
        ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS wa_approvals_record_idx
ON wa_publication_approvals(record_id);


-- 10. WORLD ATLAS AUDIT LOG
CREATE TABLE IF NOT EXISTS wa_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id INTEGER,
    before_json TEXT,
    after_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS wa_audit_entity_idx
ON wa_audit_log(entity_type, entity_id);

CREATE INDEX IF NOT EXISTS wa_audit_actor_idx
ON wa_audit_log(actor_user_id);


-- 11. STRUCTURED ENVIRONMENTAL MEASUREMENTS
CREATE TABLE IF NOT EXISTS wa_measurements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    geographic_unit_id INTEGER,
    intelligence_record_id INTEGER,

    measurement_key TEXT NOT NULL,
    value_numeric REAL,
    value_text TEXT,
    unit TEXT,

    observed_at TEXT NOT NULL,
    valid_from TEXT,
    valid_to TEXT,

    method TEXT,

    quality_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (quality_status IN (
            'unverified', 'preliminary',
            'quality_checked', 'verified'
        )),

    source_id INTEGER,
    metadata_json TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (geographic_unit_id)
        REFERENCES wa_geographic_units(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (intelligence_record_id)
        REFERENCES wa_intelligence_records(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (source_id)
        REFERENCES wa_intelligence_sources(id)
        ON DELETE RESTRICT,

    CHECK (value_numeric IS NOT NULL OR value_text IS NOT NULL),
    CHECK (valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from)
);

CREATE INDEX IF NOT EXISTS wa_measurements_geo_idx
ON wa_measurements(geographic_unit_id);

CREATE INDEX IF NOT EXISTS wa_measurements_key_idx
ON wa_measurements(measurement_key);

CREATE INDEX IF NOT EXISTS wa_measurements_observed_idx
ON wa_measurements(observed_at);

CREATE INDEX IF NOT EXISTS wa_measurements_record_idx
ON wa_measurements(intelligence_record_id);

CREATE INDEX IF NOT EXISTS wa_measurements_source_idx
ON wa_measurements(source_id);


-- ============================================================
-- END OF PP HUB WORLD ATLAS FOUNDATION MIGRATION 0001
-- ============================================================
