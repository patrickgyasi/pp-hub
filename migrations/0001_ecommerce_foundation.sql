-- PP HUB E-commerce Foundation
-- Target: pp-hub-ecommerce-dev
-- Production database must remain untouched.

CREATE TABLE IF NOT EXISTS pph_categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    image_url TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    visibility TEXT NOT NULL DEFAULT 'private'
        CHECK (visibility IN ('private', 'published')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    affiliate_url TEXT
);

CREATE TABLE IF NOT EXISTS pph_products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT,
    description TEXT,
    selling_price_pesewas INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    brand TEXT,
    gtin TEXT,
    short_description TEXT,
    highlights TEXT,
    materials TEXT,
    colour TEXT,
    dimensions TEXT,
    weight TEXT,
    box_contents TEXT,
    specifications TEXT,
    cost_price_pesewas INTEGER,
    discount_price_pesewas INTEGER,
    category_id INTEGER,
    affiliate_url TEXT
);

CREATE TABLE IF NOT EXISTS pph_product_media (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    media_url TEXT NOT NULL,
    thumbnail_url TEXT,
    title TEXT,
    caption TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_primary INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    storage_type TEXT,
    r2_object_key TEXT,
    provider TEXT,
    provider_video_id TEXT,
    media_category TEXT,
    alt_text TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    updated_at TEXT,
    channel TEXT NOT NULL DEFAULT 'shared',
    FOREIGN KEY (product_id) REFERENCES pph_products(id)
);

CREATE TABLE IF NOT EXISTS pph_product_images (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    image_url TEXT NOT NULL,
    image_category TEXT NOT NULL CHECK (
        image_category IN (
            'market',
            'studio',
            'natural',
            'in_use',
            'advertising',
            'details',
            'packaging'
        )
    ),
    caption TEXT,
    alt_text TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_primary INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    channel TEXT NOT NULL DEFAULT 'shared',
    FOREIGN KEY (product_id) REFERENCES pph_products(id) ON DELETE CASCADE
);

-- Product catalogue indexes
CREATE INDEX IF NOT EXISTS idx_pph_products_active_category
ON pph_products(active, category_id);

-- Main media registry indexes
CREATE INDEX IF NOT EXISTS idx_pph_product_media_product_status_sort
ON pph_product_media(product_id, status, sort_order);

CREATE INDEX IF NOT EXISTS idx_pph_product_media_channel_status
ON pph_product_media(channel, status);

CREATE INDEX IF NOT EXISTS idx_pph_product_media_category
ON pph_product_media(media_category);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pph_product_media_one_primary
ON pph_product_media(product_id, channel)
WHERE is_primary = 1;

-- Retained legacy image-table indexes
CREATE INDEX IF NOT EXISTS idx_pph_product_images_category
ON pph_product_images(image_category);

CREATE INDEX IF NOT EXISTS idx_pph_product_images_channel
ON pph_product_images(channel);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pph_product_images_one_primary
ON pph_product_images(product_id, channel)
WHERE is_primary = 1;

CREATE INDEX IF NOT EXISTS idx_pph_product_images_product
ON pph_product_images(product_id);
