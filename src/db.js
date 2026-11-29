const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const { DATA_DIR, UOS_LOCATION } = require('./config');
const {
  encryptAES256GCM,
  decryptAES256GCM,
  hashPassword,
  hmacFingerprint,
  signPayload
} = require('./security');

fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = path.join(DATA_DIR, 'floral_blossom.db');
const db = new DatabaseSync(DB_PATH);

db.exec('PRAGMA foreign_keys = ON;');
db.exec('PRAGMA journal_mode = WAL;');

db.exec(`
  CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT '🌸',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    price INTEGER NOT NULL,
    stock INTEGER NOT NULL DEFAULT 15,
    occasion TEXT NOT NULL DEFAULT 'Everyday',
    care_tip TEXT NOT NULL DEFAULT 'Trim stems diagonally and refresh cool water every 2 days.',
    description TEXT NOT NULL DEFAULT '',
    image_url TEXT NOT NULL DEFAULT '/images/bouquet-rose.jpg',
    is_featured INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (category_id) REFERENCES categories(id) ON DELETE RESTRICT
  );

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email_hash TEXT NOT NULL UNIQUE,
    email_encrypted TEXT NOT NULL,
    phone_encrypted TEXT NOT NULL,
    address_encrypted TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    password_fingerprint TEXT NOT NULL UNIQUE,
    password_encrypted TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer', 'admin')) DEFAULT 'customer',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer', 'admin')),
    token_hash TEXT NOT NULL UNIQUE,
    topic_type TEXT NOT NULL DEFAULT 'browsing',
    expires_at INTEGER NOT NULL,
    last_activity_at INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_code TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    customer_name TEXT NOT NULL,
    delivery_address_encrypted TEXT NOT NULL,
    delivery_lat REAL NOT NULL,
    delivery_lng REAL NOT NULL,
    items_json TEXT NOT NULL,
    total_amount INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'Confirmed',
    digital_signature TEXT NOT NULL,
    signed_payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    actor TEXT NOT NULL DEFAULT 'system',
    details TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '127.0.0.1',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_encrypted TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

function slugify(str) {
  return String(str)
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || `item-${Date.now()}`;
}

function logSecurityEvent(eventType, severity, actor, details, ip = '127.0.0.1') {
  try {
    db.prepare(
      'INSERT INTO security_audit_logs (event_type, severity, actor, details, ip) VALUES (?, ?, ?, ?, ?)'
    ).run(eventType, severity, actor, String(details).slice(0, 500), ip);
  } catch {
    // Non-fatal logging failure
  }
}

function seedDatabase() {
  const catCount = db.prepare('SELECT COUNT(*) AS cnt FROM categories').get().cnt;
  if (catCount === 0) {
    const categories = [
      {
        name: 'Signature Bouquets',
        slug: 'signature-bouquets',
        description: 'Hand-tied seasonal roses, peonies, and lush botanical stems wrapped in linen.',
        icon: '💐'
      },
      {
        name: 'Luxury Roses',
        slug: 'luxury-roses',
        description: 'Velvet Ecuadorian and garden roses curated for romance and milestone moments.',
        icon: '🌹'
      },
      {
        name: 'Indoor Orchids & Plants',
        slug: 'indoor-orchids-plants',
        description: 'Long-living Phalaenopsis orchids and ceramic-potted greenery for calm interiors.',
        icon: '🪴'
      },
      {
        name: 'Wildflower Meadows',
        slug: 'wildflower-meadows',
        description: 'Sunlit sunflowers, chamomile daisies, lavender, and airy meadow textures.',
        icon: '🌻'
      },
      {
        name: 'Wedding & Event Florals',
        slug: 'wedding-event-florals',
        description: 'Bespoke bridal posies, table centerpieces, and ceremonial garlands.',
        icon: '🤍'
      }
    ];
    const insertCat = db.prepare(
      'INSERT INTO categories (name, slug, description, icon) VALUES (?, ?, ?, ?)'
    );
    for (const c of categories) {
      insertCat.run(c.name, c.slug, c.description, c.icon);
    }
  }

  const prodCount = db.prepare('SELECT COUNT(*) AS cnt FROM products').get().cnt;
  if (prodCount === 0) {
    const catMap = {};
    for (const row of db.prepare('SELECT id, slug FROM categories').all()) {
      catMap[row.slug] = row.id;
    }

    const products = [
      {
        category_id: catMap['signature-bouquets'],
        name: 'Velvet Peony & Crimson Rose',
        slug: 'velvet-peony-crimson-rose',
        price: 4800,
        stock: 18,
        occasion: 'Romance',
        care_tip: 'Keep away from direct afternoon sun and refresh water with flower food every 48 hours.',
        description: 'A lush artisanal bouquet pairing deep velvet garden roses with blush peonies and silver-dollar eucalyptus.',
        image_url: '/images/bouquet-rose.jpg',
        is_featured: 1
      },
      {
        category_id: catMap['wildflower-meadows'],
        name: 'Sunlit Meadow Pitcher',
        slug: 'sunlit-meadow-pitcher',
        price: 3600,
        stock: 22,
        occasion: 'Birthday',
        care_tip: 'Mist the chamomile petals lightly and trim stems 1 cm diagonally every two days.',
        description: 'Cheerful golden sunflowers, chamomile daisies, fragrant lavender sprigs, and baby\'s breath in a stoneware pitcher.',
        image_url: '/images/bouquet-meadow.jpg',
        is_featured: 1
      },
      {
        category_id: catMap['indoor-orchids-plants'],
        name: 'Moonlight Phalaenopsis Orchid',
        slug: 'moonlight-phalaenopsis-orchid',
        price: 5400,
        stock: 12,
        occasion: 'Housewarming',
        care_tip: 'Water sparingly once weekly with room-temperature water; place in bright indirect light.',
        description: 'Cascading ivory Phalaenopsis orchid nestled in a hand-thrown cream ceramic planter with mossy accents.',
        image_url: '/images/orchid-pot.jpg',
        is_featured: 1
      },
      {
        category_id: catMap['luxury-roses'],
        name: 'Royal Crimson Dozen',
        slug: 'royal-crimson-dozen',
        price: 4200,
        stock: 25,
        occasion: 'Anniversary',
        care_tip: 'Submerge stem ends underwater while cutting at a 45-degree angle to prevent air pockets.',
        description: 'Twelve long-stemmed crimson roses conditioned for 7-day vase longevity and tied in satin ribbon.',
        image_url: '/images/bouquet-rose.jpg',
        is_featured: 1
      },
      {
        category_id: catMap['wedding-event-florals'],
        name: 'Ivory Garden Bridal Posy',
        slug: 'ivory-garden-bridal-posy',
        price: 7500,
        stock: 8,
        occasion: 'Wedding',
        care_tip: 'Keep stems wrapped in damp floral tissue inside a cool room until ceremony time.',
        description: 'Delicate cream ranunculus, sweet peas, and white garden roses designed for ceremonies near Sargodha.',
        image_url: '/images/orchid-pot.jpg',
        is_featured: 0
      },
      {
        category_id: catMap['wildflower-meadows'],
        name: 'Lavender & Chamomile Calm',
        slug: 'lavender-chamomile-calm',
        price: 3100,
        stock: 20,
        occasion: 'Get Well Soon',
        care_tip: 'Remove submerged foliage below the waterline to keep stems crisp and clear.',
        description: 'Soothing English lavender bundled with cheerful daisies and golden yarrow for thoughtful gifting.',
        image_url: '/images/bouquet-meadow.jpg',
        is_featured: 0
      },
      {
        category_id: catMap['signature-bouquets'],
        name: 'Sargodha Citrus & Blossom Wrap',
        slug: 'sargodha-citrus-blossom-wrap',
        price: 3900,
        stock: 14,
        occasion: 'Congratulations',
        care_tip: 'Display in a cool spot away from ripening fruit bowls for maximum bloom life.',
        description: 'Inspired by Sargodha orchards—bright marigold tones, peach garden roses, and fresh citrus foliage.',
        image_url: '/images/bouquet-meadow.jpg',
        is_featured: 0
      },
      {
        category_id: catMap['indoor-orchids-plants'],
        name: 'Sage Eucalyptus & Peace Lily',
        slug: 'sage-eucalyptus-peace-lily',
        price: 3400,
        stock: 16,
        occasion: 'Sympathy',
        care_tip: 'Keep soil lightly moist and wipe broad leaves monthly with a soft damp cloth.',
        description: 'Air-purifying peace lily arranged in a matte ceramic pot with aromatic sage accents.',
        image_url: '/images/orchid-pot.jpg',
        is_featured: 0
      }
    ];

    const insertProd = db.prepare(`
      INSERT INTO products (category_id, name, slug, price, stock, occasion, care_tip, description, image_url, is_featured)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const p of products) {
      insertProd.run(
        p.category_id,
        p.name,
        p.slug,
        p.price,
        p.stock,
        p.occasion,
        p.care_tip,
        p.description,
        p.image_url,
        p.is_featured
      );
    }
  }

  // Seed default Admin account & Customer account if missing (different unique passwords!)
  const adminEmail = 'admin@floralblossom.pk';
  const adminEmailHash = hmacFingerprint(adminEmail);
  const existingAdmin = db.prepare('SELECT id FROM users WHERE email_hash = ?').get(adminEmailHash);
  if (!existingAdmin) {
    const adminPass = 'Admin@Floral2026!';
    db.prepare(`
      INSERT INTO users (username, email_hash, email_encrypted, phone_encrypted, address_encrypted, password_hash, password_fingerprint, password_encrypted, role)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'admin')
    `).run(
      'Floral Admin',
      adminEmailHash,
      encryptAES256GCM(adminEmail),
      encryptAES256GCM('03001234567'),
      encryptAES256GCM(UOS_LOCATION.address),
      hashPassword(adminPass),
      hmacFingerprint(adminPass),
      encryptAES256GCM(adminPass),
    );
  }

  const custEmail = 'ayesha@floralblossom.pk';
  const custEmailHash = hmacFingerprint(custEmail);
  const existingCust = db.prepare('SELECT id FROM users WHERE email_hash = ?').get(custEmailHash);
  if (!existingCust) {
    const custPass = 'Ayesha@Flower26!';
    const info = db.prepare(`
      INSERT INTO users (username, email_hash, email_encrypted, phone_encrypted, address_encrypted, password_hash, password_fingerprint, password_encrypted, role)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'customer')
    `).run(
      'Ayesha Khan',
      custEmailHash,
      encryptAES256GCM(custEmail),
      encryptAES256GCM('03017654321'),
      encryptAES256GCM('University of Sargodha, Hostel Road, Sargodha'),
      hashPassword(custPass),
      hmacFingerprint(custPass),
      encryptAES256GCM(custPass),
    );

    const sampleItems = [{ id: 1, name: 'Velvet Peony & Crimson Rose', price: 4800, qty: 1 }];
    const orderCode = 'FB-2026-1001';
    const signedPayload = JSON.stringify({
      orderCode,
      userId: Number(info.lastInsertRowid),
      totalAmount: 4800,
      items: sampleItems
    });
    db.prepare(`
      INSERT INTO orders (order_code, user_id, customer_name, delivery_address_encrypted, delivery_lat, delivery_lng, items_json, total_amount, status, digital_signature, signed_payload)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Delivered', ?, ?)
    `).run(
      orderCode,
      Number(info.lastInsertRowid),
      'Ayesha Khan',
      encryptAES256GCM('University of Sargodha, University Road, Sargodha'),
      UOS_LOCATION.lat,
      UOS_LOCATION.lng,
      JSON.stringify(sampleItems),
      4800,
      signPayload(signedPayload),
      signedPayload
    );
  }

  const logCount = db.prepare('SELECT COUNT(*) AS cnt FROM security_audit_logs').get().cnt;
  if (logCount === 0) {
    logSecurityEvent(
      'SYSTEM_INIT',
      'INFO',
      'system',
      'Initialized SQLite DB with AES-256-GCM at-rest encryption, PBKDF2-HMAC-SHA512 hashing, RSA-2048 signatures, and X.509 certificate.'
    );
  }
}

seedDatabase();

function getSettingDecrypted(key) {
  const row = db.prepare('SELECT value_encrypted FROM settings WHERE key = ?').get(key);
  if (!row) return '';
  try {
    return decryptAES256GCM(row.value_encrypted);
  } catch {
    return '';
  }
}

function setSettingEncrypted(key, value) {
  const enc = encryptAES256GCM(value);
  db.prepare(`
    INSERT INTO settings (key, value_encrypted, updated_at)
    VALUES (?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value_encrypted = excluded.value_encrypted, updated_at = datetime('now')
  `).run(key, enc);
}

module.exports = {
  db,
  DB_PATH,
  slugify,
  logSecurityEvent,
  getSettingDecrypted,
  setSettingEncrypted
};
