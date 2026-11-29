const path = require('node:path');

const ROOT_DIR = path.resolve(__dirname, '..');

const LIMITS = {
  USERNAME_MIN: 3,
  USERNAME_MAX: 30,
  EMAIL_MIN: 5,
  EMAIL_MAX: 50,
  PHONE_MIN: 10,
  PHONE_MAX: 15,
  PASSWORD_MIN: 8,
  PASSWORD_MAX: 32,
  ADDRESS_MAX: 160,
  CATEGORY_NAME_MAX: 40,
  CATEGORY_DESC_MAX: 200,
  PRODUCT_NAME_MAX: 60,
  PRODUCT_DESC_MAX: 400,
  SEARCH_MAX: 60,
  CHAT_MAX: 300,
  MAX_BODY_BYTES: 65536, // 64 KB buffer-overflow / payload guard
  GROQ_MAX_TOKENS: 1000  // Matches 1000-token free tier cap
};

const REGEX = {
  // Username: ONLY alphabets and single spaces (no digits 0-9, no symbols)
  USERNAME: /^[A-Za-z]+(?: [A-Za-z]+)*$/,
  // Phone: ONLY digits, spaces, +, -, () — NO alphabets allowed
  PHONE: /^[0-9+\-\s()]{10,15}$/,
  HAS_ALPHABET: /[A-Za-z]/,
  HAS_DIGIT: /\d/,
  // Email: standard RFC-like pattern
  EMAIL: /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/,
  // Password: 8-32 chars, at least 1 upper, 1 lower, 1 digit, 1 special char
  PASSWORD: /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,32}$/,
  // Safe search / slug
  SLUG: /^[a-z0-9-]+$/,
  // SQL Injection probe detection (defense-in-depth alongside parameterized queries)
  SQL_INJECTION_PROBE: /(\b(UNION\s+SELECT|DROP\s+TABLE|DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|EXEC\s*\(|SLEEP\s*\(|BENCHMARK\s*\()\b|--|;|\/\*|\*\/|'\s*OR\s*'?1'?\s*=\s*'?1)/i
};

const AUTO_LOGOUT_MS = {
  browsing: 10 * 60 * 1000, // 10 min for normal customer browsing
  checkout: 5 * 60 * 1000,  // 5 min for sensitive checkout pages
  admin: 3 * 60 * 1000      // 3 min for Admin Dashboard
};

const UOS_LOCATION = {
  name: 'University of Sargodha (UOS)',
  address: 'University Road, Sargodha, Punjab 40100, Pakistan',
  lat: 32.0740,
  lng: 72.6861
};

module.exports = {
  ROOT_DIR,
  DATA_DIR: path.join(ROOT_DIR, 'data'),
  CERTS_DIR: path.join(ROOT_DIR, 'certs'),
  PUBLIC_DIR: path.join(ROOT_DIR, 'public'),
  HTTP_PORT: Number(process.env.PORT) || 3000,
  HTTPS_PORT: Number(process.env.HTTPS_PORT) || 3443,
  ADMIN_INVITE_CODE: process.env.ADMIN_INVITE_CODE || 'FB-UOS-ADMIN-2026',
  GROQ_MODEL: process.env.GROQ_MODEL || 'llama-3.1-8b-instant',
  LIMITS,
  REGEX,
  AUTO_LOGOUT_MS,
  UOS_LOCATION
};
