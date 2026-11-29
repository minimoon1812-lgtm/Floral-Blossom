const crypto = require('node:crypto');
const { LIMITS, REGEX } = require('./config');
const { ensureCryptoArtifacts } = require('./certs');

const artifacts = ensureCryptoArtifacts();

// 1. AES-256-GCM Encryption at Rest (used for database sensitive fields & admin vault)
function encryptAES256GCM(plaintext) {
  if (plaintext === null || plaintext === undefined) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', artifacts.aesKey, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptAES256GCM(payload) {
  if (!payload || typeof payload !== 'string') return '';
  const parts = payload.split(':');
  if (parts.length !== 3) throw new Error('Invalid AES-256-GCM ciphertext format');
  const [ivHex, tagHex, dataHex] = parts;
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    artifacts.aesKey,
    Buffer.from(ivHex, 'hex')
  );
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, 'hex')),
    decipher.final()
  ]);
  return decrypted.toString('utf8');
}

// 2. Password Hashing (PBKDF2-HMAC-SHA512, 100,000 iterations + random 16-byte salt)
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return `pbkdf2_sha512$100000$${salt}$${hash}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha512') return false;
  const iterations = Number(parts[1]);
  const salt = parts[2];
  const expectedHex = parts[3];
  const derived = crypto.pbkdf2Sync(password, salt, iterations, 64, 'sha512');
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

// 3. Keyed HMAC-SHA256 Fingerprints (for unique email lookup & unique password enforcement)
function hmacFingerprint(value) {
  return crypto
    .createHmac('sha256', artifacts.hmacKey)
    .update(String(value))
    .digest('hex');
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

// 4. Hybrid RSA-2048 OAEP + AES-256-GCM Transport Envelope Decryption
// Client encrypts credentials with random AES-256-GCM key, encrypts AES key with server RSA public key
function decryptAuthEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('Missing encrypted auth envelope');
  }
  const { encryptedKey, iv, ciphertext } = envelope;
  if (!encryptedKey || !iv || !ciphertext) {
    throw new Error('Malformed encrypted auth envelope');
  }
  const aesKey = crypto.privateDecrypt(
    {
      key: artifacts.rsaPrivateKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256'
    },
    Buffer.from(encryptedKey, 'base64')
  );
  const rawCipherAndTag = Buffer.from(ciphertext, 'base64');
  // WebCrypto AES-GCM appends the 16-byte authTag to the end of ciphertext
  if (rawCipherAndTag.length < 17) throw new Error('Invalid AES-GCM envelope length');
  const tag = rawCipherAndTag.subarray(rawCipherAndTag.length - 16);
  const encryptedData = rawCipherAndTag.subarray(0, rawCipherAndTag.length - 16);

  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, Buffer.from(iv, 'base64'));
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(encryptedData), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

// 5. RSA-SHA256 Digital Signatures (orders, receipts, session proofs)
function signPayload(data) {
  const canonical = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.sign('sha256', Buffer.from(canonical, 'utf8'), artifacts.rsaPrivateKey).toString('base64');
}

function verifyPayloadSignature(data, signatureBase64) {
  try {
    const canonical = typeof data === 'string' ? data : JSON.stringify(data);
    return crypto.verify(
      'sha256',
      Buffer.from(canonical, 'utf8'),
      artifacts.rsaPublicKey,
      Buffer.from(signatureBase64, 'base64')
    );
  } catch {
    return false;
  }
}

// 6. Signed Cookie Session Token Helpers
function signSessionToken(rawToken) {
  const sig = crypto
    .createHmac('sha256', artifacts.hmacKey)
    .update(rawToken)
    .digest('hex');
  return `${rawToken}.${sig}`;
}

function verifySignedSessionToken(cookieVal) {
  if (!cookieVal || typeof cookieVal !== 'string') return null;
  const idx = cookieVal.lastIndexOf('.');
  if (idx <= 0) return null;
  const rawToken = cookieVal.slice(0, idx);
  const sig = cookieVal.slice(idx + 1);
  const expected = crypto
    .createHmac('sha256', artifacts.hmacKey)
    .update(rawToken)
    .digest('hex');
  if (sig.length !== expected.length) return null;
  const ok = crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(expected, 'utf8'));
  return ok ? rawToken : null;
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const result = {};
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) {
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      result[k] = decodeURIComponent(v);
    }
  }
  return result;
}

function buildCookie(name, value, { maxAgeSec, isSecure } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax'];
  if (typeof maxAgeSec === 'number') parts.push(`Max-Age=${maxAgeSec}`);
  if (isSecure) parts.push('Secure');
  return parts.join('; ');
}

// 7. Input Validation, Limits & SQL Injection Detection
function detectSqlInjection(str) {
  if (typeof str !== 'string') return false;
  return REGEX.SQL_INJECTION_PROBE.test(str);
}

function sanitizeText(str, maxLen) {
  if (typeof str !== 'string') return '';
  return str.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLen);
}

function validateSignupInput({ username, email, phone, password, address }) {
  const errors = {};

  const u = typeof username === 'string' ? username.trim() : '';
  if (!u) {
    errors.username = 'Username is required.';
  } else if (REGEX.HAS_DIGIT.test(u)) {
    errors.username = 'Username must contain only alphabets (A-Z, a-z). Numbers like 123 are not allowed.';
  } else if (!REGEX.USERNAME.test(u)) {
    errors.username = 'Username must contain only alphabets and single spaces (no symbols or numbers).';
  } else if (u.length < LIMITS.USERNAME_MIN || u.length > LIMITS.USERNAME_MAX) {
    errors.username = `Username must be between ${LIMITS.USERNAME_MIN} and ${LIMITS.USERNAME_MAX} characters.`;
  }

  const e = typeof email === 'string' ? email.trim().toLowerCase() : '';
  if (!e) {
    errors.email = 'Email is required.';
  } else if (e.length > LIMITS.EMAIL_MAX) {
    errors.email = `Email limit exceeded: maximum ${LIMITS.EMAIL_MAX} characters allowed (entered ${e.length}).`;
  } else if (e.length < LIMITS.EMAIL_MIN || !REGEX.EMAIL.test(e)) {
    errors.email = 'Please enter a valid email address (e.g., name@domain.com).';
  }

  const p = typeof phone === 'string' ? phone.trim() : '';
  if (!p) {
    errors.phone = 'Phone number is required.';
  } else if (REGEX.HAS_ALPHABET.test(p)) {
    errors.phone = 'Alphabets are not allowed in phone number. Enter digits only.';
  } else if (p.length > LIMITS.PHONE_MAX) {
    errors.phone = `Phone number limit exceeded: maximum ${LIMITS.PHONE_MAX} characters allowed.`;
  } else if (!REGEX.PHONE.test(p)) {
    errors.phone = `Phone number must be ${LIMITS.PHONE_MIN}-${LIMITS.PHONE_MAX} valid phone digits.`;
  }

  const pw = typeof password === 'string' ? password : '';
  if (!pw) {
    errors.password = 'Password is required.';
  } else if (pw.length < LIMITS.PASSWORD_MIN || pw.length > LIMITS.PASSWORD_MAX) {
    errors.password = `Password must be ${LIMITS.PASSWORD_MIN}-${LIMITS.PASSWORD_MAX} characters long.`;
  } else if (!REGEX.PASSWORD.test(pw)) {
    errors.password = 'Password must include uppercase, lowercase, a digit, and a special character.';
  }

  if (address !== undefined) {
    const a = typeof address === 'string' ? address.trim() : '';
    if (a.length > LIMITS.ADDRESS_MAX) {
      errors.address = `Address limit exceeded: maximum ${LIMITS.ADDRESS_MAX} characters allowed.`;
    }
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    cleaned: {
      username: u,
      email: e,
      phone: p,
      password: pw,
      address: typeof address === 'string' ? address.trim().slice(0, LIMITS.ADDRESS_MAX) : ''
    }
  };
}

module.exports = {
  artifacts,
  encryptAES256GCM,
  decryptAES256GCM,
  hashPassword,
  verifyPassword,
  hmacFingerprint,
  sha256Hex,
  decryptAuthEnvelope,
  signPayload,
  verifyPayloadSignature,
  signSessionToken,
  verifySignedSessionToken,
  parseCookies,
  buildCookie,
  detectSqlInjection,
  sanitizeText,
  validateSignupInput
};
