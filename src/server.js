const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const {
  PUBLIC_DIR,
  HTTP_PORT,
  HTTPS_PORT,
  ADMIN_INVITE_CODE,
  LIMITS,
  REGEX,
  AUTO_LOGOUT_MS,
  UOS_LOCATION
} = require('./config');
const {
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
} = require('./security');
const { db, slugify, logSecurityEvent, getSettingDecrypted, setSettingEncrypted } = require('./db');
const { askFloralAssistant } = require('./aiAgent');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp'
};

const PAGE_ROUTES = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/login': 'login.html',
  '/signup': 'signup.html',
  '/checkout': 'checkout.html',
  '/orders': 'orders.html',
  '/security': 'security.html',
  '/admin': 'admin/dashboard.html',
  '/admin/': 'admin/dashboard.html',
  '/admin/dashboard': 'admin/dashboard.html',
  '/admin/login': 'admin/login.html',
  '/admin/signup': 'admin/signup.html'
};

function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '127.0.0.1')
    .toString()
    .split(',')[0]
    .trim();
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req, ip) {
  return new Promise((resolve, reject) => {
    let totalBytes = 0;
    const chunks = [];
    let aborted = false;

    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > LIMITS.MAX_BODY_BYTES) {
        aborted = true;
        logSecurityEvent(
          'BUFFER_OVERFLOW_GUARD',
          'WARN',
          'anonymous',
          `Blocked oversized payload (${totalBytes} bytes > ${LIMITS.MAX_BODY_BYTES} limit) on ${req.url}`,
          ip
        );
        reject(Object.assign(new Error(`Payload exceeds ${LIMITS.MAX_BODY_BYTES} byte buffer limit.`), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload.'), { statusCode: 400 }));
      }
    });

    req.on('error', (err) => {
      if (!aborted) reject(Object.assign(err, { statusCode: 400 }));
    });
  });
}

function extractCredentials(body) {
  if (body && body.envelope) {
    return decryptAuthEnvelope(body.envelope);
  }
  return body || {};
}

function createSession(userId, role, topicType, isSecure) {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = sha256Hex(rawToken);
  const timeoutMs =
    role === 'admin'
      ? AUTO_LOGOUT_MS.admin
      : topicType === 'checkout'
        ? AUTO_LOGOUT_MS.checkout
        : AUTO_LOGOUT_MS.browsing;
  const now = Date.now();
  const expiresAt = now + timeoutMs;

  db.prepare(
    'INSERT INTO sessions (user_id, role, token_hash, topic_type, expires_at, last_activity_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(userId, role, tokenHash, topicType, expiresAt, now);

  const signed = signSessionToken(rawToken);
  const cookieName = role === 'admin' ? 'fb_admin_session' : 'fb_session';
  const cookieHeader = buildCookie(cookieName, signed, {
    maxAgeSec: Math.floor(timeoutMs / 1000),
    isSecure
  });
  return { cookieHeader, timeoutMs, expiresAt };
}

function getActiveSession(req, expectedRole, { touchActivity = true } = {}) {
  const cookies = parseCookies(req);
  const cookieName = expectedRole === 'admin' ? 'fb_admin_session' : 'fb_session';
  const rawToken = verifySignedSessionToken(cookies[cookieName]);
  if (!rawToken) return null;

  const tokenHash = sha256Hex(rawToken);
  const row = db
    .prepare(`
      SELECT s.id AS session_id, s.user_id, s.role, s.topic_type, s.expires_at, s.last_activity_at,
             u.username, u.email_encrypted
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.role = ?
    `)
    .get(tokenHash, expectedRole);

  if (!row) return null;

  const now = Date.now();
  const timeoutMs =
    row.role === 'admin'
      ? AUTO_LOGOUT_MS.admin
      : row.topic_type === 'checkout'
        ? AUTO_LOGOUT_MS.checkout
        : AUTO_LOGOUT_MS.browsing;

  // Enforce idle auto-logout based on topic_type
  if (now - row.last_activity_at > timeoutMs || now > row.expires_at) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(row.session_id);
    logSecurityEvent(
      'AUTO_LOGOUT_EXPIRED',
      'INFO',
      row.username,
      `${row.role} session auto-logged out after inactivity (${row.topic_type})`,
      getClientIp(req)
    );
    return { expired: true };
  }

  if (touchActivity) {
    const newExpires = now + timeoutMs;
    db.prepare('UPDATE sessions SET last_activity_at = ?, expires_at = ? WHERE id = ?').run(
      now,
      newExpires,
      row.session_id
    );
    row.last_activity_at = now;
    row.expires_at = newExpires;
  }

  const remainingMs = Math.max(0, timeoutMs - (now - row.last_activity_at));
  return {
    expired: false,
    sessionId: row.session_id,
    userId: row.user_id,
    role: row.role,
    topicType: row.topic_type,
    username: row.username,
    email: decryptAES256GCM(row.email_encrypted),
    timeoutMs,
    remainingMs
  };
}

function clearSession(req, role, isSecure) {
  const cookies = parseCookies(req);
  const cookieName = role === 'admin' ? 'fb_admin_session' : 'fb_session';
  const rawToken = verifySignedSessionToken(cookies[cookieName]);
  if (rawToken) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256Hex(rawToken));
  }
  return buildCookie(cookieName, '', { maxAgeSec: 0, isSecure });
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': mime,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin'
  });
  fs.createReadStream(fullPath).pipe(res);
}

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;
  const method = req.method.toUpperCase();
  const ip = getClientIp(req);
  const isSecure = Boolean(req.socket && req.socket.encrypted);

  // Guard query string against SQL injection probes (still parameterized at DB layer)
  for (const [key, val] of urlObj.searchParams.entries()) {
    if (detectSqlInjection(val)) {
      logSecurityEvent(
        'SQL_INJECTION_BLOCKED',
        'HIGH',
        'anonymous',
        `Blocked suspicious query parameter "${key}" on ${pathname}: ${val.slice(0, 120)}`,
        ip
      );
      return sendJson(res, 400, {
        error: 'Potentially unsafe SQL pattern detected and blocked by security filter.'
      });
    }
  }

  // ---- PUBLIC SECURITY & CONFIG ----
  if (pathname === '/api/health' && method === 'GET') {
    return sendJson(res, 200, { ok: true, service: 'Floral Blossom', time: new Date().toISOString() });
  }

  if (pathname === '/api/security/public-key' && method === 'GET') {
    return sendJson(res, 200, {
      rsaPublicKeyPem: artifacts.rsaPublicKey,
      x509Certificate: artifacts.certInfo,
      limits: LIMITS,
      autoLogoutMs: AUTO_LOGOUT_MS,
      uosLocation: UOS_LOCATION,
      regexRules: {
        username: REGEX.USERNAME.source,
        phone: REGEX.PHONE.source,
        email: REGEX.EMAIL.source,
        password: REGEX.PASSWORD.source
      }
    });
  }

  // ---- PUBLIC STOREFRONT CATALOG & FILTERS ----
  if (pathname === '/api/categories' && method === 'GET') {
    const rows = db
      .prepare(`
        SELECT c.id, c.name, c.slug, c.description, c.icon, c.created_at,
               COUNT(p.id) AS product_count
        FROM categories c
        LEFT JOIN products p ON p.category_id = c.id
        GROUP BY c.id
        ORDER BY c.id ASC
      `)
      .all();
    return sendJson(res, 200, { categories: rows });
  }

  if (pathname === '/api/products' && method === 'GET') {
    const category = sanitizeText(urlObj.searchParams.get('category') || '', 50);
    const occasion = sanitizeText(urlObj.searchParams.get('occasion') || '', 40);
    const search = sanitizeText(urlObj.searchParams.get('search') || '', LIMITS.SEARCH_MAX);
    const minPrice = Number(urlObj.searchParams.get('minPrice') || 0);
    const maxPrice = Number(urlObj.searchParams.get('maxPrice') || 1000000);
    const sort = urlObj.searchParams.get('sort') || 'featured';

    const clauses = ['1=1'];
    const params = [];

    if (category && category !== 'all') {
      if (/^\d+$/.test(category)) {
        clauses.push('p.category_id = ?');
        params.push(Number(category));
      } else {
        clauses.push('c.slug = ?');
        params.push(category);
      }
    }
    if (occasion && occasion !== 'all') {
      clauses.push('LOWER(p.occasion) = LOWER(?)');
      params.push(occasion);
    }
    if (!Number.isNaN(minPrice) && minPrice > 0) {
      clauses.push('p.price >= ?');
      params.push(minPrice);
    }
    if (!Number.isNaN(maxPrice) && maxPrice > 0 && maxPrice < 1000000) {
      clauses.push('p.price <= ?');
      params.push(maxPrice);
    }
    if (search) {
      clauses.push('(LOWER(p.name) LIKE LOWER(?) OR LOWER(p.description) LIKE LOWER(?) OR LOWER(p.occasion) LIKE LOWER(?))');
      const like = `%${search}%`;
      params.push(like, like, like);
    }

    const orderMap = {
      featured: 'p.is_featured DESC, p.id DESC',
      price_asc: 'p.price ASC',
      price_desc: 'p.price DESC',
      newest: 'p.id DESC'
    };
    const orderBy = orderMap[sort] || orderMap.featured;

    const sql = `
      SELECT p.id, p.category_id, p.name, p.slug, p.price, p.stock, p.occasion,
             p.care_tip, p.description, p.image_url, p.is_featured,
             c.name AS category_name, c.slug AS category_slug, c.icon AS category_icon
      FROM products p
      JOIN categories c ON c.id = p.category_id
      WHERE ${clauses.join(' AND ')}
      ORDER BY ${orderBy}
    `;
    const products = db.prepare(sql).all(...params);
    const occasions = db.prepare('SELECT DISTINCT occasion FROM products ORDER BY occasion ASC').all().map((r) => r.occasion);

    return sendJson(res, 200, { products, occasions });
  }

  // ---- AI AGENT (GROQ + CRASH-PROOF FALLBACK) ----
  if (pathname === '/api/ai/config' && method === 'GET') {
    const hasGroqKey = Boolean(process.env.GROQ_API_KEY || getSettingDecrypted('groq_api_key'));
    return sendJson(res, 200, {
      hasGroqKey,
      maxTokens: LIMITS.GROQ_MAX_TOKENS,
      chatCharLimit: LIMITS.CHAT_MAX
    });
  }

  if (pathname === '/api/ai/chat' && method === 'POST') {
    const body = await readJsonBody(req, ip);
    const message = typeof body.message === 'string' ? body.message.trim() : '';
    if (!message) {
      return sendJson(res, 400, { error: 'Please enter a message for the Floral Assistant.' });
    }
    if (message.length > LIMITS.CHAT_MAX) {
      return sendJson(res, 400, {
        error: `Message limit exceeded: maximum ${LIMITS.CHAT_MAX} characters allowed.`
      });
    }
    const result = await askFloralAssistant(message);
    return sendJson(res, 200, result);
  }

  // ---- CUSTOMER AUTHENTICATION (COMPLETELY SEPARATE FROM ADMIN) ----
  if (pathname === '/api/auth/signup' && method === 'POST') {
    const body = await readJsonBody(req, ip);
    let payload;
    try {
      payload = extractCredentials(body);
    } catch (err) {
      return sendJson(res, 400, { error: `Encrypted credential envelope error: ${err.message}` });
    }

    for (const val of Object.values(payload)) {
      if (typeof val === 'string' && detectSqlInjection(val)) {
        logSecurityEvent('SQL_INJECTION_BLOCKED', 'HIGH', 'signup', `SQLi probe on signup from ${ip}`, ip);
        return sendJson(res, 400, { error: 'Unsafe SQL pattern rejected.' });
      }
    }

    const check = validateSignupInput(payload);
    if (!check.valid) {
      return sendJson(res, 400, { error: Object.values(check.errors)[0], errors: check.errors });
    }

    const { username, email, phone, password, address } = check.cleaned;
    const emailHash = hmacFingerprint(email);
    const existingEmail = db.prepare('SELECT id FROM users WHERE email_hash = ?').get(emailHash);
    if (existingEmail) {
      return sendJson(res, 409, {
        error: 'An account with this email already exists.',
        errors: { email: 'Email is already registered.' }
      });
    }

    // Enforce unique password across ALL users!
    const passFp = hmacFingerprint(password);
    const existingPass = db.prepare('SELECT id FROM users WHERE password_fingerprint = ?').get(passFp);
    if (existingPass) {
      logSecurityEvent(
        'DUPLICATE_PASSWORD_REJECTED',
        'WARN',
        username,
        `Rejected signup because password matched an existing user's password fingerprint`,
        ip
      );
      return sendJson(res, 409, {
        error: 'Same password cannot be used by two users. Please choose a unique password.',
        errors: { password: 'This password is already in use by another account. Please choose a different password.' }
      });
    }

    const result = db.prepare(`
      INSERT INTO users (username, email_hash, email_encrypted, phone_encrypted, address_encrypted, password_hash, password_fingerprint, password_encrypted, role)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'customer')
    `).run(
      username,
      emailHash,
      encryptAES256GCM(email),
      encryptAES256GCM(phone),
      encryptAES256GCM(address || UOS_LOCATION.address),
      hashPassword(password),
      passFp,
      encryptAES256GCM(password)
    );

    const userId = Number(result.lastInsertRowid);
    const sess = createSession(userId, 'customer', 'browsing', isSecure);
    logSecurityEvent('USER_SIGNUP', 'INFO', username, `New customer registered with encrypted DB fields & RSA envelope`, ip);

    return sendJson(
      res,
      201,
      {
        user: { id: userId, username, email, role: 'customer' },
        autoLogoutMs: sess.timeoutMs
      },
      { 'Set-Cookie': sess.cookieHeader }
    );
  }

  if (pathname === '/api/auth/login' && method === 'POST') {
    const body = await readJsonBody(req, ip);
    let payload;
    try {
      payload = extractCredentials(body);
    } catch (err) {
      return sendJson(res, 400, { error: `Encrypted credential envelope error: ${err.message}` });
    }

    const usernameOrEmail = typeof payload.identifier === 'string'
      ? payload.identifier.trim()
      : typeof payload.email === 'string'
        ? payload.email.trim()
        : '';
    const password = typeof payload.password === 'string' ? payload.password : '';
    const topicType = payload.topicType === 'checkout' ? 'checkout' : 'browsing';

    if (!usernameOrEmail || !password) {
      return sendJson(res, 400, { error: 'Email/username and password are required.' });
    }
    if (usernameOrEmail.length > LIMITS.EMAIL_MAX || password.length > LIMITS.PASSWORD_MAX) {
      return sendJson(res, 400, { error: 'Input length limit exceeded.' });
    }
    if (detectSqlInjection(usernameOrEmail)) {
      logSecurityEvent('SQL_INJECTION_BLOCKED', 'HIGH', 'login', `SQLi probe in login: ${usernameOrEmail}`, ip);
      return sendJson(res, 400, { error: 'Unsafe SQL pattern rejected.' });
    }

    // Lookup customer ONLY (admin cannot log in through customer login page!)
    let user = null;
    if (usernameOrEmail.includes('@')) {
      user = db
        .prepare("SELECT * FROM users WHERE email_hash = ? AND role = 'customer'")
        .get(hmacFingerprint(usernameOrEmail.toLowerCase()));
    } else {
      if (!REGEX.USERNAME.test(usernameOrEmail)) {
        return sendJson(res, 400, { error: 'Username must contain only alphabets (no digits or symbols).' });
      }
      user = db
        .prepare("SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND role = 'customer'")
        .get(usernameOrEmail);
    }

    if (!user || !verifyPassword(password, user.password_hash)) {
      logSecurityEvent('LOGIN_FAILED', 'WARN', usernameOrEmail, 'Invalid customer credentials', ip);
      return sendJson(res, 401, { error: 'Invalid customer credentials.' });
    }

    const sess = createSession(user.id, 'customer', topicType, isSecure);
    logSecurityEvent('CUSTOMER_LOGIN', 'INFO', user.username, `Customer logged in (encrypted RSA envelope, topic=${topicType})`, ip);

    return sendJson(
      res,
      200,
      {
        user: {
          id: user.id,
          username: user.username,
          email: decryptAES256GCM(user.email_encrypted),
          phone: decryptAES256GCM(user.phone_encrypted),
          address: decryptAES256GCM(user.address_encrypted),
          role: 'customer'
        },
        autoLogoutMs: sess.timeoutMs
      },
      { 'Set-Cookie': sess.cookieHeader }
    );
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    const cleared = clearSession(req, 'customer', isSecure);
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cleared });
  }

  if (pathname === '/api/auth/session' && method === 'GET') {
    const touch = urlObj.searchParams.get('ping') !== '0';
    const sess = getActiveSession(req, 'customer', { touchActivity: touch });
    if (!sess) return sendJson(res, 200, { authenticated: false });
    if (sess.expired) {
      return sendJson(
        res,
        200,
        { authenticated: false, autoLoggedOut: true },
        { 'Set-Cookie': buildCookie('fb_session', '', { maxAgeSec: 0, isSecure }) }
      );
    }
    return sendJson(res, 200, {
      authenticated: true,
      user: { id: sess.userId, username: sess.username, email: sess.email, role: 'customer' },
      topicType: sess.topicType,
      timeoutMs: sess.timeoutMs,
      remainingMs: sess.remainingMs
    });
  }

  if (pathname === '/api/auth/topic' && method === 'POST') {
    const sess = getActiveSession(req, 'customer', { touchActivity: true });
    if (!sess || sess.expired) return sendJson(res, 401, { error: 'Not authenticated.' });
    const body = await readJsonBody(req, ip);
    const topicType = body.topicType === 'checkout' ? 'checkout' : 'browsing';
    const timeoutMs = topicType === 'checkout' ? AUTO_LOGOUT_MS.checkout : AUTO_LOGOUT_MS.browsing;
    const now = Date.now();
    db.prepare('UPDATE sessions SET topic_type = ?, last_activity_at = ?, expires_at = ? WHERE id = ?').run(
      topicType,
      now,
      now + timeoutMs,
      sess.sessionId
    );
    return sendJson(res, 200, { topicType, timeoutMs, remainingMs: timeoutMs });
  }

  // ---- CUSTOMER ORDERS & DIGITAL SIGNATURE VERIFICATION ----
  if (pathname === '/api/orders' && method === 'POST') {
    const sess = getActiveSession(req, 'customer', { touchActivity: true });
    if (!sess || sess.expired) {
      return sendJson(res, 401, { error: 'Please log in as a customer to place an order.' });
    }
    const body = await readJsonBody(req, ip);
    const items = Array.isArray(body.items) ? body.items : [];
    const deliveryAddress = sanitizeText(body.deliveryAddress || UOS_LOCATION.address, LIMITS.ADDRESS_MAX);
    const lat = Number(body.lat) || UOS_LOCATION.lat;
    const lng = Number(body.lng) || UOS_LOCATION.lng;

    if (items.length === 0 || items.length > 25) {
      return sendJson(res, 400, { error: 'Cart must contain between 1 and 25 line items.' });
    }
    if (!deliveryAddress) {
      return sendJson(res, 400, { error: 'Delivery address is required.' });
    }

    let totalAmount = 0;
    const resolvedItems = [];
    for (const item of items) {
      const prodId = Number(item.id);
      const qty = Math.min(20, Math.max(1, Math.floor(Number(item.qty) || 1)));
      const product = db.prepare('SELECT id, name, price, stock FROM products WHERE id = ?').get(prodId);
      if (!product) {
        return sendJson(res, 400, { error: `Product #${prodId} not found.` });
      }
      if (product.stock < qty) {
        return sendJson(res, 400, { error: `Insufficient stock for ${product.name} (${product.stock} left).` });
      }
      totalAmount += product.price * qty;
      resolvedItems.push({ id: product.id, name: product.name, price: product.price, qty });
    }

    const orderCode = `FB-${new Date().getFullYear()}-${crypto.randomInt(1000, 9999)}`;
    const signedPayload = JSON.stringify({
      orderCode,
      userId: sess.userId,
      totalAmount,
      items: resolvedItems
    });
    const digitalSignature = signPayload(signedPayload);

    const updateStock = db.prepare('UPDATE products SET stock = stock - ? WHERE id = ?');
    for (const item of resolvedItems) {
      updateStock.run(item.qty, item.id);
    }

    db.prepare(`
      INSERT INTO orders (order_code, user_id, customer_name, delivery_address_encrypted, delivery_lat, delivery_lng, items_json, total_amount, status, digital_signature, signed_payload)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Confirmed', ?, ?)
    `).run(
      orderCode,
      sess.userId,
      sess.username,
      encryptAES256GCM(deliveryAddress),
      lat,
      lng,
      JSON.stringify(resolvedItems),
      totalAmount,
      digitalSignature,
      signedPayload
    );

    logSecurityEvent('ORDER_CREATED_SIGNED', 'INFO', sess.username, `Created order ${orderCode} (Rs. ${totalAmount}) with RSA-SHA256 signature`, ip);

    return sendJson(res, 201, {
      order: {
        orderCode,
        customerName: sess.username,
        deliveryAddress,
        lat,
        lng,
        items: resolvedItems,
        totalAmount,
        status: 'Confirmed',
        digitalSignature,
        signedPayload
      }
    });
  }

  if (pathname === '/api/orders/mine' && method === 'GET') {
    const sess = getActiveSession(req, 'customer', { touchActivity: true });
    if (!sess || sess.expired) {
      return sendJson(res, 401, { error: 'Not authenticated.' });
    }
    const rows = db
      .prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC')
      .all(sess.userId)
      .map((r) => ({
        id: r.id,
        orderCode: r.order_code,
        customerName: r.customer_name,
        deliveryAddress: decryptAES256GCM(r.delivery_address_encrypted),
        lat: r.delivery_lat,
        lng: r.delivery_lng,
        items: JSON.parse(r.items_json),
        totalAmount: r.total_amount,
        status: r.status,
        digitalSignature: r.digital_signature,
        signedPayload: r.signed_payload,
        signatureValid: verifyPayloadSignature(r.signed_payload, r.digital_signature),
        createdAt: r.created_at
      }));
    return sendJson(res, 200, { orders: rows });
  }

  if (pathname === '/api/orders/verify' && method === 'POST') {
    const body = await readJsonBody(req, ip);
    const ok = verifyPayloadSignature(body.signedPayload, body.digitalSignature);
    return sendJson(res, 200, { valid: ok });
  }

  // ---- ADMIN AUTHENTICATION (ISOLATED PORTAL, NO USER MIXING) ----
  if (pathname === '/api/admin/signup' && method === 'POST') {
    const body = await readJsonBody(req, ip);
    let payload;
    try {
      payload = extractCredentials(body);
    } catch (err) {
      return sendJson(res, 400, { error: `Encrypted credential envelope error: ${err.message}` });
    }

    if (String(payload.inviteCode || '').trim() !== ADMIN_INVITE_CODE) {
      logSecurityEvent('ADMIN_SIGNUP_DENIED', 'HIGH', payload.email || 'unknown', 'Invalid admin invite code attempt', ip);
      return sendJson(res, 403, { error: 'Invalid Admin Invite Code.' });
    }

    const check = validateSignupInput(payload);
    if (!check.valid) {
      return sendJson(res, 400, { error: Object.values(check.errors)[0], errors: check.errors });
    }

    const { username, email, phone, password, address } = check.cleaned;
    const emailHash = hmacFingerprint(email);
    if (db.prepare('SELECT id FROM users WHERE email_hash = ?').get(emailHash)) {
      return sendJson(res, 409, { error: 'Email is already registered.' });
    }

    const passFp = hmacFingerprint(password);
    if (db.prepare('SELECT id FROM users WHERE password_fingerprint = ?').get(passFp)) {
      return sendJson(res, 409, {
        error: 'Same password cannot be used by two users. Please choose a unique password.'
      });
    }

    const result = db.prepare(`
      INSERT INTO users (username, email_hash, email_encrypted, phone_encrypted, address_encrypted, password_hash, password_fingerprint, password_encrypted, role)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'admin')
    `).run(
      username,
      emailHash,
      encryptAES256GCM(email),
      encryptAES256GCM(phone),
      encryptAES256GCM(address || UOS_LOCATION.address),
      hashPassword(password),
      passFp,
      encryptAES256GCM(password)
    );

    const userId = Number(result.lastInsertRowid);
    const sess = createSession(userId, 'admin', 'admin', isSecure);
    logSecurityEvent('ADMIN_SIGNUP', 'INFO', username, 'New admin registered on isolated admin portal', ip);

    return sendJson(
      res,
      201,
      { user: { id: userId, username, email, role: 'admin' }, autoLogoutMs: sess.timeoutMs },
      { 'Set-Cookie': sess.cookieHeader }
    );
  }

  if (pathname === '/api/admin/login' && method === 'POST') {
    const body = await readJsonBody(req, ip);
    let payload;
    try {
      payload = extractCredentials(body);
    } catch (err) {
      return sendJson(res, 400, { error: `Encrypted credential envelope error: ${err.message}` });
    }

    const identifier = typeof payload.identifier === 'string'
      ? payload.identifier.trim()
      : typeof payload.email === 'string'
        ? payload.email.trim()
        : '';
    const password = typeof payload.password === 'string' ? payload.password : '';

    if (!identifier || !password) {
      return sendJson(res, 400, { error: 'Admin email/username and password are required.' });
    }
    if (detectSqlInjection(identifier)) {
      logSecurityEvent('SQL_INJECTION_BLOCKED', 'HIGH', 'admin-login', `SQLi probe: ${identifier}`, ip);
      return sendJson(res, 400, { error: 'Unsafe SQL pattern rejected.' });
    }

    const user = identifier.includes('@')
      ? db.prepare("SELECT * FROM users WHERE email_hash = ? AND role = 'admin'").get(hmacFingerprint(identifier.toLowerCase()))
      : db.prepare("SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND role = 'admin'").get(identifier);

    if (!user || !verifyPassword(password, user.password_hash)) {
      logSecurityEvent('ADMIN_LOGIN_FAILED', 'HIGH', identifier, 'Invalid admin login attempt', ip);
      return sendJson(res, 401, { error: 'Invalid admin credentials.' });
    }

    const sess = createSession(user.id, 'admin', 'admin', isSecure);
    logSecurityEvent('ADMIN_LOGIN', 'INFO', user.username, 'Admin logged into backend dashboard', ip);
    return sendJson(
      res,
      200,
      {
        user: {
          id: user.id,
          username: user.username,
          email: decryptAES256GCM(user.email_encrypted),
          role: 'admin'
        },
        autoLogoutMs: sess.timeoutMs
      },
      { 'Set-Cookie': sess.cookieHeader }
    );
  }

  if (pathname === '/api/admin/logout' && method === 'POST') {
    const cleared = clearSession(req, 'admin', isSecure);
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cleared });
  }

  if (pathname === '/api/admin/session' && method === 'GET') {
    const touch = urlObj.searchParams.get('ping') !== '0';
    const sess = getActiveSession(req, 'admin', { touchActivity: touch });
    if (!sess) return sendJson(res, 200, { authenticated: false });
    if (sess.expired) {
      return sendJson(
        res,
        200,
        { authenticated: false, autoLoggedOut: true },
        { 'Set-Cookie': buildCookie('fb_admin_session', '', { maxAgeSec: 0, isSecure }) }
      );
    }
    return sendJson(res, 200, {
      authenticated: true,
      user: { id: sess.userId, username: sess.username, email: sess.email, role: 'admin' },
      topicType: 'admin',
      timeoutMs: sess.timeoutMs,
      remainingMs: sess.remainingMs
    });
  }

  // ---- PROTECTED ADMIN DASHBOARD APIS ----
  if (pathname.startsWith('/api/admin/')) {
    const adminSess = getActiveSession(req, 'admin', { touchActivity: true });
    if (!adminSess || adminSess.expired) {
      return sendJson(res, 401, { error: 'Admin authentication required or session auto-logged out.' });
    }

    if (pathname === '/api/admin/overview' && method === 'GET') {
      const stats = {
        categories: db.prepare('SELECT COUNT(*) AS c FROM categories').get().c,
        products: db.prepare('SELECT COUNT(*) AS c FROM products').get().c,
        users: db.prepare('SELECT COUNT(*) AS c FROM users').get().c,
        orders: db.prepare('SELECT COUNT(*) AS c FROM orders').get().c,
        revenue: db.prepare('SELECT COALESCE(SUM(total_amount), 0) AS s FROM orders').get().s,
        auditEvents: db.prepare('SELECT COUNT(*) AS c FROM security_audit_logs').get().c,
        hasGroqKey: Boolean(process.env.GROQ_API_KEY || getSettingDecrypted('groq_api_key'))
      };
      return sendJson(res, 200, { stats, x509: artifacts.certInfo });
    }

    // Category CRUD (completely separate from Products)
    if (pathname === '/api/admin/categories' && method === 'GET') {
      const categories = db
        .prepare(`
          SELECT c.*, COUNT(p.id) AS product_count
          FROM categories c
          LEFT JOIN products p ON p.category_id = c.id
          GROUP BY c.id
          ORDER BY c.id ASC
        `)
        .all();
      return sendJson(res, 200, { categories });
    }

    if (pathname === '/api/admin/categories' && method === 'POST') {
      const body = await readJsonBody(req, ip);
      const name = sanitizeText(body.name || '', LIMITS.CATEGORY_NAME_MAX);
      const description = sanitizeText(body.description || '', LIMITS.CATEGORY_DESC_MAX);
      const icon = sanitizeText(body.icon || '🌸', 8) || '🌸';

      if (!name || name.length < 2) {
        return sendJson(res, 400, { error: 'Category name must be at least 2 characters.' });
      }
      const slug = slugify(name);
      try {
        const info = db
          .prepare('INSERT INTO categories (name, slug, description, icon) VALUES (?, ?, ?, ?)')
          .run(name, slug, description, icon);
        logSecurityEvent('ADMIN_CATEGORY_ADD', 'INFO', adminSess.username, `Added category "${name}"`, ip);
        return sendJson(res, 201, { id: Number(info.lastInsertRowid), name, slug, description, icon });
      } catch {
        return sendJson(res, 409, { error: 'A category with that name already exists.' });
      }
    }

    const catMatch = pathname.match(/^\/api\/admin\/categories\/(\d+)$/);
    if (catMatch && method === 'PUT') {
      const id = Number(catMatch[1]);
      const body = await readJsonBody(req, ip);
      const name = sanitizeText(body.name || '', LIMITS.CATEGORY_NAME_MAX);
      const description = sanitizeText(body.description || '', LIMITS.CATEGORY_DESC_MAX);
      const icon = sanitizeText(body.icon || '🌸', 8) || '🌸';
      if (!name || name.length < 2) {
        return sendJson(res, 400, { error: 'Category name must be at least 2 characters.' });
      }
      const slug = slugify(name);
      try {
        const resUpdate = db
          .prepare("UPDATE categories SET name = ?, slug = ?, description = ?, icon = ?, updated_at = datetime('now') WHERE id = ?")
          .run(name, slug, description, icon, id);
        if (resUpdate.changes === 0) return sendJson(res, 404, { error: 'Category not found.' });
        logSecurityEvent('ADMIN_CATEGORY_UPDATE', 'INFO', adminSess.username, `Updated category #${id} -> "${name}"`, ip);
        return sendJson(res, 200, { id, name, slug, description, icon });
      } catch {
        return sendJson(res, 409, { error: 'Category name conflicts with an existing category.' });
      }
    }

    if (catMatch && method === 'DELETE') {
      const id = Number(catMatch[1]);
      const linked = db.prepare('SELECT COUNT(*) AS cnt FROM products WHERE category_id = ?').get(id).cnt;
      if (linked > 0) {
        return sendJson(res, 409, {
          error: `Cannot delete category #${id} because ${linked} product(s) belong to it. Delete or move those products first.`
        });
      }
      const del = db.prepare('DELETE FROM categories WHERE id = ?').run(id);
      if (del.changes === 0) return sendJson(res, 404, { error: 'Category not found.' });
      logSecurityEvent('ADMIN_CATEGORY_DELETE', 'INFO', adminSess.username, `Deleted category #${id}`, ip);
      return sendJson(res, 200, { ok: true });
    }

    // Product CRUD (completely separate from Categories)
    if (pathname === '/api/admin/products' && method === 'GET') {
      const products = db
        .prepare(`
          SELECT p.*, c.name AS category_name
          FROM products p
          JOIN categories c ON c.id = p.category_id
          ORDER BY p.id DESC
        `)
        .all();
      return sendJson(res, 200, { products });
    }

    if (pathname === '/api/admin/products' && method === 'POST') {
      const body = await readJsonBody(req, ip);
      const categoryId = Number(body.category_id);
      const name = sanitizeText(body.name || '', LIMITS.PRODUCT_NAME_MAX);
      const price = Math.max(100, Math.min(500000, Math.round(Number(body.price) || 0)));
      const stock = Math.max(0, Math.min(10000, Math.round(Number(body.stock) || 0)));
      const occasion = sanitizeText(body.occasion || 'Everyday', 30) || 'Everyday';
      const careTip = sanitizeText(body.care_tip || 'Trim stems diagonally and keep in cool water.', 200);
      const description = sanitizeText(body.description || '', LIMITS.PRODUCT_DESC_MAX);
      const imageUrl = sanitizeText(body.image_url || '/images/bouquet-rose.jpg', 200) || '/images/bouquet-rose.jpg';
      const isFeatured = body.is_featured ? 1 : 0;

      if (!name || name.length < 2) return sendJson(res, 400, { error: 'Product name is required.' });
      if (!db.prepare('SELECT id FROM categories WHERE id = ?').get(categoryId)) {
        return sendJson(res, 400, { error: 'Valid category is required.' });
      }
      const slug = `${slugify(name)}-${crypto.randomInt(100, 999)}`;
      const info = db
        .prepare(`
          INSERT INTO products (category_id, name, slug, price, stock, occasion, care_tip, description, image_url, is_featured)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(categoryId, name, slug, price, stock, occasion, careTip, description, imageUrl, isFeatured);
      logSecurityEvent('ADMIN_PRODUCT_ADD', 'INFO', adminSess.username, `Added product "${name}" (Rs. ${price})`, ip);
      return sendJson(res, 201, { id: Number(info.lastInsertRowid), name, slug });
    }

    const prodMatch = pathname.match(/^\/api\/admin\/products\/(\d+)$/);
    if (prodMatch && method === 'PUT') {
      const id = Number(prodMatch[1]);
      const body = await readJsonBody(req, ip);
      const categoryId = Number(body.category_id);
      const name = sanitizeText(body.name || '', LIMITS.PRODUCT_NAME_MAX);
      const price = Math.max(100, Math.min(500000, Math.round(Number(body.price) || 0)));
      const stock = Math.max(0, Math.min(10000, Math.round(Number(body.stock) || 0)));
      const occasion = sanitizeText(body.occasion || 'Everyday', 30) || 'Everyday';
      const careTip = sanitizeText(body.care_tip || 'Trim stems diagonally and keep in cool water.', 200);
      const description = sanitizeText(body.description || '', LIMITS.PRODUCT_DESC_MAX);
      const imageUrl = sanitizeText(body.image_url || '/images/bouquet-rose.jpg', 200) || '/images/bouquet-rose.jpg';
      const isFeatured = body.is_featured ? 1 : 0;

      if (!name || name.length < 2) return sendJson(res, 400, { error: 'Product name is required.' });
      if (!db.prepare('SELECT id FROM categories WHERE id = ?').get(categoryId)) {
        return sendJson(res, 400, { error: 'Valid category is required.' });
      }

      const upd = db
        .prepare(`
          UPDATE products
          SET category_id = ?, name = ?, price = ?, stock = ?, occasion = ?, care_tip = ?, description = ?, image_url = ?, is_featured = ?, updated_at = datetime('now')
          WHERE id = ?
        `)
        .run(categoryId, name, price, stock, occasion, careTip, description, imageUrl, isFeatured, id);
      if (upd.changes === 0) return sendJson(res, 404, { error: 'Product not found.' });
      logSecurityEvent('ADMIN_PRODUCT_UPDATE', 'INFO', adminSess.username, `Updated product #${id} "${name}"`, ip);
      return sendJson(res, 200, { ok: true });
    }

    if (prodMatch && method === 'DELETE') {
      const id = Number(prodMatch[1]);
      const del = db.prepare('DELETE FROM products WHERE id = ?').run(id);
      if (del.changes === 0) return sendJson(res, 404, { error: 'Product not found.' });
      logSecurityEvent('ADMIN_PRODUCT_DELETE', 'INFO', adminSess.username, `Deleted product #${id}`, ip);
      return sendJson(res, 200, { ok: true });
    }

    // Encrypted Users & Admin Decrypt Vault
    if (pathname === '/api/admin/users' && method === 'GET') {
      const users = db
        .prepare(`
          SELECT id, username, role, email_encrypted, phone_encrypted, address_encrypted,
                 password_hash, password_encrypted, created_at
          FROM users
          ORDER BY id ASC
        `)
        .all();
      return sendJson(res, 200, { users });
    }

    const decryptMatch = pathname.match(/^\/api\/admin\/users\/(\d+)\/decrypt$/);
    if (decryptMatch && method === 'POST') {
      const id = Number(decryptMatch[1]);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
      if (!user) return sendJson(res, 404, { error: 'User not found.' });

      logSecurityEvent(
        'ADMIN_DECRYPT_RECORD',
        'WARN',
        adminSess.username,
        `Decrypted AES-256-GCM vault record for user #${id} (${user.username})`,
        ip
      );

      return sendJson(res, 200, {
        id: user.id,
        username: user.username,
        role: user.role,
        email: decryptAES256GCM(user.email_encrypted),
        phone: decryptAES256GCM(user.phone_encrypted),
        address: decryptAES256GCM(user.address_encrypted),
        password: decryptAES256GCM(user.password_encrypted),
        algorithm: 'AES-256-GCM (at-rest vault) + PBKDF2-HMAC-SHA512 (auth verification)'
      });
    }

    // Orders in Admin
    if (pathname === '/api/admin/orders' && method === 'GET') {
      const orders = db
        .prepare('SELECT * FROM orders ORDER BY id DESC')
        .all()
        .map((r) => ({
          id: r.id,
          orderCode: r.order_code,
          customerName: r.customer_name,
          deliveryAddress: decryptAES256GCM(r.delivery_address_encrypted),
          lat: r.delivery_lat,
          lng: r.delivery_lng,
          items: JSON.parse(r.items_json),
          totalAmount: r.total_amount,
          status: r.status,
          digitalSignature: r.digital_signature,
          signatureValid: verifyPayloadSignature(r.signed_payload, r.digital_signature),
          createdAt: r.created_at
        }));
      return sendJson(res, 200, { orders });
    }

    const orderMatch = pathname.match(/^\/api\/admin\/orders\/(\d+)$/);
    if (orderMatch && method === 'PATCH') {
      const id = Number(orderMatch[1]);
      const body = await readJsonBody(req, ip);
      const allowed = ['Confirmed', 'Preparing Blooms', 'Out for Delivery', 'Delivered', 'Cancelled'];
      if (!allowed.includes(body.status)) {
        return sendJson(res, 400, { error: 'Invalid order status.' });
      }
      db.prepare('UPDATE orders SET status = ? WHERE id = ?').run(body.status, id);
      return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/admin/audit-logs' && method === 'GET') {
      const logs = db.prepare('SELECT * FROM security_audit_logs ORDER BY id DESC LIMIT 100').all();
      return sendJson(res, 200, { logs });
    }

    if (pathname === '/api/admin/settings/groq' && method === 'POST') {
      const body = await readJsonBody(req, ip);
      const key = sanitizeText(body.apiKey || '', 150);
      setSettingEncrypted('groq_api_key', key);
      logSecurityEvent(
        'GROQ_KEY_UPDATED',
        'INFO',
        adminSess.username,
        key ? 'Saved AES-256-GCM encrypted Groq API key' : 'Cleared Groq API key (fallback FAQ active)',
        ip
      );
      return sendJson(res, 200, { ok: true, hasGroqKey: Boolean(key || process.env.GROQ_API_KEY) });
    }

    return sendJson(res, 404, { error: 'Admin API endpoint not found.' });
  }

  return sendJson(res, 404, { error: 'API endpoint not found.' });
}

async function requestListener(req, res) {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (urlObj.pathname.startsWith('/api/')) {
      await handleApi(req, res, urlObj);
      return;
    }

    const mapped = PAGE_ROUTES[urlObj.pathname];
    if (mapped) {
      return serveStaticFile(res, mapped);
    }

    const cleanRel = urlObj.pathname.replace(/^\/+/, '');
    serveStaticFile(res, cleanRel);
  } catch (err) {
    const code = err.statusCode || 500;
    sendJson(res, code, { error: err.message || 'Internal server error' });
  }
}

function startServers() {
  const httpServer = http.createServer(requestListener);
  const httpsServer = https.createServer(
    {
      key: artifacts.tlsKey,
      cert: artifacts.tlsCert
    },
    requestListener
  );

  httpServer.listen(HTTP_PORT, () => {
    console.log(`Floral Blossom HTTP running at  http://localhost:${HTTP_PORT}`);
  });
  httpsServer.listen(HTTPS_PORT, () => {
    console.log(`Floral Blossom HTTPS running at https://localhost:${HTTPS_PORT} (X.509 TLS Cert)`);
  });

  return { httpServer, httpsServer };
}

if (require.main === module) {
  startServers();
}

module.exports = { startServers, requestListener };
