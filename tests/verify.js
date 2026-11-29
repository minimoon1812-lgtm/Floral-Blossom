const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const crypto = require('node:crypto');

const { requestListener } = require('../src/server');
const { artifacts } = require('../src/security');

function encryptWithServerKey(rsaPublicKeyPem, obj) {
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const ciphertext = Buffer.concat([enc, tag]).toString('base64');
  const encryptedKey = crypto
    .publicEncrypt(
      { key: rsaPublicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      aesKey
    )
    .toString('base64');
  return { encryptedKey, iv: iv.toString('base64'), ciphertext };
}

function invokeRoute(pathname, { method = 'GET', body = null, cookie = '' } = {}) {
  return new Promise((resolve, reject) => {
    const req = new EventEmitter();
    req.url = pathname;
    req.method = method;
    req.headers = { host: 'localhost:3000' };
    if (cookie) req.headers.cookie = cookie;
    req.socket = { remoteAddress: '127.0.0.1', encrypted: false };
    req.destroy = () => {};

    const chunks = [];
    const res = new EventEmitter();
    res.statusCode = 200;
    res.headers = {};
    res.writeHead = (code, hdrs = {}) => {
      res.statusCode = code;
      for (const [k, v] of Object.entries(hdrs)) {
        res.headers[k.toLowerCase()] = v;
      }
    };
    res.write = (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    };
    res.end = (chunk) => {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const text = Buffer.concat(chunks).toString('utf8');
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        // html or static
      }
      resolve({
        status: res.statusCode,
        headers: res.headers,
        setCookie: res.headers['set-cookie'] || '',
        text,
        json
      });
    };

    requestListener(req, res).catch(reject);

    process.nextTick(() => {
      if (body !== null) {
        const raw = typeof body === 'string' ? body : JSON.stringify(body);
        req.emit('data', Buffer.from(raw, 'utf8'));
      }
      req.emit('end');
    });
  });
}

async function runTests() {
  // 1. Verify X.509 TLS Certificate & RSA keys exist and are valid
  const x509 = new crypto.X509Certificate(artifacts.tlsCert);
  assert.ok(x509.subject.includes('Floral Blossom'));
  assert.ok(x509.verify(x509.publicKey));

  // 2. Public HTML pages & zero admin exposure on user pages
  const home = await invokeRoute('/');
  assert.equal(home.status, 200);
  assert.ok(home.text.includes('Floral Blossom'));
  assert.ok(!home.text.includes('/admin'), 'Public storefront must NOT expose /admin links');

  const loginPage = await invokeRoute('/login');
  assert.equal(loginPage.status, 200);
  assert.ok(!loginPage.text.includes('/admin'), 'Customer login must NOT expose /admin links');

  const signupPage = await invokeRoute('/signup');
  assert.equal(signupPage.status, 200);
  assert.ok(!signupPage.text.includes('/admin'), 'Customer signup must NOT expose /admin links');

  const adminLoginPage = await invokeRoute('/admin/login');
  assert.equal(adminLoginPage.status, 200);
  assert.ok(adminLoginPage.text.includes('Admin Dashboard Sign In'));

  // 3. Public key, limits, filters
  const secInfo = await invokeRoute('/api/security/public-key');
  assert.equal(secInfo.status, 200);
  const pubPem = secInfo.json.rsaPublicKeyPem;
  assert.ok(pubPem.includes('BEGIN PUBLIC KEY'));

  const filtered = await invokeRoute('/api/products?category=luxury-roses&maxPrice=5000&search=Rose');
  assert.equal(filtered.status, 200);
  assert.ok(filtered.json.products.length >= 1);

  // 4. SQL Injection probe & Buffer Overflow guard
  const sqli = await invokeRoute("/api/products?search=' OR 1=1--");
  assert.equal(sqli.status, 400);

  const overflow = await invokeRoute('/api/ai/chat', {
    method: 'POST',
    body: JSON.stringify({ message: 'x'.repeat(70000) })
  });
  assert.equal(overflow.status, 413);

  // 5. Validation & Unique Password checks on encrypted signup
  const badUser = await invokeRoute('/api/auth/signup', {
    method: 'POST',
    body: {
      envelope: encryptWithServerKey(pubPem, {
        username: 'Zainab123',
        email: 'zainab@example.com',
        phone: '03001112233',
        password: 'Unique@Password1!'
      })
    }
  });
  assert.equal(badUser.status, 400);

  const badPhone = await invokeRoute('/api/auth/signup', {
    method: 'POST',
    body: {
      envelope: encryptWithServerKey(pubPem, {
        username: 'Zainab Khan',
        email: 'zainab@example.com',
        phone: '0300abc2233',
        password: 'Unique@Password1!'
      })
    }
  });
  assert.equal(badPhone.status, 400);

  const badEmailLimit = await invokeRoute('/api/auth/signup', {
    method: 'POST',
    body: {
      envelope: encryptWithServerKey(pubPem, {
        username: 'Zainab Khan',
        email: `${'a'.repeat(45)}@example.com`,
        phone: '03001112233',
        password: 'Unique@Password1!'
      })
    }
  });
  assert.equal(badEmailLimit.status, 400);

  const dupPass = await invokeRoute('/api/auth/signup', {
    method: 'POST',
    body: {
      envelope: encryptWithServerKey(pubPem, {
        username: 'Zainab Khan',
        email: 'zainab.unique@example.com',
        phone: '03001112233',
        password: 'Ayesha@Flower26!'
      })
    }
  });
  assert.equal(dupPass.status, 409);

  const uniqueEmail = `test.${Date.now()}@example.com`;
  const uniquePass = `Test@${Date.now()}!`;
  const okSignup = await invokeRoute('/api/auth/signup', {
    method: 'POST',
    body: {
      envelope: encryptWithServerKey(pubPem, {
        username: 'Zainab Khan',
        email: uniqueEmail,
        phone: '03001112233',
        address: 'University of Sargodha',
        password: uniquePass
      })
    }
  });
  assert.equal(okSignup.status, 201);
  const custCookie = okSignup.setCookie.split(';')[0];
  assert.ok(custCookie.startsWith('fb_session='));

  // 6. Order creation & RSA-SHA256 Digital Signature verification
  const orderRes = await invokeRoute('/api/orders', {
    method: 'POST',
    cookie: custCookie,
    body: {
      items: [{ id: 1, qty: 1 }],
      deliveryAddress: 'University of Sargodha Gate 2',
      lat: 32.074,
      lng: 72.6861
    }
  });
  assert.equal(orderRes.status, 201);
  const verifyRes = await invokeRoute('/api/orders/verify', {
    method: 'POST',
    body: {
      signedPayload: orderRes.json.order.signedPayload,
      digitalSignature: orderRes.json.order.digitalSignature
    }
  });
  assert.equal(verifyRes.json.valid, true);

  // 7. AI Agent (crash-proof fallback)
  const aiRes = await invokeRoute('/api/ai/chat', {
    method: 'POST',
    body: { message: 'Where are you located and how fast is delivery?' }
  });
  assert.equal(aiRes.status, 200);
  assert.ok(aiRes.json.reply.includes('University of Sargodha'));

  // 8. Admin isolation: customer cannot access admin API
  const unauthAdmin = await invokeRoute('/api/admin/users', { cookie: custCookie });
  assert.equal(unauthAdmin.status, 401);

  // 9. Admin login + Category CRUD + Product CRUD + User Decrypt Vault
  const admLogin = await invokeRoute('/api/admin/login', {
    method: 'POST',
    body: {
      envelope: encryptWithServerKey(pubPem, {
        identifier: 'admin@floralblossom.pk',
        password: 'Admin@Floral2026!'
      })
    }
  });
  assert.equal(admLogin.status, 200);
  const admCookie = admLogin.setCookie.split(';')[0];
  assert.ok(admCookie.startsWith('fb_admin_session='));

  const newCat = await invokeRoute('/api/admin/categories', {
    method: 'POST',
    cookie: admCookie,
    body: { name: `Succulent Terrariums ${Date.now()}`, icon: '🌵', description: 'Desert botanicals' }
  });
  assert.equal(newCat.status, 201);

  const newProd = await invokeRoute('/api/admin/products', {
    method: 'POST',
    cookie: admCookie,
    body: {
      category_id: newCat.json.id,
      name: 'Glass Moss Terrarium',
      price: 2900,
      stock: 10,
      occasion: 'Housewarming',
      description: 'Handcrafted succulent bowl'
    }
  });
  assert.equal(newProd.status, 201);

  const delProd = await invokeRoute(`/api/admin/products/${newProd.json.id}`, {
    method: 'DELETE',
    cookie: admCookie
  });
  assert.equal(delProd.status, 200);

  const delCat = await invokeRoute(`/api/admin/categories/${newCat.json.id}`, {
    method: 'DELETE',
    cookie: admCookie
  });
  assert.equal(delCat.status, 200);

  const decUser = await invokeRoute('/api/admin/users/2/decrypt', {
    method: 'POST',
    cookie: admCookie
  });
  assert.equal(decUser.status, 200);
  assert.equal(decUser.json.password, 'Ayesha@Flower26!');

  console.log('ALL VERIFICATION CHECKS PASSED (100%)');
}

runTests().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
