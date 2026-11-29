const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { CERTS_DIR, DATA_DIR } = require('./config');

// Minimal ASN.1 DER builder to generate a genuine self-signed X.509 v3 certificate in pure Node.js
function derLength(len) {
  if (len < 128) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derSequence(...items) {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items) {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(bufOrNum) {
  let buf = typeof bufOrNum === 'number'
    ? Buffer.from(bufOrNum.toString(16).padStart(2, '0'), 'hex')
    : Buffer.from(bufOrNum);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const stack = [val & 0x7f];
    while (val >= 128) {
      val >>= 7;
      stack.unshift((val & 0x7f) | 0x80);
    }
    out.push(...stack);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derPrintable(str) {
  return derTag(0x13, Buffer.from(str, 'ascii'));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = String(date.getUTCFullYear()).slice(-2);
  const str = `${yy}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(str, 'ascii'));
}

function derName(entries) {
  return derSequence(
    ...entries.map(([oid, val, isUtf8]) =>
      derSet(derSequence(derOid(oid), isUtf8 ? derUtf8(val) : derPrintable(val)))
    )
  );
}

function toPem(derBuf, label) {
  const b64 = derBuf.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function generateSelfSignedX509(privateKeyPem, publicKeyDer) {
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f; // positive integer

  const sha256WithRsaAlg = derSequence(derOid('1.2.840.113549.1.1.11'), derTag(0x05, Buffer.alloc(0)));
  const subjectName = derName([
    ['2.5.4.6', 'PK', false],
    ['2.5.4.8', 'Punjab', true],
    ['2.5.4.7', 'Sargodha', true],
    ['2.5.4.10', 'Floral Blossom Boutique (UOS)', true],
    ['2.5.4.3', 'localhost', true]
  ]);

  const now = new Date();
  const notBefore = new Date(now.getTime() - 60 * 1000);
  const notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

  // SubjectAltName extension (DNS: localhost, IP: 127.0.0.1)
  const sanValue = derSequence(
    derTag(0x82, Buffer.from('localhost', 'ascii')),
    derTag(0x87, Buffer.from([127, 0, 0, 1]))
  );
  const extensions = derTag(
    0xa3,
    derSequence(
      derSequence(
        derOid('2.5.29.17'),
        derTag(0x04, sanValue)
      ),
      derSequence(
        derOid('2.5.29.19'),
        derTag(0x01, Buffer.from([0xff])),
        derTag(0x04, derSequence())
      )
    )
  );

  const tbsCertificate = derSequence(
    derTag(0xa0, derInteger(2)), // v3
    derInteger(serial),
    sha256WithRsaAlg,
    subjectName, // Issuer
    derSequence(derUtcTime(notBefore), derUtcTime(notAfter)),
    subjectName, // Subject
    publicKeyDer, // Already a SubjectPublicKeyInfo DER SEQUENCE
    extensions
  );

  const signature = crypto.sign('sha256', tbsCertificate, privateKeyPem);
  const certDer = derSequence(tbsCertificate, sha256WithRsaAlg, derBitString(signature));
  return toPem(certDer, 'CERTIFICATE');
}

function ensureCryptoArtifacts() {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
  fs.mkdirSync(DATA_DIR, { recursive: true });

  // 1. Master AES-256 & HMAC Secret Key
  const masterKeyPath = path.join(DATA_DIR, '.master_key');
  let masterKeyHex;
  if (fs.existsSync(masterKeyPath)) {
    masterKeyHex = fs.readFileSync(masterKeyPath, 'utf8').trim();
  } else {
    masterKeyHex = crypto.randomBytes(64).toString('hex'); // 32B AES key + 32B HMAC key
    fs.writeFileSync(masterKeyPath, masterKeyHex, { mode: 0o600 });
  }
  const aesKey = Buffer.from(masterKeyHex.slice(0, 64), 'hex');
  const hmacKey = Buffer.from(masterKeyHex.slice(64, 128), 'hex');

  // 2. RSA-2048 Keypair for Auth Transport Encryption & Digital Signatures
  const rsaPrivPath = path.join(CERTS_DIR, 'rsa_auth_private.pem');
  const rsaPubPath = path.join(CERTS_DIR, 'rsa_auth_public.pem');
  let rsaPrivateKey;
  let rsaPublicKey;
  if (fs.existsSync(rsaPrivPath) && fs.existsSync(rsaPubPath)) {
    rsaPrivateKey = fs.readFileSync(rsaPrivPath, 'utf8');
    rsaPublicKey = fs.readFileSync(rsaPubPath, 'utf8');
  } else {
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    rsaPrivateKey = pair.privateKey;
    rsaPublicKey = pair.publicKey;
    fs.writeFileSync(rsaPrivPath, rsaPrivateKey, { mode: 0o600 });
    fs.writeFileSync(rsaPubPath, rsaPublicKey);
  }

  // 3. Self-signed X.509 Certificate for HTTPS/TLS
  const tlsKeyPath = path.join(CERTS_DIR, 'server.key');
  const tlsCertPath = path.join(CERTS_DIR, 'server.crt');
  let tlsKey;
  let tlsCert;
  if (fs.existsSync(tlsKeyPath) && fs.existsSync(tlsCertPath)) {
    tlsKey = fs.readFileSync(tlsKeyPath, 'utf8');
    tlsCert = fs.readFileSync(tlsCertPath, 'utf8');
  } else {
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    tlsKey = pair.privateKey;
    tlsCert = generateSelfSignedX509(tlsKey, pair.publicKey);
    fs.writeFileSync(tlsKeyPath, tlsKey, { mode: 0o600 });
    fs.writeFileSync(tlsCertPath, tlsCert);
  }

  const x509 = new crypto.X509Certificate(tlsCert);

  return {
    aesKey,
    hmacKey,
    rsaPrivateKey,
    rsaPublicKey,
    tlsKey,
    tlsCert,
    certInfo: {
      subject: x509.subject,
      issuer: x509.issuer,
      serialNumber: x509.serialNumber,
      validFrom: x509.validFrom,
      validTo: x509.validTo,
      fingerprint256: x509.fingerprint256
    }
  };
}

module.exports = { ensureCryptoArtifacts };
