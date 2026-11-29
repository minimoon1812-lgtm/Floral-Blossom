// Hybrid RSA-2048 OAEP + AES-256-GCM Credential Encryption over Web Crypto API
window.FloralCrypto = (() => {
  let cachedConfig = null;

  async function getSecurityConfig() {
    if (cachedConfig) return cachedConfig;
    const res = await fetch('/api/security/public-key');
    if (!res.ok) throw new Error('Unable to load server security keys');
    cachedConfig = await res.json();
    return cachedConfig;
  }

  function pemToArrayBuffer(pem) {
    const b64 = pem
      .replace(/-----BEGIN PUBLIC KEY-----/, '')
      .replace(/-----END PUBLIC KEY-----/, '')
      .replace(/\s+/g, '');
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  async function encryptEnvelope(payloadObject) {
    const cfg = await getSecurityConfig();
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Web Crypto API is required for encrypted login/signup.');
    }

    const rsaPubKey = await window.crypto.subtle.importKey(
      'spki',
      pemToArrayBuffer(cfg.rsaPublicKeyPem),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt']
    );

    const rawAesKey = window.crypto.getRandomValues(new Uint8Array(32));
    const aesKey = await window.crypto.subtle.importKey(
      'raw',
      rawAesKey,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );

    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(JSON.stringify(payloadObject));
    const ciphertextBuf = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encoded
    );

    const encryptedKeyBuf = await window.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      rsaPubKey,
      rawAesKey
    );

    return {
      encryptedKey: bufToBase64(encryptedKeyBuf),
      iv: bufToBase64(iv),
      ciphertext: bufToBase64(ciphertextBuf)
    };
  }

  return { getSecurityConfig, encryptEnvelope };
})();
