// ===== SECTION 1: Converting between bytes and text =====
// Encryption works with bytes (numbers 0-255). Links and databases need text.
// "Hex" writes each byte as two characters, for example 255 becomes "ff".

function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex = hex + bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

// ===== SECTION 2: Random bytes =====
function makeRandomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

// ===== SECTION 3: Build the AES key =====
async function makeKey(secretHex, password, saltHex) {
  // Without a password, the secret from the link is the key
  if (saltHex === null) {
    return await crypto.subtle.importKey(
      'raw', hexToBytes(secretHex), 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  // With a password, PBKDF2 mixes the link secret and the password
  const combined = new TextEncoder().encode(secretHex + password);
  const material = await crypto.subtle.importKey(
    'raw', combined, 'PBKDF2', false, ['deriveKey']);

  return await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: hexToBytes(saltHex),
      iterations: 600000,   // repeated many times, to slow down guessing
      hash: 'SHA-256'
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// ===== SECTION 4: Encrypt =====
async function encryptText(text, password) {
  const secretHex = bytesToHex(makeRandomBytes(32));
  const iv = makeRandomBytes(12);

  let saltHex = null;
  if (password !== '') {
    saltHex = bytesToHex(makeRandomBytes(16));
  }

  const key = await makeKey(secretHex, password, saltHex);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv }, key, new TextEncoder().encode(text));

  return {
    secret: secretHex,
    ciphertext: bytesToHex(new Uint8Array(encrypted)),
    iv: bytesToHex(iv),
    salt: saltHex
  };
}

// ===== SECTION 5: Decrypt =====
// This fails with an error if the key or password is wrong
async function decryptText(paste, secretHex, password) {
  const key = await makeKey(secretHex, password, paste.salt);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(paste.iv) }, key, hexToBytes(paste.ciphertext));
  return new TextDecoder().decode(decrypted);
}
