// 암호화: 비밀번호 → PBKDF2-SHA256 → AES-256-GCM.
// 금고(마스터 비밀번호)와 백업 파일(passphrase)이 같은 방식을 쓴다.

export const PBKDF2_ITERATIONS = 600000;
export const BACKUP_FORMAT = 'otp-autofill-backup';

export function toB64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromB64(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

export function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

export async function deriveKeyBytes(password, salt, iterations = PBKDF2_ITERATIONS) {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, 256);
  return new Uint8Array(bits);
}

function aesKey(keyBytes) {
  return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function encryptJson(keyBytes, value) {
  const iv = randomBytes(12);
  const plain = new TextEncoder().encode(JSON.stringify(value));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(keyBytes), plain);
  return { iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
}

// 키가 틀리거나 데이터가 바뀌었으면 던진다.
export async function decryptJson(keyBytes, box) {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(box.iv) },
    await aesKey(keyBytes),
    fromB64(box.ct),
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

export async function sealWithPassphrase(passphrase, value, iterations = PBKDF2_ITERATIONS) {
  const salt = randomBytes(16);
  const key = await deriveKeyBytes(passphrase, salt, iterations);
  return {
    format: BACKUP_FORMAT,
    version: 1,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations, salt: toB64(salt) },
    ...(await encryptJson(key, value)),
  };
}

export async function openWithPassphrase(passphrase, file) {
  const iterations = file?.kdf?.iterations;
  if (
    file?.format !== BACKUP_FORMAT ||
    file.version !== 1 ||
    !Number.isInteger(iterations) ||
    iterations < 1 ||
    iterations > 10_000_000 ||
    typeof file.kdf.salt !== 'string' ||
    typeof file.iv !== 'string' ||
    typeof file.ct !== 'string'
  ) {
    throw new Error('이 확장의 백업 파일이 아닙니다');
  }
  let key;
  try {
    key = await deriveKeyBytes(passphrase, fromB64(file.kdf.salt), iterations);
    return await decryptJson(key, file);
  } catch {
    throw new Error('암호가 틀렸거나 파일이 손상되었습니다');
  }
}
