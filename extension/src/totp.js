// TOTP (RFC 6238) 계산과 otpauth:// · Google OTP 내보내기 QR 해석.
// 브라우저와 Node 양쪽에서 그대로 돈다 (WebCrypto, atob 만 사용).

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  const out = new Uint8Array(Math.floor((clean.length * 5) / 8));
  let bits = 0;
  let value = 0;
  let index = 0;
  for (const ch of clean) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new Error(`시크릿 키에 쓸 수 없는 문자가 있습니다: ${ch}`);
    value = ((value << 5) | v) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      out[index++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  return out;
}

export function base32Encode(bytes) {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = ((value << 8) | b) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

// 입력값을 저장 가능한 계정 형태로 정리하고, 잘못된 값이면 던진다.
export function normalizeEntry(raw) {
  const secret = String(raw.secret ?? '').toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (base32Decode(secret).length === 0) throw new Error('시크릿 키가 비어 있습니다');
  const algorithm = String(raw.algorithm || 'SHA1').toUpperCase().replace('-', '');
  if (!HASHES[algorithm]) throw new Error(`지원하지 않는 알고리즘입니다: ${algorithm}`);
  const digits = Number(raw.digits || 6);
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) throw new Error('자릿수는 6~8이어야 합니다');
  const period = Number(raw.period || 30);
  if (!Number.isInteger(period) || period < 1 || period > 600) throw new Error('주기가 올바르지 않습니다');
  return {
    issuer: String(raw.issuer ?? '').trim().slice(0, 100),
    account: String(raw.account ?? '').trim().slice(0, 200),
    secret,
    algorithm,
    digits,
    period,
  };
}

export async function totp(entry, now = Date.now()) {
  const period = entry.period || 30;
  const digits = entry.digits || 6;
  const seconds = Math.floor(now / 1000);
  const counter = Math.floor(seconds / period);
  const message = new DataView(new ArrayBuffer(8));
  message.setUint32(0, Math.floor(counter / 2 ** 32));
  message.setUint32(4, counter % 2 ** 32);
  const key = await crypto.subtle.importKey(
    'raw',
    base32Decode(entry.secret),
    { name: 'HMAC', hash: HASHES[entry.algorithm || 'SHA1'] },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) * 2 ** 24) + (mac[offset + 1] << 16) + (mac[offset + 2] << 8) + mac[offset + 3];
  return {
    code: String(binary % 10 ** digits).padStart(digits, '0'),
    remaining: period - (seconds % period),
    period,
  };
}

function splitLabel(label, issuer) {
  const i = label.indexOf(':');
  if (i < 0) return { issuer, account: label.trim() };
  return { issuer: issuer || label.slice(0, i).trim(), account: label.slice(i + 1).trim() };
}

export function parseOtpauthUri(uri) {
  let url;
  try {
    url = new URL(String(uri).trim());
  } catch {
    throw new Error('otpauth:// 주소가 아닙니다');
  }
  if (url.protocol !== 'otpauth:') throw new Error('otpauth:// 주소가 아닙니다');
  if (url.hostname.toLowerCase() !== 'totp') throw new Error('시간 기반(TOTP) 계정만 지원합니다');
  const label = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  const names = splitLabel(label, url.searchParams.get('issuer') || '');
  return normalizeEntry({
    ...names,
    secret: url.searchParams.get('secret') || '',
    algorithm: url.searchParams.get('algorithm') || 'SHA1',
    digits: url.searchParams.get('digits') || 6,
    period: url.searchParams.get('period') || 30,
  });
}

// --- Google OTP "계정 내보내기" QR (otpauth-migration://offline?data=...) ---

function readVarint(buf, pos) {
  let value = 0;
  let scale = 1;
  for (;;) {
    if (pos >= buf.length) throw new Error('QR 데이터가 잘렸습니다');
    const b = buf[pos++];
    value += (b & 0x7f) * scale;
    scale *= 128;
    if (!(b & 0x80)) return [value, pos];
  }
}

function readFields(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    let tag;
    [tag, pos] = readVarint(buf, pos);
    const field = Math.floor(tag / 8);
    const wire = tag % 8;
    if (wire === 0) {
      let value;
      [value, pos] = readVarint(buf, pos);
      out.push([field, value]);
    } else if (wire === 2) {
      let length;
      [length, pos] = readVarint(buf, pos);
      if (pos + length > buf.length) throw new Error('QR 데이터가 잘렸습니다');
      out.push([field, buf.subarray(pos, pos + length)]);
      pos += length;
    } else if (wire === 1) {
      pos += 8;
    } else if (wire === 5) {
      pos += 4;
    } else {
      throw new Error('알 수 없는 QR 형식입니다');
    }
  }
  return out;
}

export function parseMigrationUri(uri) {
  const match = /^otpauth-migration:\/\/offline\/?\?(?:[^#]*&)?data=([^&#]+)/.exec(String(uri).trim());
  if (!match) throw new Error('Google OTP 내보내기 QR이 아닙니다');
  let bytes;
  try {
    const b64 = decodeURIComponent(match[1]).replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
    bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch {
    throw new Error('QR 데이터를 읽을 수 없습니다');
  }
  const text = new TextDecoder();
  const entries = [];
  let skipped = 0;
  let batchSize = 1;
  let batchIndex = 0;
  for (const [field, value] of readFields(bytes)) {
    if (field === 3 && typeof value === 'number') batchSize = value;
    if (field === 4 && typeof value === 'number') batchIndex = value;
    if (field !== 1 || typeof value === 'number') continue;
    const p = {};
    for (const [f, v] of readFields(value)) p[f] = v;
    // 6: 종류 (1 = 카운터 기반 HOTP), 4: 알고리즘 (4 = MD5) — 둘 다 지원하지 않는다.
    if (!p[1] || p[6] === 1 || p[4] === 4) {
      skipped++;
      continue;
    }
    const names = splitLabel(p[2] ? text.decode(p[2]) : '', p[3] ? text.decode(p[3]) : '');
    entries.push(
      normalizeEntry({
        ...names,
        secret: base32Encode(p[1]),
        algorithm: { 2: 'SHA256', 3: 'SHA512' }[p[4]] || 'SHA1',
        digits: p[5] === 2 ? 8 : 6,
        period: 30,
      }),
    );
  }
  return { entries, skipped, batchIndex, batchSize };
}

// QR이나 붙여넣은 글자 한 줄을 계정 목록으로 바꾼다.
export function parseOtpText(text) {
  const value = String(text).trim();
  if (value.startsWith('otpauth-migration://')) return parseMigrationUri(value);
  if (value.startsWith('otpauth://')) return { entries: [parseOtpauthUri(value)], skipped: 0, batchIndex: 0, batchSize: 1 };
  throw new Error('OTP QR이 아닙니다');
}
