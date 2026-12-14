import test from 'node:test';
import assert from 'node:assert/strict';

import {
  base32Decode,
  base32Encode,
  totp,
  parseOtpauthUri,
  parseMigrationUri,
  parseOtpText,
} from '../extension/src/totp.js';
import {
  deriveKeyBytes,
  encryptJson,
  decryptJson,
  randomBytes,
  sealWithPassphrase,
  openWithPassphrase,
} from '../extension/src/vault.js';
import { pack, unpack, staleKeys, CHUNK_CHARS } from '../extension/src/syncpack.js';
import {
  parsePattern,
  matchesUrl,
  normalizeRule,
  upgradeRule,
  wrapCondition,
  wrapUserCode,
} from '../extension/src/rules.js';

const ascii = (text) => new TextEncoder().encode(text);

test('base32 는 왕복해도 같다', () => {
  const bytes = ascii('12345678901234567890');
  assert.equal(base32Encode(bytes), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.deepEqual([...base32Decode('gezd gnbv-GY3TQOJQGEZDGNBVGY3TQOJQ==')], [...bytes]);
  assert.throws(() => base32Decode('abc1'), /쓸 수 없는 문자/);
});

test('TOTP 가 RFC 6238 시험값과 일치한다', async () => {
  const sha1 = { secret: base32Encode(ascii('12345678901234567890')), algorithm: 'SHA1', digits: 8, period: 30 };
  const sha256 = { secret: base32Encode(ascii('12345678901234567890123456789012')), algorithm: 'SHA256', digits: 8 };
  const sha512 = {
    secret: base32Encode(ascii('1234567890123456789012345678901234567890123456789012345678901234')),
    algorithm: 'SHA512',
    digits: 8,
  };
  assert.equal((await totp(sha1, 59_000)).code, '94287082');
  assert.equal((await totp(sha1, 1111111109_000)).code, '07081804');
  assert.equal((await totp(sha1, 20000000000_000)).code, '65353130');
  assert.equal((await totp(sha256, 59_000)).code, '46119246');
  assert.equal((await totp(sha512, 59_000)).code, '90693936');
  // 6자리는 8자리 값의 뒤 6자리와 같다.
  assert.equal((await totp({ ...sha1, digits: 6 }, 59_000)).code, '287082');
  assert.equal((await totp(sha1, 59_000)).remaining, 1);
  assert.equal((await totp(sha1, 60_000)).remaining, 30);
});

test('otpauth:// 주소를 읽는다', () => {
  const entry = parseOtpauthUri(
    'otpauth://totp/GitHub:me%40example.com?secret=jbsw%20y3dp-ehpk3pxp&issuer=GitHub&digits=6&period=30',
  );
  assert.deepEqual(entry, {
    issuer: 'GitHub',
    account: 'me@example.com',
    secret: 'JBSWY3DPEHPK3PXP',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  });
  assert.equal(parseOtpauthUri('otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP').issuer, 'Acme');
  assert.throws(() => parseOtpauthUri('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1'), /TOTP/);
  assert.throws(() => parseOtpauthUri('https://example.com'), /otpauth/);
  assert.throws(() => parseOtpauthUri('otpauth://totp/x?secret='), /비어/);
});

test('Google OTP 내보내기 QR 을 읽는다 (공개 예시값)', () => {
  const { entries, skipped, batchSize } = parseMigrationUri(
    'otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC',
  );
  assert.equal(skipped, 0);
  assert.equal(batchSize, 1);
  assert.deepEqual(entries, [
    {
      issuer: 'Example',
      account: 'alice@google.com',
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
  ]);
});

test('여러 계정이 든 내보내기 QR, HOTP 는 건너뛴다', () => {
  const varint = (n) => {
    const out = [];
    while (n > 127) {
      out.push((n & 127) | 128);
      n = Math.floor(n / 128);
    }
    out.push(n);
    return out;
  };
  const bytesField = (field, bytes) => [...varint((field << 3) | 2), ...varint(bytes.length), ...bytes];
  const intField = (field, value) => [...varint(field << 3), ...varint(value)];
  const account = ({ secret, name, issuer, algorithm, digits, type }) =>
    bytesField(1, [
      ...bytesField(1, [...ascii(secret)]),
      ...bytesField(2, [...ascii(name)]),
      ...bytesField(3, [...ascii(issuer)]),
      ...intField(4, algorithm),
      ...intField(5, digits),
      ...intField(6, type),
    ]);
  const payload = [
    ...account({ secret: '12345678901234567890', name: 'me@corp.kr', issuer: '회사 VPN', algorithm: 1, digits: 1, type: 2 }),
    ...account({ secret: 'abcdefghij', name: 'AWS:root', issuer: '', algorithm: 2, digits: 2, type: 2 }),
    ...account({ secret: 'counter-based', name: 'old', issuer: 'Old', algorithm: 1, digits: 1, type: 1 }),
    ...intField(2, 1),
    ...intField(3, 2),
    ...intField(4, 1),
  ];
  const data = encodeURIComponent(Buffer.from(payload).toString('base64'));
  const parsed = parseOtpText(`otpauth-migration://offline?data=${data}`);
  assert.equal(parsed.skipped, 1);
  assert.equal(parsed.batchSize, 2);
  assert.equal(parsed.batchIndex, 1);
  assert.deepEqual(parsed.entries, [
    {
      issuer: '회사 VPN',
      account: 'me@corp.kr',
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
    { issuer: 'AWS', account: 'root', secret: base32Encode(ascii('abcdefghij')), algorithm: 'SHA256', digits: 8, period: 30 },
  ]);
  assert.throws(() => parseOtpText('https://example.com/qr'), /OTP QR/);
});

test('금고 암호화: 맞는 키로만 열린다', async () => {
  const salt = randomBytes(16);
  const key = await deriveKeyBytes('correct horse', salt, 1000);
  const box = await encryptJson(key, { entries: [{ secret: 'JBSWY3DPEHPK3PXP' }] });
  assert.ok(!JSON.stringify(box).includes('JBSWY3DPEHPK3PXP'));
  assert.deepEqual(await decryptJson(key, box), { entries: [{ secret: 'JBSWY3DPEHPK3PXP' }] });
  const wrong = await deriveKeyBytes('wrong horse', salt, 1000);
  await assert.rejects(decryptJson(wrong, box));
  // 같은 내용을 다시 암호화하면 결과가 달라야 한다 (IV 재사용 없음).
  assert.notEqual((await encryptJson(key, { a: 1 })).ct, (await encryptJson(key, { a: 1 })).ct);
});

test('백업 파일: passphrase 로 잠그고 연다', async () => {
  const data = { entries: [{ id: 'a', secret: 'JBSWY3DPEHPK3PXP' }], rules: [{ pattern: 'https://a.com/*' }] };
  const file = await sealWithPassphrase('backup-pass-1', data, 1000);
  assert.equal(file.format, 'otp-autofill-backup');
  assert.ok(!JSON.stringify(file).includes('JBSWY3DPEHPK3PXP'));
  assert.deepEqual(await openWithPassphrase('backup-pass-1', JSON.parse(JSON.stringify(file))), data);
  await assert.rejects(openWithPassphrase('backup-pass-2', file), /암호가 틀렸거나/);
  await assert.rejects(openWithPassphrase('backup-pass-1', { ...file, ct: file.ct.replace(/^./, 'A') }), /암호가 틀렸거나/);
  await assert.rejects(openWithPassphrase('x', { hello: 'world' }), /백업 파일이 아닙니다/);
});

test('URL 패턴', () => {
  const yes = (pattern, url) => assert.equal(matchesUrl(pattern, url), true, `${pattern} ⊃ ${url}`);
  const no = (pattern, url) => assert.equal(matchesUrl(pattern, url), false, `${pattern} ⊅ ${url}`);

  yes('https://github.com/sessions/two-factor*', 'https://github.com/sessions/two-factor');
  yes('https://github.com/sessions/two-factor*', 'https://github.com/sessions/two-factor/app?x=1#frag');
  no('https://github.com/sessions/two-factor*', 'https://github.com/login');
  no('https://github.com/sessions/two-factor', 'https://github.com/sessions/two-factor/app');
  yes('https://github.com', 'https://github.com/anything');
  yes('https://example.com/*/mfa', 'https://example.com/tenant-1/mfa');
  yes('https://example.com/login?step=otp*', 'https://example.com/login?step=otp&x=1');

  yes('https://*.okta.com/*', 'https://acme.okta.com/login');
  yes('https://*.okta.com/*', 'https://okta.com/login');
  // 호스트 와일드카드는 다른 사이트의 경로로 속일 수 없어야 한다.
  no('https://*.okta.com/*', 'https://evil.com/x.okta.com/login');
  no('https://*.okta.com/*', 'https://notokta.com/login');
  no('https://github.com/*', 'https://github.com.evil.com/login');
  no('https://github.com/*', 'https://evil.com/?https://github.com/');
  no('https://github.com/*', 'http://github.com/');
  no('https://github.com/*', 'https://user@evil.com/github.com/');

  yes('http://localhost:3000/*', 'http://localhost:3000/login');
  no('http://localhost:3000/*', 'http://localhost:4000/login');

  assert.equal(parsePattern('https://*.okta.com/app/*').origin, 'https://*.okta.com/*');
  assert.equal(parsePattern('http://localhost:3000/x').origin, 'http://localhost/*');
  assert.equal(parsePattern(' HTTPS://GitHub.com ').normalized, 'https://github.com/*');
  assert.throws(() => parsePattern('github.com/login'), /https/);
  assert.throws(() => parsePattern('http://example.com/'), /localhost/);
  assert.throws(() => parsePattern('https://git*hub.com/'), /호스트/);
  assert.throws(() => parsePattern('https://*.*.com/'), /호스트/);
});

test('규칙 검증과 사용자 JS 감싸기', async () => {
  assert.deepEqual(normalizeRule({ pattern: 'https://a.com', entryId: 'e1' }), {
    alias: '',
    pattern: 'https://a.com/*',
    entryId: 'e1',
    selector: '',
    condition: '',
    autoRun: false,
    code: '',
    repeat: false,
    repeatMs: 1000,
    enabled: true,
  });
  const base = { pattern: 'https://a.com', entryId: 'e1' };
  assert.equal(normalizeRule({ ...base, condition: '  1 > 0  ' }).condition, '1 > 0');
  assert.equal(normalizeRule({ ...base, alias: '  회사 AWS  ' }).alias, '회사 AWS');
  assert.throws(() => normalizeRule({ ...base, autoRun: true, code: '  ' }), /JS/);
  assert.throws(() => normalizeRule({ pattern: 'https://a.com' }), /계정/);

  // 반복 실행: 켰으면 100ms 이상이어야 하고, 껐으면 간격 값은 따지지 않는다.
  const script = { ...base, autoRun: true, code: 'x' };
  assert.equal(normalizeRule({ ...script, repeat: true, repeatMs: '250' }).repeatMs, 250);
  assert.equal(normalizeRule({ ...script, repeat: true, repeatMs: 100 }).repeat, true);
  assert.throws(() => normalizeRule({ ...script, repeat: true, repeatMs: 99 }), /100ms/);
  assert.throws(() => normalizeRule({ ...script, repeat: true, repeatMs: '' }), /100ms/);
  assert.throws(() => normalizeRule({ ...script, repeat: true, repeatMs: 'abc' }), /100ms/);
  assert.deepEqual(
    [normalizeRule({ ...script, repeat: false, repeatMs: 5 }).repeat, normalizeRule({ ...script, repeatMs: 5 }).repeatMs],
    [false, 1000],
  );

  // 예전 형식(mode)으로 저장된 규칙과 백업도 읽힌다.
  assert.equal(normalizeRule({ ...base, mode: 'advanced', code: 'x' }).autoRun, true);
  assert.equal(normalizeRule({ ...base, mode: 'display' }).autoRun, false);
  assert.deepEqual(upgradeRule({ id: 'r1', pattern: 'https://a.com/*', entryId: 'e1', mode: 'advanced', code: 'x', enabled: true }), {
    id: 'r1',
    pattern: 'https://a.com/*',
    entryId: 'e1',
    code: 'x',
    enabled: true,
    autoRun: true,
    repeat: false,
    repeatMs: 1000,
    condition: '',
    alias: '',
  });
  const current = { id: 'r2', ...normalizeRule({ ...script, repeat: true, repeatMs: 300 }) };
  assert.deepEqual(upgradeRule(current), current);

  // 감싼 코드를 그대로 실행해서 OTP 상수가 보이는지, 오류가 잡히는지 본다.
  const run = (otp, code) => (0, eval)(wrapUserCode(otp, code));
  globalThis.__seen = null;
  await run('012345', 'globalThis.__seen = OTP; // 끝에 주석이 있어도 된다');
  assert.equal(globalThis.__seen, '012345');
  await run('654321', 'await null; globalThis.__seen = typeof OTP + OTP;');
  assert.equal(globalThis.__seen, 'string654321');
  const originalError = console.error;
  console.error = () => {};
  try {
    assert.match((await run('1', 'null.value = OTP;')).__otpError, /TypeError/);
  } finally {
    console.error = originalError;
  }
});

test('판정 조건 JS 감싸기', async () => {
  // 백그라운드가 하는 것과 같은 방식으로 결과를 참/거짓으로 읽는다.
  const check = async (source) => {
    const { code, raw } = wrapCondition(source);
    const result = await (0, eval)(code);
    if (result?.__otpError) return { error: result.__otpError };
    return raw ? !!result : result.met === true;
  };
  globalThis.__page = 'sss@aaa.com 에 대한 OTP를 입력하세요';

  // 식 하나 (끝에 ; 나 주석이 붙어도 된다)
  assert.equal(await check("__page.indexOf('sss@aaa.com') > -1"), true);
  assert.equal(await check("__page.indexOf('other@bbb.com') > -1;"), false);
  assert.equal(await check("__page.includes('sss') // 계정 확인"), true);
  assert.equal(await check('__page.match(/aaa\\.com/)'), true);
  assert.equal(await check('undefined'), false);
  assert.equal(wrapCondition('1 > 0').raw, false);

  // 여러 줄 + return (await 도 가능)
  assert.equal(await check("const who = await Promise.resolve(__page);\nreturn who.includes('sss@aaa.com');"), true);
  assert.equal(await check("if (__page.includes('nobody')) return true;\nreturn false;"), false);
  assert.equal(await check("// 주석으로 시작해도 된다\nconst m = __page.match(/(\\S+@\\S+)/);\nreturn !!m && m[1] === 'sss@aaa.com';"), true);

  // 여러 줄인데 return 이 없으면 마지막 문장의 값
  assert.equal(wrapCondition('const a = 1;\na > 0').raw, true);
  assert.equal(await check("const text = __page;\ntext.includes('sss@aaa.com')"), true);
  assert.equal(await check("const text = __page;\ntext.includes('other@bbb.com');"), false);
  assert.equal(await check("const m = __page.match(/nobody/);\nm"), false);
  assert.equal(await check("const m = __page.match(/sss/);\nm"), true);
  assert.equal(await check("let ok = false;\nif (__page.length > 5) ok = true;\nok"), true);
  // 같은 이름의 const 를 써도 다음 실행과 부딪히지 않는다
  assert.equal(await check("const text = __page;\ntext.length > 0"), true);

  const originalError = console.error;
  console.error = () => {};
  try {
    assert.match((await check('nothing.here.at.all')).error, /ReferenceError/);
    assert.match((await check("return nothing.here;")).error, /ReferenceError/);
    assert.match((await check("const a = 1;\nnothing.here")).error, /ReferenceError/);
  } finally {
    console.error = originalError;
  }
});

test('동기화 데이터 나누기와 합치기', async () => {
  // 조각 여러 개가 필요한 크기 (따옴표·한글이 섞여도 그대로 돌아와야 한다)
  const payload = { v: 1, rev: 'rev-1', vault: { ct: 'A'.repeat(CHUNK_CHARS * 2 + 123) }, note: '따옴표 " 와 한글' };
  const items = await pack(payload);
  assert.equal(items.meta.chunks, 3);
  assert.equal(items.meta.rev, 'rev-1');
  assert.deepEqual(Object.keys(items).sort(), ['c0', 'c1', 'c2', 'meta']);
  // 항목 하나는 Chrome 제한(8192)보다 작아야 한다: 키 길이 + JSON 글자열 길이
  for (const [key, value] of Object.entries(items)) assert.ok(key.length + JSON.stringify(value).length < 8192, key);
  assert.deepEqual(await unpack(JSON.parse(JSON.stringify(items))), payload);

  assert.equal(await unpack({}), null);
  assert.equal(await unpack(undefined), null);
  // 조각이 아직 덜 왔거나, 예전 조각과 새 meta 가 섞인 상태
  const { c1, ...missing } = items;
  assert.deepEqual(await unpack(missing), { incomplete: true });
  assert.deepEqual(await unpack({ ...items, c1: 'B'.repeat(CHUNK_CHARS) }), { incomplete: true });
  await assert.rejects(unpack({ meta: { v: 2, chunks: 1 } }), /형식/);
  await assert.rejects(pack({ rev: 'x', big: 'A'.repeat(100_000) }), /용량/);

  // 내용이 줄어 조각 수가 줄면 뒤에 남은 예전 조각을 지워야 한다
  const small = await pack({ v: 1, rev: 'rev-2', vault: { ct: 'short' } });
  assert.equal(small.meta.chunks, 1);
  assert.deepEqual(staleKeys(items, small.meta.chunks).sort(), ['c1', 'c2']);
  assert.deepEqual(staleKeys({ meta: {}, c0: '', other: 1 }, 1), []);
});
