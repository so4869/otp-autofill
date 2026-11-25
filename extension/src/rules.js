// 사이트 규칙: URL 패턴 해석과 규칙 값 검증.
//
// 패턴은 `https://호스트/경로` 꼴이고 `*` 는 아무 문자열이다.
//   https://github.com/sessions/two-factor*
//   https://*.okta.com/*
// 호스트의 `*` 는 맨 앞 `*.` (또는 호스트 전체 `*`) 로만 쓸 수 있다.
// 호스트 와일드카드가 `/` 를 넘지 못하게 해서 https://evil.com/x.okta.com/ 같은 주소가 걸리지 않게 한다.

export const MIN_REPEAT_MS = 100;
const MAX_REPEAT_MS = 3_600_000;
const DEFAULT_REPEAT_MS = 1000;

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);

export function parsePattern(pattern) {
  const text = String(pattern ?? '').trim();
  const match = /^(https?):\/\/([^/?#]+)([/?].*)?$/i.exec(text);
  if (!match) throw new Error('URL 패턴은 https:// 로 시작해야 합니다');
  const scheme = match[1].toLowerCase();
  const host = match[2].toLowerCase();
  const path = match[3] ?? '/*';
  const hostMatch = /^(\*|(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?)(:\d+)?$/.exec(host);
  if (!hostMatch) throw new Error('호스트의 * 는 맨 앞 "*." 로만 쓸 수 있습니다');
  const port = hostMatch[4] ?? '';
  const name = host.slice(0, host.length - port.length);
  if (scheme === 'http' && !LOCAL_HOSTS.has(name)) throw new Error('http:// 는 localhost 에서만 쓸 수 있습니다');

  let hostRegex;
  if (name === '*') hostRegex = '[^/]+';
  else if (name.startsWith('*.')) hostRegex = `([^/]+\\.)?${escapeRegex(name.slice(2))}`;
  else hostRegex = escapeRegex(name);
  const pathRegex = (path.startsWith('/') ? path : `/${path}`).split('*').map(escapeRegex).join('.*');

  return {
    normalized: `${scheme}://${host}${path}`,
    // 페이지 스크립트를 등록할 때 쓰는 Chrome match pattern (포트는 넣지 않는다).
    origin: `${scheme}://${name}/*`,
    regex: new RegExp(`^${scheme}://${hostRegex}${escapeRegex(port)}${pathRegex}$`),
  };
}

// 주소의 # 뒤와 사용자 정보는 빼고 비교한다.
export function matchesUrl(pattern, url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  try {
    return parsePattern(pattern).regex.test(`${u.protocol}//${u.host}${u.pathname}${u.search}`);
  } catch {
    return false;
  }
}

// 예전 형식(mode: 'display' | 'advanced')으로 저장된 규칙을 지금 형식으로 읽는다.
export function upgradeRule(rule) {
  const { mode, ...rest } = rule;
  return {
    ...rest,
    autoRun: rule.autoRun ?? mode === 'advanced',
    repeat: !!rule.repeat,
    repeatMs: Number.isFinite(rule.repeatMs) ? rule.repeatMs : DEFAULT_REPEAT_MS,
    condition: rule.condition ?? '',
    alias: rule.alias ?? '',
  };
}

// 규칙이 걸리면 코드는 항상 화면에 표시한다. alias 가 있으면 계정 이름 대신 그것을 표시한다.
// autoRun 이면 거기에 더해 사용자 JS를 실행하고,
// repeat 이면 repeatMs 간격으로 (매번 그 시점의 코드로) 계속 실행한다.
export function normalizeRule(raw) {
  const { normalized } = parsePattern(raw.pattern);
  const autoRun = !!(raw.autoRun ?? raw.mode === 'advanced');
  const code = String(raw.code ?? '');
  if (code.length > 100_000) throw new Error('JS가 너무 깁니다');
  if (autoRun && !code.trim()) throw new Error('스크립트 자동 실행을 켜려면 JS를 입력해야 합니다');
  if (!raw.entryId) throw new Error('계정을 선택하세요');
  const condition = String(raw.condition ?? '').trim();
  if (condition.length > 20_000) throw new Error('판정 조건 JS가 너무 깁니다');

  const repeat = !!raw.repeat;
  let repeatMs = Math.floor(Number(raw.repeatMs));
  const validMs = Number.isFinite(repeatMs) && repeatMs >= MIN_REPEAT_MS && repeatMs <= MAX_REPEAT_MS;
  if (repeat && !validMs) throw new Error(`반복 간격은 ${MIN_REPEAT_MS}ms 이상이어야 합니다`);
  if (!validMs) repeatMs = DEFAULT_REPEAT_MS;

  return {
    alias: String(raw.alias ?? '').trim().slice(0, 100),
    pattern: normalized,
    entryId: String(raw.entryId),
    selector: String(raw.selector ?? '').trim().slice(0, 500),
    condition,
    autoRun,
    code,
    repeat,
    repeatMs,
    enabled: raw.enabled !== false,
  };
}

// 판정 조건 JS를 실행 가능한 코드로 감싼다. 쓰는 방식은 세 가지를 받는다.
//   1) `return` 이 있으면 함수 본문으로 본다 (여러 줄, await 가능).
//        const m = document.cookie.match(/aws-account-alias=([^;]*)/);
//        return !!m && m[1] === '123456789012';
//   2) 식 하나면 그 값을 쓴다.
//        document.body.innerText.indexOf('sss@aaa.com') > -1
//   3) `return` 없이 여러 문장이면 마지막 문장의 값을 쓴다.
//        const text = document.body.innerText;
//        text.includes('sss@aaa.com')
// 돌려주는 값: { code, raw }. raw 가 false 면 실행 결과가 { met: true/false } 이고,
// raw 가 true 면 실행 결과가 마지막 문장의 값 그대로라 받는 쪽에서 참/거짓으로 바꿔야 한다.
// 어느 경우든 오류가 나면 실행 결과는 { __otpError: '...' } 다.
export function wrapCondition(condition) {
  const text = String(condition).trim();
  const onError = ["console.error('[OTP 자동입력] 판정 조건 오류', e);"];
  const asFunctionBody = (body) => ({
    raw: false,
    code: [
      '(async () => {',
      'try {',
      'const result = await (async () => {',
      body,
      '})();',
      'return { met: !!result };',
      '} catch (e) {',
      ...onError,
      'return { __otpError: String(e) };',
      '}',
      '})()',
    ].join('\n'),
  });
  if (/\breturn\b/.test(text)) return asFunctionBody(text);
  const single = text.replace(/;+$/, '');
  if (!/[;\n]/.test(single)) return asFunctionBody(`return (\n${single}\n);`);
  // 여러 문장: 블록의 마지막 문장 값이 곧 스크립트의 실행 결과가 된다.
  return {
    raw: true,
    code: ['try {', text, '} catch (e) {', ...onError, '({ __otpError: String(e) });', '}'].join('\n'),
  };
}

// 사용자 JS 앞에 OTP 상수를 넣어 실행 가능한 코드로 감싼다.
export function wrapUserCode(otp, code) {
  return [
    '(async () => {',
    'try {',
    `const OTP = ${JSON.stringify(String(otp))};`,
    code,
    '} catch (e) {',
    "console.error('[OTP 자동입력] 스크립트 오류', e);",
    'return { __otpError: String(e) };',
    '}',
    '})()',
  ].join('\n');
}
