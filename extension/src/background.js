// 서비스 워커: 금고(암호화된 시크릿), 사이트 규칙, OTP 계산, 사용자 JS 실행을 모두 여기서 한다.
// 시크릿은 이 파일 밖으로 나가지 않는다. 페이지 쪽에는 그때그때 6자리 코드만 건넨다.
//
// 저장 위치
//   storage.local   vault    { v, salt, iterations, iv, ct }  ← { entries: [...] } 를 암호화한 것
//                   rules    [{ id, alias, pattern, entryId, selector, condition, autoRun, code, repeat, repeatMs, enabled }]
//                   settings { autoLockMinutes }
//                   sync     { enabled, rev, at, error, dirty }   ← 기기 간 동기화 상태
//   storage.sync    meta, c0, c1 …   ← 금고와 (암호화한) 규칙의 사본. syncpack.js 참고
//   storage.session key, lastUsed  (브라우저를 닫으면 사라진다)

import { totp, normalizeEntry } from './totp.js';
import {
  PBKDF2_ITERATIONS,
  deriveKeyBytes,
  encryptJson,
  decryptJson,
  randomBytes,
  toB64,
  fromB64,
  sealWithPassphrase,
  openWithPassphrase,
} from './vault.js';
import { pack, unpack, staleKeys } from './syncpack.js';
import { matchesUrl, normalizeRule, parsePattern, upgradeRule, wrapCondition, wrapUserCode } from './rules.js';

const SCRIPT_ID = 'otp-rules';
const MIN_PASSWORD = 8;
const SCRIPT_TIMEOUT_MS = 10_000;

const local = chrome.storage.local;
const session = chrome.storage.session;
const remote = chrome.storage.sync;

class LockedError extends Error {
  constructor() {
    super('잠겨 있습니다');
    this.locked = true;
  }
}

// 금고를 읽고 쓰는 작업이 서로 끼어들지 않게 한 줄로 세운다.
let queue = Promise.resolve();
function serialize(task) {
  const run = queue.then(task);
  queue = run.catch(() => {});
  return run;
}

// --- 상태 ---

async function getSettings() {
  const { settings } = await local.get('settings');
  return { autoLockMinutes: 0, ...settings };
}

async function getRules() {
  const { rules } = await local.get('rules');
  return Array.isArray(rules) ? rules.map(upgradeRule) : [];
}

async function getKey({ touch = true } = {}) {
  const { key, lastUsed } = await session.get(['key', 'lastUsed']);
  if (!key) return null;
  const { autoLockMinutes } = await getSettings();
  if (autoLockMinutes > 0 && Date.now() - (lastUsed || 0) > autoLockMinutes * 60_000) {
    await session.remove(['key', 'lastUsed']);
    return null;
  }
  if (touch) await session.set({ lastUsed: Date.now() });
  return fromB64(key);
}

async function requireKey() {
  const key = await getKey();
  if (!key) throw new LockedError();
  return key;
}

async function loadData(key) {
  const { vault } = await local.get('vault');
  return decryptJson(key, vault);
}

async function saveData(key, data) {
  const { vault } = await local.get('vault');
  await local.set({ vault: { ...vault, ...(await encryptJson(key, data)) } });
}

function userScriptsState() {
  try {
    chrome.userScripts.getScripts();
  } catch {
    return 'off';
  }
  return typeof chrome.userScripts.execute === 'function' ? 'ok' : 'old';
}

const cleanAlias = (value) => String(value ?? '').trim().slice(0, 100);

// 화면에 보여 줄 이름. 별칭을 지정했으면 별칭, 아니면 "서비스 (계정)".
function entryLabel(entry) {
  if (entry.alias) return entry.alias;
  if (entry.issuer && entry.account) return `${entry.issuer} (${entry.account})`;
  return entry.issuer || entry.account || '이름 없음';
}

// 규칙에 등록된 사이트에만 페이지 스크립트(content.js)가 들어가게 한다.
async function syncContentScripts() {
  const origins = new Set();
  for (const rule of await getRules()) {
    if (!rule.enabled) continue;
    try {
      origins.add(parsePattern(rule.pattern).origin);
    } catch {
      // 잘못 저장된 패턴은 건너뛴다.
    }
  }
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] });
  if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  if (origins.size) {
    await chrome.scripting.registerContentScripts([
      {
        id: SCRIPT_ID,
        matches: [...origins],
        js: ['src/content.js'],
        runAt: 'document_idle',
        allFrames: false,
        persistAcrossSessions: true,
      },
    ]);
  }
}

async function saveRules(rules) {
  await local.set({ rules });
  await syncContentScripts();
}

// --- 기기 간 동기화 (chrome.storage.sync) ---
//
// 이 기기의 금고와 규칙이 원본이고, 동기화 저장소에는 그 사본을 올린다.
// 금고는 이미 암호문이고 규칙도 같은 키로 암호화해서 올리므로, 구글 계정에는 암호문만 남는다.
// 기기끼리는 통째로 맞춘다: 나중에 올린 쪽으로 덮어쓴다.
//
//   storage.local  sync  { enabled, rev, at, error, dirty }
//     rev   이 기기가 마지막으로 올렸거나 받은 기록의 이름표 (같으면 받을 것이 없다)
//     dirty 이 기기의 변경을 올리지 못한 상태 (이때는 받아서 덮어쓰지 않는다)

async function getSyncState() {
  const { sync } = await local.get('sync');
  return { enabled: false, rev: null, at: null, error: null, dirty: false, ...sync };
}

async function setSyncState(patch) {
  await local.set({ sync: { ...(await getSyncState()), ...patch } });
}

// 동기화 저장소의 내용. 없으면 null, 조각이 덜 도착했으면 { incomplete: true }.
async function readRemote() {
  return unpack(await remote.get(null));
}

function checkRemoteVault(vault) {
  const ok =
    vault &&
    typeof vault.salt === 'string' &&
    typeof vault.iv === 'string' &&
    typeof vault.ct === 'string' &&
    Number.isInteger(vault.iterations) &&
    vault.iterations >= 1 &&
    vault.iterations <= 10_000_000;
  if (!ok) throw new Error('동기화된 금고의 형식이 올바르지 않습니다');
}

async function writeRemote(key) {
  const { vault } = await local.get('vault');
  const payload = {
    v: 1,
    rev: crypto.randomUUID(),
    savedAt: new Date().toISOString(),
    vault,
    rules: await encryptJson(key, await getRules()),
  };
  const items = await pack(payload);
  const before = await remote.get(null);
  await remote.set(items);
  const stale = staleKeys(before, items.meta.chunks);
  if (stale.length) await remote.remove(stale);
  await setSyncState({ rev: payload.rev, at: payload.savedAt, error: null, dirty: false });
}

// 계정이나 규칙을 고친 뒤에 부른다. 실패해도 방금 한 작업은 그대로 두고 상태에만 남긴다.
async function pushIfEnabled() {
  const state = await getSyncState();
  if (!state.enabled) return;
  const key = await getKey({ touch: false });
  if (!key) return;
  try {
    await writeRemote(key);
  } catch (error) {
    await setSyncState({ error: `올리지 못했습니다: ${error.message}`, dirty: true });
  }
}

// 다른 기기에서 올린 내용을 이 기기에 반영한다. 잠겨 있으면 넘어가고, 잠금을 풀 때 다시 확인한다.
async function pullIfEnabled() {
  const state = await getSyncState();
  if (!state.enabled || state.dirty) return;
  const key = await getKey({ touch: false });
  if (!key) return;
  let payload;
  try {
    payload = await readRemote();
  } catch (error) {
    await setSyncState({ error: error.message });
    return;
  }
  if (!payload || payload.incomplete || payload.rev === state.rev) return;
  let rules;
  try {
    checkRemoteVault(payload.vault);
    await decryptJson(key, payload.vault);
    rules = (await decryptJson(key, payload.rules)).map((rule) => ({ id: String(rule.id), ...normalizeRule(rule) }));
  } catch {
    await setSyncState({
      error: '동기화된 금고를 이 기기의 마스터 비밀번호로 열 수 없습니다. 동기화를 껐다 켜서 다시 연결하세요.',
    });
    return;
  }
  await local.set({ vault: payload.vault });
  await saveRules(rules);
  await setSyncState({ rev: payload.rev, at: payload.savedAt, error: null });
}

// incoming 의 계정·규칙을 data / rules 에 합친다. 같은 시크릿의 계정, 내용이 같은 규칙은 다시 넣지 않는다.
function mergeInto(data, rules, incoming) {
  const idMap = new Map();
  let entries = 0;
  for (const raw of incoming.entries ?? []) {
    const entry = normalizeEntry(raw);
    const existing = data.entries.find((e) => e.secret === entry.secret);
    if (existing) {
      idMap.set(raw.id, existing.id);
      continue;
    }
    const id = crypto.randomUUID();
    data.entries.push({ id, alias: cleanAlias(raw.alias), ...entry });
    idMap.set(raw.id, id);
    entries++;
  }
  let added = 0;
  for (const raw of incoming.rules ?? []) {
    const entryId = idMap.get(raw.entryId);
    if (!entryId) continue;
    const rule = normalizeRule({ ...raw, entryId });
    const same = (r) =>
      r.alias === rule.alias &&
      r.pattern === rule.pattern &&
      r.entryId === rule.entryId &&
      r.selector === rule.selector &&
      r.condition === rule.condition &&
      r.autoRun === rule.autoRun &&
      r.code === rule.code &&
      r.repeat === rule.repeat &&
      r.repeatMs === rule.repeatMs;
    if (rules.some(same)) continue;
    rules.push({ id: crypto.randomUUID(), ...rule });
    added++;
  }
  return { entries, rules: added };
}

const syncHandlers = {
  // 동기화를 켠다. 구글 계정에 이미 금고가 있으면 거기에 이 기기의 것을 합친다.
  async syncEnable({ password }) {
    const key = await requireKey();
    const payload = await readRemote();
    if (payload?.incomplete) throw new Error('동기화 데이터가 아직 다 도착하지 않았습니다. 잠시 뒤 다시 시도하세요.');
    if (!payload) {
      await setSyncState({ enabled: true, dirty: false, error: null });
      await writeRemote(key);
      return { status: 'uploaded' };
    }

    checkRemoteVault(payload.vault);
    let remoteKey = key;
    let data;
    try {
      data = await decryptJson(key, payload.vault);
    } catch {
      // 다른 마스터 비밀번호로 만든 금고다. 그 비밀번호를 받아서 연다.
      if (typeof password !== 'string') return { status: 'needPassword' };
      remoteKey = await deriveKeyBytes(password, fromB64(payload.vault.salt), payload.vault.iterations);
      try {
        data = await decryptJson(remoteKey, payload.vault);
      } catch {
        throw new Error('비밀번호가 틀렸습니다');
      }
    }
    const rules = (await decryptJson(remoteKey, payload.rules)).map(upgradeRule);
    const mine = { entries: (await loadData(key)).entries, rules: await getRules() };
    const added = mergeInto(data, rules, mine);

    await local.set({
      vault: {
        v: 1,
        salt: payload.vault.salt,
        iterations: payload.vault.iterations,
        ...(await encryptJson(remoteKey, data)),
      },
    });
    await saveRules(rules);
    await session.set({ key: toB64(remoteKey), lastUsed: Date.now() });
    await setSyncState({ enabled: true, dirty: false, error: null });
    await writeRemote(remoteKey);
    return { status: 'merged', passwordChanged: remoteKey !== key, entries: data.entries.length, rules: rules.length, added };
  },

  // 아직 설정하지 않은 기기에서, 구글 계정에 올라와 있는 금고를 그대로 가져와 시작한다.
  async syncAdopt({ password }) {
    const { vault } = await local.get('vault');
    if (vault) throw new Error('이미 설정되어 있습니다');
    const payload = await readRemote();
    if (!payload || payload.incomplete) throw new Error('동기화된 금고를 찾지 못했습니다');
    checkRemoteVault(payload.vault);
    const key = await deriveKeyBytes(String(password ?? ''), fromB64(payload.vault.salt), payload.vault.iterations);
    let rules;
    try {
      await decryptJson(key, payload.vault);
      rules = (await decryptJson(key, payload.rules)).map(upgradeRule);
    } catch {
      throw new Error('비밀번호가 틀렸습니다');
    }
    await local.set({ vault: payload.vault });
    await saveRules(rules);
    await session.set({ key: toB64(key), lastUsed: Date.now() });
    await setSyncState({ enabled: true, rev: payload.rev, at: payload.savedAt, error: null, dirty: false });
  },

  // 이 기기에서만 끈다. 구글 계정에 올라간 내용과 다른 기기는 그대로다.
  async syncDisable() {
    await setSyncState({ enabled: false, rev: null, error: null, dirty: false });
  },

  // 구글 계정에 올라간 내용을 지우고 이 기기의 동기화도 끈다. 이 기기의 계정과 규칙은 남는다.
  async syncWipe() {
    await requireKey();
    await remote.clear();
    await setSyncState({ enabled: false, rev: null, at: null, error: null, dirty: false });
  },
};

// --- 확장 자체 페이지(팝업, 설정)에서 오는 요청 ---

const pageHandlers = {
  async status() {
    const { vault } = await local.get('vault');
    // 아직 설정 전이면, 구글 계정에 다른 기기가 올려 둔 금고가 있는지 알려 준다.
    let remoteVault = false;
    if (!vault) {
      try {
        remoteVault = !!(await remote.get('meta')).meta;
      } catch {
        // 동기화 저장소를 읽지 못하면 없는 것으로 본다.
      }
    }
    return {
      initialized: !!vault,
      unlocked: !!(await getKey({ touch: false })),
      settings: await getSettings(),
      userScripts: userScriptsState(),
      sync: await getSyncState(),
      remoteVault,
      extensionId: chrome.runtime.id,
    };
  },

  async setup({ password }) {
    const { vault } = await local.get('vault');
    if (vault) throw new Error('이미 설정되어 있습니다');
    if (typeof password !== 'string' || password.length < MIN_PASSWORD) {
      throw new Error(`마스터 비밀번호는 ${MIN_PASSWORD}자 이상이어야 합니다`);
    }
    const salt = randomBytes(16);
    const key = await deriveKeyBytes(password, salt, PBKDF2_ITERATIONS);
    await local.set({
      vault: { v: 1, salt: toB64(salt), iterations: PBKDF2_ITERATIONS, ...(await encryptJson(key, { entries: [] })) },
    });
    await session.set({ key: toB64(key), lastUsed: Date.now() });
  },

  async unlock({ password }) {
    const { vault } = await local.get('vault');
    if (!vault) throw new Error('아직 설정 전입니다');
    const key = await deriveKeyBytes(String(password ?? ''), fromB64(vault.salt), vault.iterations);
    try {
      await decryptJson(key, vault);
    } catch {
      throw new Error('비밀번호가 틀렸습니다');
    }
    await session.set({ key: toB64(key), lastUsed: Date.now() });
    // 잠겨 있는 동안 다른 기기에서 올라온 변경이 있으면 지금 반영한다.
    await pullIfEnabled();
  },

  async lock() {
    await session.remove(['key', 'lastUsed']);
  },

  // 팝업·설정 화면용: 계정 목록과 현재 코드. 시크릿은 넣지 않는다.
  async codes() {
    const data = await loadData(await requireKey());
    const entries = [];
    for (const entry of data.entries) {
      entries.push({
        id: entry.id,
        alias: entry.alias ?? '',
        issuer: entry.issuer,
        account: entry.account,
        label: entryLabel(entry),
        ...(await totp(entry)),
      });
    }
    return { entries };
  },

  async addEntries({ entries }) {
    const key = await requireKey();
    const data = await loadData(key);
    let added = 0;
    let duplicates = 0;
    for (const raw of entries ?? []) {
      const entry = normalizeEntry(raw);
      await totp(entry);
      if (data.entries.some((e) => e.secret === entry.secret)) {
        duplicates++;
        continue;
      }
      data.entries.push({ id: crypto.randomUUID(), alias: cleanAlias(raw.alias), ...entry });
      added++;
    }
    if (added) await saveData(key, data);
    return { added, duplicates };
  },

  async updateEntry({ id, alias, issuer, account }) {
    const key = await requireKey();
    const data = await loadData(key);
    const entry = data.entries.find((e) => e.id === id);
    if (!entry) throw new Error('계정을 찾을 수 없습니다');
    entry.alias = cleanAlias(alias);
    entry.issuer = String(issuer ?? '').trim().slice(0, 100);
    entry.account = String(account ?? '').trim().slice(0, 200);
    await saveData(key, data);
  },

  // 계정을 지우면 그 계정을 쓰는 규칙도 같이 지운다.
  async removeEntry({ id }) {
    const key = await requireKey();
    const data = await loadData(key);
    data.entries = data.entries.filter((e) => e.id !== id);
    await saveData(key, data);
    await saveRules((await getRules()).filter((r) => r.entryId !== id));
  },

  async rules() {
    await requireKey();
    return { rules: await getRules() };
  },

  async saveRule({ rule }) {
    const data = await loadData(await requireKey());
    const clean = normalizeRule(rule ?? {});
    if (!data.entries.some((e) => e.id === clean.entryId)) throw new Error('계정을 선택하세요');
    const rules = await getRules();
    const index = rules.findIndex((r) => r.id === rule.id);
    const saved = { id: index >= 0 ? rule.id : crypto.randomUUID(), ...clean };
    if (index >= 0) rules[index] = saved;
    else rules.push(saved);
    await saveRules(rules);
    return { rule: saved };
  },

  async removeRule({ id }) {
    await requireKey();
    await saveRules((await getRules()).filter((r) => r.id !== id));
  },

  async setSettings({ autoLockMinutes }) {
    await requireKey();
    const minutes = Math.max(0, Math.min(1440, Math.floor(Number(autoLockMinutes) || 0)));
    await local.set({ settings: { autoLockMinutes: minutes } });
  },

  async exportBackup({ passphrase }) {
    if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSWORD) {
      throw new Error(`암호는 ${MIN_PASSWORD}자 이상이어야 합니다`);
    }
    const data = await loadData(await requireKey());
    const file = await sealWithPassphrase(passphrase, {
      exportedAt: new Date().toISOString(),
      entries: data.entries,
      rules: await getRules(),
    });
    return { file, entries: data.entries.length };
  },

  // 지금 있는 것에 합친다.
  async importBackup({ file, passphrase }) {
    const key = await requireKey();
    const backup = await openWithPassphrase(String(passphrase ?? ''), file);
    const data = await loadData(key);
    const rules = await getRules();
    const added = mergeInto(data, rules, backup);
    if (added.entries) await saveData(key, data);
    if (added.rules) await saveRules(rules);
    return added;
  },

  ...syncHandlers,
};

// 계정이나 규칙을 바꾸는 요청들. 끝나면 동기화 저장소에도 올린다.
const MUTATING = new Set(['addEntries', 'updateEntry', 'removeEntry', 'saveRule', 'removeRule', 'importBackup']);

// --- 규칙에 걸린 페이지(content.js)에서 오는 요청 ---

const SCRIPTS_OFF = '"사용자 스크립트 허용"이 꺼져 있어';
const SCRIPTS_OLD = 'Chrome 135 이상이 필요해';

function findRule(rules, ruleId, sender) {
  const url = sender.tab.url ?? sender.url;
  return rules.find((r) => r.id === ruleId && r.enabled && matchesUrl(r.pattern, url));
}

// 페이지에서 사용자 JS를 실행한다. 스크립트가 끝나지 않거나 실행 중에 페이지가 넘어가면
// 응답이 영영 안 올 수 있어서 시간 제한을 둔다.
function executeInTab(tabId, code) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`스크립트가 ${SCRIPT_TIMEOUT_MS / 1000}초 안에 끝나지 않았습니다`)), SCRIPT_TIMEOUT_MS);
  });
  const run = chrome.userScripts.execute({ target: { tabId, frameIds: [0] }, js: [{ code }] });
  return Promise.race([run, timeout]).finally(() => clearTimeout(timer));
}

async function runUserScript(tabId, otp, code) {
  const results = await executeInTab(tabId, wrapUserCode(otp, code));
  const first = results?.[0];
  if (first?.error) throw new Error(first.error);
  if (first?.result?.__otpError) throw new Error(first.result.__otpError);
}

// 사용자가 쓴 판정 조건 JS를 그 페이지에서 실행해 참/거짓을 얻는다.
async function evaluateCondition(tabId, condition) {
  const { code, raw } = wrapCondition(condition);
  const results = await executeInTab(tabId, code);
  const first = results?.[0];
  if (first?.error) throw new Error(first.error);
  if (first?.result?.__otpError) throw new Error(first.result.__otpError);
  return raw ? !!first?.result : first?.result?.met === true;
}

const contentHandlers = {
  // 지금 주소에 맞는 규칙 목록. JS나 계정 정보는 넘기지 않는다.
  async page(_msg, sender) {
    const url = sender.tab.url ?? sender.url;
    const rules = (await getRules())
      .filter((r) => r.enabled && matchesUrl(r.pattern, url))
      .map((r) => ({
        id: r.id,
        selector: r.selector,
        hasCondition: !!r.condition,
        autoRun: r.autoRun,
        repeatMs: r.autoRun && r.repeat ? r.repeatMs : 0,
      }));
    return { rules };
  },

  // 규칙이 걸렸을 때 화면에 띄울 코드를 돌려준다. 스크립트 실행은 여기서 하지 않는다 (run 참고).
  // displayOnly 는 표시 중인 코드를 새로 받는 경우로, 판정 조건을 다시 확인하지 않는다.
  async trigger({ ruleId, displayOnly }, sender) {
    const rule = findRule(await getRules(), ruleId, sender);
    if (!rule) return { status: 'nomatch' };

    const scripts = userScriptsState();
    let notice;
    let canRun = rule.autoRun;
    if (rule.condition && !displayOnly) {
      if (scripts === 'ok') {
        try {
          if (!(await evaluateCondition(sender.tab.id, rule.condition))) return { status: 'unmet' };
        } catch (error) {
          return { status: 'condition-error', message: error.message };
        }
      } else {
        // 조건을 확인하지 못했으면 어느 계정인지 모르므로 스크립트는 실행하지 않는다.
        notice = `${scripts === 'off' ? SCRIPTS_OFF : SCRIPTS_OLD} 판정 조건을 확인하지 못했습니다`;
        canRun = false;
      }
    }
    if (canRun && scripts !== 'ok') {
      notice = `${scripts === 'off' ? SCRIPTS_OFF : SCRIPTS_OLD} 스크립트를 실행하지 못했습니다`;
      canRun = false;
    }

    const key = await getKey();
    if (!key) return { status: 'locked' };
    const entry = (await loadData(key)).entries.find((e) => e.id === rule.entryId);
    if (!entry) return { status: 'error', message: '규칙에 연결된 계정이 없습니다' };
    // 규칙에 별칭이 있으면 그것을, 없으면 계정 이름을 보여 준다.
    return { status: 'display', label: rule.alias || entryLabel(entry), notice, canRun, ...(await totp(entry)) };
  },

  // 사용자 JS를 지금 시점의 코드로 한 번 실행한다. 반복 실행이면 페이지 쪽에서 간격을 두고 다시 부른다.
  async run({ ruleId, repeated }, sender) {
    const rule = findRule(await getRules(), ruleId, sender);
    if (!rule?.autoRun) return { status: 'nomatch' };
    if (userScriptsState() !== 'ok') return { status: 'error', message: '사용자 스크립트를 실행할 수 없습니다' };
    // 반복 실행은 "사용"으로 치지 않는다. 그래야 페이지를 열어 둔 채로도 자동 잠금이 걸린다.
    const key = await getKey({ touch: !repeated });
    if (!key) return { status: 'locked' };
    const entry = (await loadData(key)).entries.find((e) => e.id === rule.entryId);
    if (!entry) return { status: 'error', message: '규칙에 연결된 계정이 없습니다' };
    try {
      await runUserScript(sender.tab.id, (await totp(entry)).code, rule.code);
    } catch (error) {
      return { status: 'error', message: error.message };
    }
    return { status: 'ok' };
  },
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || typeof msg?.type !== 'string') return;
  const fromOwnPage = !!sender.url?.startsWith(chrome.runtime.getURL(''));
  let work;
  if (fromOwnPage && Object.hasOwn(pageHandlers, msg.type)) {
    // 팝업·설정 화면의 요청은 금고를 고칠 수 있으므로 한 줄로 세운다.
    work = serialize(async () => {
      const result = await pageHandlers[msg.type](msg);
      if (MUTATING.has(msg.type)) await pushIfEnabled();
      return result;
    });
  } else if (!fromOwnPage && sender.tab && sender.frameId === 0 && Object.hasOwn(contentHandlers, msg.type)) {
    // 페이지에서 온 요청은 읽기만 하고 사용자 JS 실행을 기다리기도 하므로 줄에 세우지 않는다.
    // (세우면 오래 걸리는 스크립트 하나가 팝업과 설정 화면까지 멈춰 세운다.)
    work = contentHandlers[msg.type](msg, sender);
  } else {
    return;
  }
  work.then(
    (result) => sendResponse(result ?? { ok: true }),
    (error) => sendResponse({ error: error.message, locked: !!error.locked }),
  );
  return true;
});

async function onBoot() {
  // 암호화된 금고와 규칙을 웹 페이지 쪽 스크립트가 읽지 못하게 한다.
  try {
    await local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    // 지원하지 않는 환경이면 기본값 그대로 둔다.
  }
  try {
    await remote.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    // 위와 같다.
  }
  await syncContentScripts();
}

// 다른 기기에서 올린 변경이 도착하면 반영한다. 서비스 워커가 깨어날 때도 한 번 확인해서 놓친 것을 잡는다.
chrome.storage.onChanged.addListener((_changes, area) => {
  if (area === 'sync') serialize(pullIfEnabled);
});
serialize(pullIfEnabled);

chrome.runtime.onInstalled.addListener(() => serialize(onBoot));
chrome.runtime.onStartup.addListener(() => serialize(onBoot));
