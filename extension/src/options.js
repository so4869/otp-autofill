// 설정 페이지: 계정 추가(QR·직접 입력), 사이트 규칙, 백업, 기기 간 동기화, 잠금.

import { parseOtpText, normalizeEntry } from './totp.js';
import { parsePattern } from './rules.js';

const $ = (selector) => document.querySelector(selector);
const send = (msg) => chrome.runtime.sendMessage(msg);

let entries = [];
let codeTimer = null;
const codeCells = new Map(); // 계정 id → 코드 표시 칸

// 백그라운드 호출. 잠겼으면 잠금 화면으로 돌아가고, 오류는 던진다.
async function call(msg) {
  const res = await send(msg);
  if (res?.locked) await init();
  if (res?.error) throw new Error(res.error);
  return res;
}

function setStatus(node, text, isError = false) {
  node.textContent = text;
  node.classList.toggle('error', isError);
  node.classList.toggle('status', !isError);
}

// ---------- 처음 설정 · 잠금 해제 ----------

$('#setup-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const password = $('#setup-pass').value;
  if (password !== $('#setup-pass2').value) {
    $('#setup-error').textContent = '두 비밀번호가 다릅니다';
    return;
  }
  const res = await send({ type: 'setup', password });
  $('#setup-error').textContent = res.error ?? '';
  if (res.error) return;
  $('#setup-pass').value = $('#setup-pass2').value = '';
  await init();
});

$('#unlock-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const res = await send({ type: 'unlock', password: $('#unlock-pass').value });
  $('#unlock-error').textContent = res.error ?? '';
  if (res.error) return;
  $('#unlock-pass').value = '';
  await init();
});

$('#adopt-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const res = await send({ type: 'syncAdopt', password: $('#adopt-pass').value });
  $('#adopt-error').textContent = res.error ?? '';
  if (res.error) return;
  $('#adopt-pass').value = '';
  await init();
});

// ---------- 계정 ----------

const spaced = (code) => code.replace(/^(\d{3,4})(\d{3,4})$/, '$1 $2');

function textInput(value, label) {
  const input = Object.assign(document.createElement('input'), { type: 'text', value });
  input.setAttribute('aria-label', label);
  return input;
}

function showCode(cell, entry) {
  cell.code.textContent = spaced(entry.code);
  cell.left.textContent = `${entry.remaining}초`;
}

async function renderEntries() {
  entries = (await call({ type: 'codes' })).entries;
  $('#account-count').textContent = `${entries.length}개`;
  $('#entries-summary').textContent = `계정 목록 (${entries.length}개)`;
  codeCells.clear();
  const table = $('#entries');
  table.replaceChildren();
  $('#entries-head').hidden = entries.length === 0;
  for (const entry of entries) {
    const row = document.createElement('div');
    row.className = 'tr';
    const alias = textInput(entry.alias, '별칭');
    alias.placeholder = '별칭 (선택)';
    const issuer = textInput(entry.issuer, '서비스 이름');
    const account = textInput(entry.account, '계정');
    const code = document.createElement('span');
    code.className = 'code';
    const left = document.createElement('span');
    left.className = 'left';
    const codeBox = document.createElement('span');
    codeBox.className = 'code-box';
    codeBox.append(code, left);
    const remove = Object.assign(document.createElement('button'), { className: 'danger', textContent: '삭제' });

    const save = async () => {
      try {
        await call({
          type: 'updateEntry',
          id: entry.id,
          alias: alias.value,
          issuer: issuer.value,
          account: account.value,
        });
        entries = (await call({ type: 'codes' })).entries;
        refreshAccountSelects();
        setStatus($('#add-status'), '저장했습니다');
      } catch (error) {
        setStatus($('#add-status'), error.message, true);
      }
    };
    for (const input of [alias, issuer, account]) input.addEventListener('change', save);
    remove.addEventListener('click', async () => {
      if (!confirm(`"${entry.label}" 계정을 삭제할까요?\n이 계정을 쓰는 사이트 규칙도 같이 삭제됩니다.`)) return;
      await call({ type: 'removeEntry', id: entry.id });
      await renderEntries();
      await renderRules();
    });

    row.append(alias, issuer, account, codeBox, remove);
    table.append(row);
    codeCells.set(entry.id, { code, left });
    showCode(codeCells.get(entry.id), entry);
  }
  refreshAccountSelects();
}

// 1초마다 코드와 남은 시간을 새로 받아 온다.
async function updateCodes() {
  let res;
  try {
    res = await send({ type: 'codes' });
  } catch {
    // 확장을 새로고침하면 열려 있던 설정 탭은 더 이상 응답을 받지 못한다.
    clearInterval(codeTimer);
    setStatus($('#add-status'), '확장이 다시 로드되었습니다. 이 탭을 새로고침하세요.', true);
    return;
  }
  if (res?.locked) return init();
  for (const entry of res?.entries ?? []) {
    const cell = codeCells.get(entry.id);
    if (cell) showCode(cell, entry);
  }
}

async function addEntries(list, prefix = '') {
  const res = await call({ type: 'addEntries', entries: list });
  let text = `${prefix}${res.added}개 추가했습니다`;
  if (res.duplicates) text += ` (이미 있는 ${res.duplicates}개는 건너뜀)`;
  setStatus($('#add-status'), text);
  await renderEntries();
}

async function importOtpText(text) {
  const parsed = parseOtpText(text);
  let prefix = parsed.batchSize > 1 ? `QR ${parsed.batchIndex + 1}/${parsed.batchSize}: ` : '';
  if (parsed.skipped) prefix += `지원하지 않는 계정 ${parsed.skipped}개 제외, `;
  await addEntries(parsed.entries, prefix);
}

$('#manual-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const value = $('#manual-secret').value.trim();
  try {
    if (value.startsWith('otpauth')) {
      await importOtpText(value);
    } else {
      const entry = normalizeEntry({
        issuer: $('#manual-issuer').value,
        account: $('#manual-account').value,
        secret: value,
      });
      await addEntries([entry]);
    }
    event.target.reset();
  } catch (error) {
    setStatus($('#add-status'), error.message, true);
  }
});

// --- QR 읽기 (Chrome 내장 BarcodeDetector 사용, 외부 라이브러리 없음) ---

let stream = null;
let scanning = false;
const seenQr = new Set();

function getDetector() {
  if (!('BarcodeDetector' in window)) {
    throw new Error('이 브라우저는 QR 인식을 지원하지 않습니다. "직접 입력"을 사용하세요.');
  }
  return new BarcodeDetector({ formats: ['qr_code'] });
}

async function handleQr(text) {
  if (seenQr.has(text)) return;
  seenQr.add(text);
  try {
    await importOtpText(text);
  } catch (error) {
    setStatus($('#add-status'), error.message, true);
  }
}

function stopScan() {
  scanning = false;
  stream?.getTracks().forEach((track) => track.stop());
  stream = null;
  $('#video').srcObject = null;
  $('#scanner').hidden = true;
}

$('#scan-start').addEventListener('click', async () => {
  if (scanning) return;
  try {
    const detector = getDetector();
    stream = await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 1280 }, height: { ideal: 720 } } });
    $('#video').srcObject = stream;
    $('#scanner').hidden = false;
    await $('#video').play();
    scanning = true;
    setStatus($('#add-status'), 'QR을 카메라에 비추세요');
    while (scanning) {
      try {
        for (const found of await detector.detect($('#video'))) await handleQr(found.rawValue);
      } catch {
        // 아직 영상이 준비되지 않은 프레임은 넘어간다.
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  } catch (error) {
    stopScan();
    const denied = error.name === 'NotAllowedError';
    setStatus($('#add-status'), denied ? '카메라 권한이 거부되었습니다' : error.message, true);
  }
});

$('#scan-stop').addEventListener('click', stopScan);

async function scanImage(blob) {
  try {
    const found = await getDetector().detect(await createImageBitmap(blob));
    if (!found.length) throw new Error('이미지에서 QR을 찾지 못했습니다');
    seenQr.clear();
    for (const qr of found) await handleQr(qr.rawValue);
  } catch (error) {
    setStatus($('#add-status'), error.message, true);
  }
}

$('#qr-file').addEventListener('change', async (event) => {
  const [file] = event.target.files;
  event.target.value = '';
  if (file) await scanImage(file);
});

document.addEventListener('paste', (event) => {
  if ($('#app').hidden) return;
  const image = [...(event.clipboardData?.files ?? [])].find((f) => f.type.startsWith('image/'));
  if (!image) return;
  event.preventDefault();
  scanImage(image);
});

// ---------- 사이트 규칙 ----------

function fillAccountSelect(select, selected) {
  select.replaceChildren(new Option('계정 선택', ''));
  for (const entry of entries) select.add(new Option(entry.label, entry.id));
  select.value = entries.some((e) => e.id === selected) ? selected : '';
}

function refreshAccountSelects() {
  for (const select of document.querySelectorAll('#rules select[name="entryId"]')) {
    fillAccountSelect(select, select.value);
    updateRuleSummary(select.closest('.rule'));
  }
}

// 접힌 규칙에 보이는 한 줄 요약: 별칭(없으면 URL 패턴) + 계정 + 실행 방식.
function updateRuleSummary(box) {
  const fields = box.querySelector('form').elements;
  const alias = fields.alias.value.trim();
  const pattern = fields.pattern.value.trim();
  const account = fields.entryId.value ? fields.entryId.selectedOptions[0].text : '';
  const parts = [];
  if (alias && pattern) parts.push(pattern);
  if (account) parts.push(account);
  if (fields.autoRun.checked) parts.push(fields.repeat.checked ? `스크립트 반복 ${fields.repeatMs.value}ms` : '스크립트 실행');
  if (!fields.enabled.checked) parts.push('사용 안 함');
  box.querySelector('.rule-title').textContent = alias || pattern || '새 규칙';
  box.querySelector('.rule-meta').textContent = parts.join(' · ');
}

function ruleForm(rule) {
  const box = $('#rule-template').content.firstElementChild.cloneNode(true);
  const form = box.querySelector('form');
  const fields = form.elements;
  const status = form.querySelector('.status');
  form.dataset.id = rule.id ?? '';
  fields.alias.value = rule.alias ?? '';
  fields.pattern.value = rule.pattern ?? '';
  fillAccountSelect(fields.entryId, rule.entryId);
  fields.selector.value = rule.selector ?? '';
  fields.condition.value = rule.condition ?? '';
  fields.autoRun.checked = !!rule.autoRun;
  fields.code.value = rule.code ?? '';
  fields.repeat.checked = !!rule.repeat;
  fields.repeatMs.value = rule.repeatMs ?? 1000;
  fields.enabled.checked = rule.enabled !== false;

  // JS 입력칸은 자동 실행을 켰을 때만, 간격은 반복 실행을 켰을 때만 쓴다.
  const syncFields = () => {
    form.querySelector('.script-fields').hidden = !fields.autoRun.checked;
    fields.repeatMs.disabled = !fields.repeat.checked;
  };
  fields.autoRun.addEventListener('change', syncFields);
  fields.repeat.addEventListener('change', syncFields);
  syncFields();
  form.addEventListener('input', () => updateRuleSummary(box));
  form.addEventListener('change', () => updateRuleSummary(box));
  updateRuleSummary(box);

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      parsePattern(fields.pattern.value);
      if (fields.selector.value.trim()) {
        try {
          document.querySelector(fields.selector.value);
        } catch {
          throw new Error('CSS 선택자가 올바르지 않습니다');
        }
      }
      const res = await call({
        type: 'saveRule',
        rule: {
          id: form.dataset.id || undefined,
          alias: fields.alias.value,
          pattern: fields.pattern.value,
          entryId: fields.entryId.value,
          selector: fields.selector.value,
          condition: fields.condition.value,
          autoRun: fields.autoRun.checked,
          code: fields.code.value,
          repeat: fields.autoRun.checked && fields.repeat.checked,
          repeatMs: fields.repeatMs.value,
          enabled: fields.enabled.checked,
        },
      });
      form.dataset.id = res.rule.id;
      fields.alias.value = res.rule.alias;
      fields.pattern.value = res.rule.pattern;
      fields.repeatMs.value = res.rule.repeatMs;
      updateRuleSummary(box);
      setStatus(status, '저장했습니다. 이미 열려 있는 탭은 새로고침해야 적용됩니다.');
    } catch (error) {
      setStatus(status, error.message, true);
    }
  });

  form.querySelector('[data-act="delete"]').addEventListener('click', async () => {
    if (form.dataset.id) {
      if (!confirm('이 규칙을 삭제할까요?')) return;
      await call({ type: 'removeRule', id: form.dataset.id });
    }
    box.remove();
  });

  return box;
}

async function renderRules() {
  const { rules } = await call({ type: 'rules' });
  $('#rules').replaceChildren(...rules.map(ruleForm));
}

function addRuleForm(preset = {}) {
  if (!entries.length) {
    setStatus($('#rules-status'), '먼저 계정을 추가하세요', true);
    return;
  }
  setStatus($('#rules-status'), '');
  // 저장된 규칙은 접힌 채로, 새로 만드는 규칙은 펼친 채로 보여 준다.
  const box = ruleForm({ enabled: true, ...preset });
  box.open = true;
  $('#rules').append(box);
  box.scrollIntoView({ block: 'center' });
  box.querySelector('[name="pattern"]').focus();
}

$('#rule-add').addEventListener('click', () => addRuleForm());

function showUserScriptsWarning(state) {
  const node = $('#userscripts-warning');
  node.hidden = state === 'ok';
  if (state === 'off') {
    node.textContent =
      '스크립트 자동 실행과 판정 조건을 쓰려면 chrome://extensions 에서 이 확장의 "세부정보"를 열고 "사용자 스크립트 허용"을 켜세요. ' +
      '꺼져 있는 동안은 코드만 표시합니다.';
  } else if (state === 'old') {
    node.textContent =
      '스크립트 자동 실행과 판정 조건은 Chrome 135 이상에서 동작합니다. 지금은 코드만 표시합니다.';
  }
}

// ---------- 백업 ----------

// 암호 입력 창. 취소하면 null.
function askPassphrase({ title, hint, confirmTwice, minLength }) {
  const dialog = $('#pass-dialog');
  const form = dialog.querySelector('form');
  const first = $('#pass-1');
  const second = $('#pass-2');
  $('#pass-title').textContent = title;
  $('#pass-hint').textContent = hint;
  $('#pass-2-wrap').hidden = !confirmTwice;
  $('#pass-error').textContent = '';
  first.value = second.value = '';

  return new Promise((resolve) => {
    const finish = (value) => {
      form.removeEventListener('submit', onSubmit);
      dialog.removeEventListener('close', onClose);
      $('#pass-cancel').removeEventListener('click', onCancel);
      first.value = second.value = '';
      if (dialog.open) dialog.close();
      resolve(value);
    };
    const onSubmit = (event) => {
      event.preventDefault();
      const value = first.value;
      if (value.length < minLength) {
        $('#pass-error').textContent = `암호는 ${minLength}자 이상이어야 합니다`;
        return;
      }
      if (confirmTwice && value !== second.value) {
        $('#pass-error').textContent = '두 암호가 다릅니다';
        return;
      }
      finish(value);
    };
    const onClose = () => finish(null);
    const onCancel = () => finish(null);
    form.addEventListener('submit', onSubmit);
    dialog.addEventListener('close', onClose);
    $('#pass-cancel').addEventListener('click', onCancel);
    dialog.showModal();
    first.focus();
  });
}

function download(text, filename) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const link = Object.assign(document.createElement('a'), { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

$('#export').addEventListener('click', async () => {
  const passphrase = await askPassphrase({
    title: '백업 내보내기',
    hint: '이 암호로 파일을 암호화합니다. 가져올 때 같은 암호가 필요하고, 잊어버리면 파일을 열 수 없습니다.',
    confirmTwice: true,
    minLength: 8,
  });
  if (passphrase == null) return;
  try {
    setStatus($('#backup-status'), '암호화하는 중…');
    const res = await call({ type: 'exportBackup', passphrase });
    const date = new Date().toISOString().slice(0, 10);
    download(JSON.stringify(res.file, null, 2), `otp-autofill-backup-${date}.json`);
    setStatus($('#backup-status'), `계정 ${res.entries}개와 규칙을 내보냈습니다`);
  } catch (error) {
    setStatus($('#backup-status'), error.message, true);
  }
});

$('#import-file').addEventListener('change', async (event) => {
  const [picked] = event.target.files;
  event.target.value = '';
  if (!picked) return;
  let file;
  try {
    file = JSON.parse(await picked.text());
  } catch {
    setStatus($('#backup-status'), '백업 파일을 읽을 수 없습니다', true);
    return;
  }
  const passphrase = await askPassphrase({
    title: '백업 가져오기',
    hint: '내보낼 때 입력한 암호를 넣으세요.',
    confirmTwice: false,
    minLength: 1,
  });
  if (passphrase == null) return;
  try {
    setStatus($('#backup-status'), '여는 중…');
    const res = await call({ type: 'importBackup', file, passphrase });
    setStatus($('#backup-status'), `계정 ${res.entries}개, 규칙 ${res.rules}개를 가져왔습니다`);
    await renderEntries();
    await renderRules();
  } catch (error) {
    setStatus($('#backup-status'), error.message, true);
  }
});

// ---------- 기기 간 동기화 ----------

function renderSync(status) {
  const state = status.sync;
  $('#ext-id').textContent = status.extensionId;
  $('#sync-enabled').checked = state.enabled;
  let text = '꺼짐';
  if (state.enabled) text = state.at ? `켜짐 · 마지막 동기화 ${new Date(state.at).toLocaleString()}` : '켜짐';
  setStatus($('#sync-status'), state.error ?? text, !!state.error);
}

$('#sync-enabled').addEventListener('change', async (event) => {
  const box = event.target;
  const wanted = box.checked;
  try {
    if (!wanted) {
      await call({ type: 'syncDisable' });
      await init();
      return;
    }
    let res = await call({ type: 'syncEnable' });
    if (res.status === 'needPassword') {
      const password = await askPassphrase({
        title: '동기화된 금고에 연결',
        hint:
          '이 구글 계정에 다른 마스터 비밀번호로 만든 금고가 이미 올라와 있습니다. 그 금고의 마스터 비밀번호를 넣으면 ' +
          '이 기기의 계정과 규칙을 거기에 합칩니다. 이 기기의 마스터 비밀번호도 그 비밀번호로 바뀝니다.',
        confirmTwice: false,
        minLength: 1,
      });
      if (password == null) {
        box.checked = false;
        return;
      }
      res = await call({ type: 'syncEnable', password });
    }
    await init();
    let text = '이 기기의 내용을 올렸습니다';
    if (res.status === 'merged') {
      text = `이미 올라와 있던 금고와 합쳤습니다 (계정 ${res.entries}개, 규칙 ${res.rules}개)`;
      if (res.passwordChanged) text += '. 이 기기의 마스터 비밀번호가 그 금고의 비밀번호로 바뀌었습니다';
    }
    setStatus($('#sync-status'), text);
  } catch (error) {
    box.checked = !wanted;
    setStatus($('#sync-status'), error.message, true);
  }
});

$('#sync-wipe').addEventListener('click', async () => {
  const ok = confirm(
    '구글 계정에 올라간 동기화 데이터를 지우고 이 기기의 동기화를 끕니다.\n' +
      '이 기기의 계정과 규칙은 그대로 남습니다. 동기화가 켜진 다른 기기가 있으면 그 기기가 다시 올릴 수 있습니다.',
  );
  if (!ok) return;
  try {
    await call({ type: 'syncWipe' });
    await init();
    setStatus($('#sync-status'), '동기화 데이터를 지웠습니다');
  } catch (error) {
    setStatus($('#sync-status'), error.message, true);
  }
});

// ---------- 잠금 ----------

$('#autolock').addEventListener('change', async (event) => {
  try {
    await call({ type: 'setSettings', autoLockMinutes: event.target.value });
    setStatus($('#lock-status'), '저장했습니다');
  } catch (error) {
    setStatus($('#lock-status'), error.message, true);
  }
});

$('#lock-now').addEventListener('click', async () => {
  await send({ type: 'lock' });
  await init();
});

// ---------- 시작 ----------

async function init() {
  const status = await send({ type: 'status' });
  $('#setup').hidden = status.initialized;
  $('#adopt').hidden = status.initialized || !status.remoteVault;
  $('#locked').hidden = !status.initialized || status.unlocked;
  $('#app').hidden = !status.unlocked;
  clearInterval(codeTimer);
  if (!status.unlocked) {
    stopScan();
    return;
  }
  $('#autolock').value = status.settings.autoLockMinutes;
  showUserScriptsWarning(status.userScripts);
  renderSync(status);
  await renderEntries();
  codeTimer = setInterval(updateCodes, 1000);
  await renderRules();

  // 팝업의 "이 사이트 규칙 추가"로 들어온 경우 URL 패턴을 미리 채운 새 규칙을 연다.
  const preset = new URLSearchParams(location.hash.slice(1)).get('rule');
  if (preset) {
    history.replaceState(null, '', location.pathname + location.search);
    addRuleForm({ pattern: preset });
  }
}

init();
