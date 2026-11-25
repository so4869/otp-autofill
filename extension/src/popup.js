// 팝업: 잠금 해제, 계정별 현재 코드 보기·복사, 설정으로 가는 길.

const $ = (selector) => document.querySelector(selector);
const send = (msg) => chrome.runtime.sendMessage(msg);

let tab = null;
let entries = [];
let timer = null;
const rows = new Map(); // id → { code, left }

function show(view) {
  for (const name of ['setup', 'locked', 'main']) $(`#view-${name}`).hidden = name !== view;
  if (view === 'locked') $('#password').focus();
}

function toast(text) {
  $('#toast').textContent = text;
  setTimeout(() => {
    if ($('#toast').textContent === text) $('#toast').textContent = '';
  }, 2000);
}

const spaced = (code) => code.replace(/^(\d{3,4})(\d{3,4})$/, '$1 $2');

function span(className, text) {
  const node = document.createElement('span');
  node.className = className;
  node.textContent = text;
  return node;
}

// 목록 뼈대는 계정이 바뀌거나 검색어가 바뀔 때만 다시 그린다 (매초 다시 그리면 클릭이 씹힌다).
function build() {
  const query = $('#filter').value.trim().toLowerCase();
  const list = $('#list');
  list.replaceChildren();
  rows.clear();
  const shown = entries
    .filter((e) => `${e.alias} ${e.issuer} ${e.account}`.toLowerCase().includes(query))
    .sort((a, b) => a.label.localeCompare(b.label, 'ko'));
  for (const entry of shown) {
    const button = document.createElement('button');
    button.className = 'entry';
    button.title = '클릭하면 복사';
    const code = span('code', '');
    const left = span('left', '');
    // 별칭이 있으면 별칭을 크게, 원래 이름을 작게 보여 준다.
    const original = [entry.issuer, entry.account].filter(Boolean).join(' · ');
    button.append(span('name', entry.alias || entry.issuer || entry.account || '이름 없음'), code);
    button.append(span('account', entry.alias ? original : entry.issuer ? entry.account : ''));
    button.addEventListener('click', async () => {
      const current = entries.find((e) => e.id === entry.id);
      await navigator.clipboard.writeText(current.code);
      toast('복사했습니다');
    });
    const item = document.createElement('li');
    item.append(button);
    list.append(item);
    rows.set(entry.id, { code, left });
  }
  $('#empty').hidden = entries.length > 0;
  update();
}

function update() {
  for (const entry of entries) {
    const row = rows.get(entry.id);
    if (!row) continue;
    row.left.textContent = `${entry.remaining}초`;
    row.code.replaceChildren(spaced(entry.code), row.left);
  }
}

async function refresh() {
  const res = await send({ type: 'codes' });
  if (res.error) {
    clearInterval(timer);
    return show(res.locked ? 'locked' : 'setup');
  }
  const changed = res.entries.length !== entries.length || res.entries.some((e, i) => e.id !== entries[i]?.id);
  entries = res.entries;
  if (changed) build();
  else update();
}

async function showMain() {
  show('main');
  entries = [];
  await refresh();
  build();
  clearInterval(timer);
  timer = setInterval(refresh, 1000);
}

async function init() {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  $('#add-rule').hidden = !/^https:\/\//.test(tab?.url ?? '');
  const status = await send({ type: 'status' });
  if (!status.initialized) return show('setup');
  if (!status.unlocked) return show('locked');
  await showMain();
}

$('#open-setup').addEventListener('click', () => chrome.runtime.openOptionsPage());
$('#open-options').addEventListener('click', () => chrome.runtime.openOptionsPage());
$('#filter').addEventListener('input', build);

$('#unlock-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('#unlock-error').textContent = '';
  const res = await send({ type: 'unlock', password: $('#password').value });
  if (res.error) {
    $('#unlock-error').textContent = res.error;
    return;
  }
  $('#password').value = '';
  // 지금 보고 있는 페이지에 규칙이 걸려 있으면 바로 다시 동작시킨다.
  if (tab?.id != null) chrome.tabs.sendMessage(tab.id, { type: 'recheck' }).catch(() => {});
  await showMain();
});

$('#lock').addEventListener('click', async () => {
  await send({ type: 'lock' });
  clearInterval(timer);
  show('locked');
});

// 지금 주소를 URL 패턴에 미리 채운 채로 설정 페이지를 연다.
$('#add-rule').addEventListener('click', () => {
  const url = new URL(tab.url);
  const pattern = `${url.origin}${url.pathname}*`;
  chrome.tabs.create({ url: chrome.runtime.getURL(`src/options.html#rule=${encodeURIComponent(pattern)}`) });
});

init();
