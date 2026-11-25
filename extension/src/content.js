// 규칙에 등록된 사이트에만 들어가는 페이지 스크립트.
// 하는 일: 주소가 규칙에 맞는지 묻고, (지정됐다면) 요소가 나타나고 판정 조건이 참이 되길 기다렸다가,
// 코드를 화면 구석에 띄우고, 규칙에 "스크립트 자동 실행"이 켜져 있으면 실행을 요청한다 (반복 실행이면 간격을 두고 계속).
// 시크릿이나 사용자 JS는 여기로 오지 않는다.
(() => {
  if (window.__otpAutofillLoaded) return;
  window.__otpAutofillLoaded = true;

  const send = (msg) => chrome.runtime.sendMessage(msg).catch(() => null);

  // --- 화면 구석 표시창 (페이지 스크립트가 들여다보지 못하게 닫힌 shadow DOM 안에 그린다) ---

  const overlay = (() => {
    const CSS = `
      .wrap { font: 13px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #f4f5f7; }
      .panel { background: #1f2430; border-radius: 10px; min-width: 190px; max-width: 320px;
        box-shadow: 0 6px 24px rgba(0,0,0,.35); position: relative; }
      .row { padding: 10px 12px; }
      .row + .row { border-top: 1px solid rgba(255,255,255,.12); }
      .label { font-size: 12px; opacity: .75; padding-right: 18px; overflow: hidden; text-overflow: ellipsis;
        white-space: nowrap; }
      .code { all: unset; display: block; cursor: pointer; font: 600 24px/1.3 ui-monospace, SFMono-Regular, Menlo,
        monospace; letter-spacing: 2px; }
      .code:hover { color: #8ab4ff; }
      .code:focus-visible, .close:focus-visible, .pill:focus-visible { outline: 2px solid #8ab4ff; outline-offset: 2px;
        border-radius: 4px; }
      .meta { font-size: 12px; opacity: .75; }
      .note { font-size: 12px; margin-top: 4px; color: #ffd27a; overflow-wrap: anywhere; }
      .note.ok { color: #9be3a8; }
      .note.error { color: #ff9a9a; }
      .note:empty { display: none; }
      .close { all: unset; position: absolute; top: 6px; right: 8px; cursor: pointer; opacity: .6; font-size: 14px;
        padding: 0 4px; z-index: 1; }
      .close:hover { opacity: 1; }
      .pill { all: unset; cursor: pointer; background: #1f2430; color: #f4f5f7; border-radius: 999px;
        padding: 4px 10px; font: 600 12px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        box-shadow: 0 4px 14px rgba(0,0,0,.35); opacity: .85; }
      .pill:hover { opacity: 1; }
      [hidden] { display: none !important; }
    `;
    let host = null;
    let panel = null;
    let list = null;
    let pill = null;
    let collapsed = false; // × 로 접은 상태. 페이지를 새로 읽기 전까지 유지한다.
    const rows = new Map();

    function el(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text != null) node.textContent = text;
      return node;
    }

    // 걸린 규칙이 없으면 아무것도 안 보이고, 있으면 한 창(또는 접힌 작은 버튼)으로 보인다.
    function sync() {
      if (!host) return;
      host.style.display = rows.size ? 'block' : 'none';
      panel.hidden = collapsed;
      pill.hidden = !collapsed;
      pill.textContent = rows.size > 1 ? `OTP ${rows.size}` : 'OTP';
    }

    function ensure() {
      if (host?.isConnected) return;
      host = document.createElement('div');
      host.style.cssText = 'all: initial; position: fixed; top: 12px; right: 12px; z-index: 2147483647;';
      const root = host.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = CSS;
      const wrap = el('div', 'wrap');

      pill = el('button', 'pill', 'OTP');
      pill.title = 'OTP 코드 다시 보기';
      pill.addEventListener('click', () => {
        collapsed = false;
        sync();
      });

      panel = el('div', 'panel');
      const close = el('button', 'close', '×');
      close.title = '접기';
      close.addEventListener('click', () => {
        collapsed = true;
        sync();
      });
      list = el('div', 'rows');
      panel.append(close, list);

      wrap.append(pill, panel);
      root.append(style, wrap);
      document.documentElement.append(host);
      rows.clear();
    }

    function remove(id) {
      const row = rows.get(id);
      if (!row) return;
      clearInterval(row.timer);
      row.node.remove();
      rows.delete(id);
      sync();
    }

    // 스크립트 실행 결과 한 줄. 행을 다시 그리지 않고 글자만 바꾼다 (반복 실행 때 깜빡이지 않게).
    function setScript(id, script) {
      const row = rows.get(id);
      if (!row) return;
      row.script.textContent = script?.text ?? '';
      row.script.className = `note ${script?.error ? 'error' : 'ok'}`;
    }

    // data: { label, code?, remaining?, notice?, script?: { text, error }, onExpire? }
    function show(id, data) {
      ensure();
      const node = el('div', 'row');
      const row = { node, timer: null, script: el('div', 'note') };
      if (data.label) node.append(el('div', 'label', data.label));
      if (data.code) {
        const spaced = data.code.replace(/^(\d{3,4})(\d{3,4})$/, '$1 $2');
        const code = el('button', 'code', spaced);
        code.title = '클릭하면 복사';
        const meta = el('div', 'meta');
        let left = data.remaining;
        const tick = () => {
          meta.textContent = `${left}초`;
        };
        tick();
        code.addEventListener('click', async () => {
          try {
            await navigator.clipboard.writeText(data.code);
            meta.textContent = '복사했습니다';
          } catch {
            meta.textContent = '복사하지 못했습니다';
          }
        });
        node.append(code, meta);
        row.timer = setInterval(() => {
          left -= 1;
          if (left > 0) return tick();
          clearInterval(row.timer);
          data.onExpire?.();
        }, 1000);
      }
      if (data.notice) node.append(el('div', 'note', data.notice));
      node.append(row.script);

      // 이미 떠 있던 줄이면 같은 자리에서 바꿔 끼운다 (코드가 갱신될 때 순서가 바뀌지 않게).
      const previous = rows.get(id);
      if (previous) {
        clearInterval(previous.timer);
        previous.node.replaceWith(node);
      } else {
        list.append(node);
      }
      rows.set(id, row);
      setScript(id, data.script);
      sync();
    }

    function clear() {
      for (const id of [...rows.keys()]) remove(id);
    }

    return { show, setScript, remove, clear };
  })();

  // --- 규칙 처리 ---

  // 판정 조건이 거짓이면 화면이 바뀔 때마다 다시 확인한다. 처음 몇 번은 바로, 그 뒤로는 간격을 둔다.
  const FAST_CHECKS = 20;
  const SLOW_CHECK_MS = 2000;

  let href = null;
  let generation = 0; // 주소가 바뀌면 올려서, 늦게 도착한 응답을 버린다.
  let rules = [];
  const states = new Map(); // ruleId → 아래 stateOf 참고

  function stateOf(rule) {
    if (!states.has(rule.id)) {
      states.set(rule.id, {
        active: false, // 규칙이 지금 동작 중인지 (코드 표시 중)
        busy: false,
        checks: 0,
        lastCheck: 0,
        retry: null, // 판정 조건 재확인 타이머
        runTimer: null, // 반복 실행 타이머
        notice: undefined,
        script: null, // 마지막 스크립트 실행 결과 { text, error }
      });
    }
    return states.get(rule.id);
  }

  function selectorPresent(rule) {
    if (!rule.selector) return true;
    try {
      return !!document.querySelector(rule.selector);
    } catch {
      return false;
    }
  }

  function deactivate(rule) {
    const state = stateOf(rule);
    clearTimeout(state.runTimer);
    state.runTimer = null;
    state.active = false;
    state.script = null;
    overlay.remove(rule.id);
  }

  function render(rule, res) {
    const state = stateOf(rule);
    if (res.status === 'display') {
      overlay.show(rule.id, {
        label: res.label,
        code: res.code,
        remaining: res.remaining,
        notice: state.notice,
        script: state.script,
        onExpire: () => refreshCode(rule),
      });
    } else if (res.status === 'locked') {
      overlay.show(rule.id, { label: 'OTP 잠김', notice: '확장 아이콘을 눌러 잠금을 해제하세요' });
    } else {
      overlay.show(rule.id, { label: 'OTP', script: { text: res.message ?? res.error ?? '알 수 없는 오류', error: true } });
    }
  }

  // 표시 중인 코드가 만료되면 새 코드로 바꾼다. 판정 조건은 다시 확인하지 않는다.
  async function refreshCode(rule) {
    const mine = generation;
    const res = await send({ type: 'trigger', ruleId: rule.id, displayOnly: true });
    if (!res || mine !== generation || !stateOf(rule).active) return;
    render(rule, res);
  }

  function setScript(rule, text, error) {
    const state = stateOf(rule);
    if (state.script?.text === text) return;
    state.script = { text, error };
    overlay.setScript(rule.id, state.script);
  }

  // 사용자 JS 실행을 요청한다. 반복 실행이면 응답을 받은 뒤 간격만큼 쉬고 다시 요청한다.
  async function runScript(rule, repeated) {
    const state = stateOf(rule);
    const mine = generation;
    const res = await send({ type: 'run', ruleId: rule.id, repeated });
    if (!res || mine !== generation || !state.active) return;
    if (res.status === 'locked') {
      render(rule, res);
      return;
    }
    if (res.status === 'ok') {
      setScript(rule, rule.repeatMs ? `스크립트 반복 실행 중 (${rule.repeatMs}ms)` : '스크립트를 실행했습니다', false);
    } else {
      setScript(rule, `스크립트 오류: ${res.message ?? res.error ?? res.status}`, true);
    }
    if (rule.repeatMs) state.runTimer = setTimeout(() => runScript(rule, true), rule.repeatMs);
  }

  async function fire(rule) {
    const state = stateOf(rule);
    const mine = generation;
    state.busy = true;
    state.checks += 1;
    state.lastCheck = Date.now();
    const res = await send({ type: 'trigger', ruleId: rule.id });
    state.busy = false;
    if (!res || mine !== generation) return;
    // 판정 조건이 아직 거짓: 이 규칙은 동작하지 않는다. 화면이 바뀌면 scan 이 다시 확인한다.
    if (res.status === 'unmet' || res.status === 'nomatch') {
      overlay.remove(rule.id);
      return;
    }
    if (res.status === 'condition-error') {
      overlay.show(rule.id, { label: 'OTP', script: { text: `판정 조건 오류: ${res.message}`, error: true } });
      return;
    }
    state.active = true;
    state.notice = res.notice;
    render(rule, res);
    if (res.status === 'display' && rule.autoRun && res.canRun) runScript(rule, false);
  }

  function scan() {
    for (const rule of rules) {
      const state = stateOf(rule);
      if (!selectorPresent(rule)) {
        deactivate(rule);
        continue;
      }
      if (state.active || state.busy) continue;
      const wait = state.checks >= FAST_CHECKS ? SLOW_CHECK_MS - (Date.now() - state.lastCheck) : 0;
      if (wait > 0) {
        clearTimeout(state.retry);
        state.retry = setTimeout(scan, wait);
        continue;
      }
      fire(rule);
    }
  }

  let scanTimer = null;
  const observer = new MutationObserver(() => {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(scan, 300);
  });

  async function refresh() {
    href = location.href;
    const mine = ++generation;
    observer.disconnect();
    overlay.clear();
    for (const state of states.values()) {
      clearTimeout(state.retry);
      clearTimeout(state.runTimer);
    }
    states.clear();
    rules = [];
    const res = await send({ type: 'page' });
    if (mine !== generation) return;
    rules = res?.rules ?? [];
    // 요소나 글자가 나중에 나타나는 경우를 위해 화면 변화를 지켜본다.
    if (rules.some((r) => r.selector || r.hasCondition)) {
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ['class', 'style', 'hidden'],
      });
    }
    scan();
  }

  // 팝업에서 잠금을 풀면 다시 확인한다.
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === 'recheck') refresh();
  });

  // 페이지를 새로 읽지 않고 주소만 바꾸는 사이트(SPA)를 위해 주소 변화를 지켜본다.
  setInterval(() => {
    if (location.href !== href) refresh();
  }, 500);

  refresh();
})();
