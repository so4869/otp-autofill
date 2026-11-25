// 확장을 Chrome에 설치하지 않고 일반 웹 페이지에서 돌려 보기 위한 chrome.* 흉내.
// harness.html (팝업·설정 화면) 과 site.html (규칙이 걸린 가짜 로그인 페이지) 에서만 쓴다.
// 저장소는 localStorage / sessionStorage 로 대신해서 페이지를 옮겨 다녀도 상태가 이어진다.
(() => {
  const ID = 'harness';
  const base = `${location.origin}/extension/`;
  const params = new URLSearchParams(location.search);
  const kind = window.__senderKind || 'page';
  const listeners = [];
  const log = (window.__log = { tabsCreated: [], tabMessages: [], executed: [], optionsOpened: false });

  const area = (store) => ({
    async get(keys) {
      const out = {};
      for (const key of [].concat(keys)) {
        const raw = store.getItem(`ext:${key}`);
        if (raw !== null) out[key] = JSON.parse(raw);
      }
      return out;
    },
    async set(values) {
      for (const [key, value] of Object.entries(values)) store.setItem(`ext:${key}`, JSON.stringify(value));
    },
    async remove(keys) {
      for (const key of [].concat(keys)) store.removeItem(`ext:${key}`);
    },
    async setAccessLevel() {},
  });

  const sender = () =>
    kind === 'content'
      ? { id: ID, url: location.href, frameId: 0, tab: { id: 1, url: location.href } }
      : { id: ID, url: `${base}src/${params.get('page') || 'options'}.html` };

  const registered = () => JSON.parse(localStorage.getItem('harness:registered') || '[]');

  window.chrome = {
    runtime: {
      id: ID,
      getURL: (path) => base + path,
      onMessage: { addListener: (fn) => listeners.push(fn) },
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      sendMessage(msg) {
        return new Promise((resolve) => {
          let pending = false;
          for (const fn of listeners) {
            if (fn(structuredClone(msg), sender(), (res) => resolve(structuredClone(res))) === true) pending = true;
          }
          if (!pending) resolve(undefined);
        });
      },
      openOptionsPage() {
        log.optionsOpened = true;
      },
    },
    storage: { local: area(localStorage), session: area(sessionStorage) },
    tabs: {
      query: async () => [{ id: 1, url: params.get('tab') || 'https://github.com/sessions/two-factor/app' }],
      create: async (options) => void log.tabsCreated.push(options),
      sendMessage: async (_tabId, msg) => {
        log.tabMessages.push(msg);
        for (const fn of listeners) fn(msg, { id: ID }, () => {});
      },
    },
    scripting: {
      getRegisteredContentScripts: async () => registered(),
      unregisterContentScripts: async () => localStorage.setItem('harness:registered', '[]'),
      registerContentScripts: async (scripts) => localStorage.setItem('harness:registered', JSON.stringify(scripts)),
    },
  };

  // ?userscripts=off 로 "사용자 스크립트 허용"이 꺼진 상태를 흉내 낸다.
  if (params.get('userscripts') !== 'off') {
    window.chrome.userScripts = {
      getScripts: () => Promise.resolve([]),
      async execute({ js }) {
        log.executed.push(js[0].code);
        try {
          return [{ frameId: 0, result: await (0, eval)(js[0].code) }];
        } catch (error) {
          return [{ frameId: 0, error: String(error) }];
        }
      },
    };
  }
})();
