// chrome.storage.sync 는 항목 하나가 8KB, 전체가 약 100KB 로 제한된다.
// 그래서 동기화할 내용(JSON)을 여러 조각으로 나눠 넣고, 받을 때 다시 합친다.
//
//   meta      { v, rev, chunks, hash }   ← 조각 개수와 전체 내용의 SHA-256
//   c0, c1 …  JSON 글자열을 순서대로 자른 조각
//
// 다른 기기에서 온 변경은 조각이 한꺼번에 도착하지 않을 수 있어서, hash 가 맞을 때만 완성된 것으로 본다.

export const CHUNK_CHARS = 6000;
export const MAX_TOTAL_CHARS = 90_000;

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// payload 를 저장소에 넣을 항목들로 바꾼다. payload.rev 가 이 기록의 이름표다.
export async function pack(payload) {
  const json = JSON.stringify(payload);
  if (json.length > MAX_TOTAL_CHARS) {
    throw new Error('Chrome 동기화 용량(약 100KB)을 넘었습니다. 규칙의 JS를 줄이세요.');
  }
  const items = {};
  let chunks = 0;
  for (let i = 0; i < json.length; i += CHUNK_CHARS) items[`c${chunks++}`] = json.slice(i, i + CHUNK_CHARS);
  items.meta = { v: 1, rev: payload.rev, chunks, hash: await sha256Hex(json) };
  return items;
}

// 저장소의 전체 항목에서 payload 를 꺼낸다.
// 아무것도 없으면 null, 조각이 덜 도착했으면 { incomplete: true }.
export async function unpack(items) {
  const meta = items?.meta;
  if (!meta) return null;
  if (meta.v !== 1 || !Number.isInteger(meta.chunks) || meta.chunks < 1 || meta.chunks > 100) {
    throw new Error('알 수 없는 동기화 데이터 형식입니다');
  }
  let json = '';
  for (let i = 0; i < meta.chunks; i++) {
    const part = items[`c${i}`];
    if (typeof part !== 'string') return { incomplete: true };
    json += part;
  }
  if ((await sha256Hex(json)) !== meta.hash) return { incomplete: true };
  return JSON.parse(json);
}

// 새로 쓴 조각 수보다 뒤에 남아 있는 예전 조각의 이름들.
export function staleKeys(items, chunks) {
  return Object.keys(items ?? {}).filter((key) => /^c\d+$/.test(key) && Number(key.slice(1)) >= chunks);
}
