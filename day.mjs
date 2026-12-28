// 하루 기록: 지시 하나 = 일 하나(시작 · 승인 기다림 · 끝). 5시간 한도 기록과 예약 지시도 같은 파일에 둔다.
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const DAY = 86400e3, KEEP = 60 * DAY, LATE = 3600e3;
const near = (a, b) => Math.abs(a - b) < 120e3; // 갱신 시각은 조회할 때마다 조금씩 다르게 온다

// 최근 40분 속도로 갱신 전에 한도가 끝나는지 본다. out = 끝나는 시각(갱신 전에 안 끝나면 null), few = 기록이 아직 모자람
export function forecast(use, now) {
  const last = use[use.length - 1];
  if (!last || now - last.t > 20 * 60e3 || last.reset <= now) return null;
  const first = use.find(u => near(u.reset, last.reset) && u.t >= last.t - 40 * 60e3), span = last.t - first.t;
  if (span < 10 * 60e3) return { left: last.left, reset: last.reset, out: null, few: true };
  const rate = (first.left - last.left) / span, out = rate > 0 ? last.t + last.left / rate : Infinity;
  return { left: last.left, reset: last.reset, out: out < last.reset ? Math.max(now, Math.round(out)) : null, few: false };
}

export function createDay({ file = '', now = () => Date.now(), send = async () => {}, onChange = () => {} } = {}) {
  let d = { jobs: [], use: [], queue: [], flow: {} }, v = 1, busy = false;
  if (file) try { d = { ...d, ...JSON.parse(readFileSync(file, 'utf8')) }; } catch (e) { if (e.code !== 'ENOENT') console.error('[day] 기록을 읽지 못해 새로 시작', e.message); }
  const save = () => {
    v++;
    if (file) try { writeFileSync(file + '.tmp', JSON.stringify(d), { mode: 0o600 }); renameSync(file + '.tmp', file); } catch (e) { console.error('[day]', e.message); }
  };
  const close = (j, end) => { j.t1 = now(); j.end = end; const a = j.appr[j.appr.length - 1]; if (a && !a[1]) a[1] = j.t1; };

  // 세션 상태가 바뀔 때마다 부른다. 바뀐 것이 없으면 쓰지 않는다.
  function track(sessions) {
    let ch = false;
    for (const s of sessions) {
      const on = s.status === 'run' || s.status === 'appr';
      let j = d.jobs.findLast(x => x.sid === s.id);
      if (!on) { if (j && !j.t1) { close(j, s.status === 'done' ? 'done' : 'stop'); ch = true; } continue; }
      if (!j || j.t0 !== s.since) {
        if (j && !j.t1) close(j, 'stop');
        j = { sid: s.id, tmux: s.tmux || '', dir: s.dir || '', q: String(s.prompt || '').slice(0, 300), t0: s.since, t1: null, end: '', appr: [] };
        d.jobs.push(j); ch = true;
      } else if (j.t1) { j.t1 = null; j.end = ''; ch = true; } // 백그라운드 작업이 끝나 같은 지시를 이어서 한다
      if (s.tmux && j.tmux !== s.tmux) { j.tmux = s.tmux; ch = true; }
      const a = j.appr[j.appr.length - 1];
      if (s.status === 'appr' && (!a || a[1])) { j.appr.push([now(), null]); ch = true; }
      else if (s.status !== 'appr' && a && !a[1]) { a[1] = now(); ch = true; }
    }
    const ids = new Set(sessions.map(s => s.id));
    for (const j of d.jobs) if (!j.t1 && !ids.has(j.sid)) { close(j, 'stop'); ch = true; }
    if (ch) { d.jobs = d.jobs.filter(j => !j.t1 || j.t1 > now() - KEEP); save(); }
    return ch;
  }

  function sample(limits) {
    const l = (limits || []).find(x => x.label === '5시간'), reset = l && Date.parse(l.resets_at);
    if (!reset) return;
    d.use = d.use.filter(u => u.t > now() - 2 * DAY);
    d.use.push({ t: now(), left: Math.max(0, Math.round((100 - l.used) * 10) / 10), reset });
    save(); onChange();
  }

  // Flow MCP 호출 수: 이 서버에서 부른 것만 날짜별로 센다(작아서 지우지 않는다)
  function flowCall() {
    const t = new Date(now()), k = `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`;
    d.flow[k] = (d.flow[k] || 0) + 1; save();
  }

  function add(items, at) {
    if (!Array.isArray(items) || !items.length || items.length > 20) throw new Error('받을 세션을 골라 주세요');
    if (!Number.isFinite(at) || at < now() - 60e3 || at > now() + 14 * DAY) throw new Error('예약 시각은 지금부터 14일 안이어야 해요');
    if (d.queue.length + items.length > 100) throw new Error('예약이 너무 많아요');
    for (const i of items) {
      if (!i || !i.session || !String(i.text || '').trim()) throw new Error('빈 메시지');
      if (String(i.text).length > 8000) throw new Error('너무 깁니다');
    }
    for (const i of items) d.queue.push({ id: randomBytes(6).toString('hex'), sid: i.session, tmux: i.tmux || '', text: String(i.text).trim(), at, err: '' });
    d.queue.sort((a, b) => a.at - b.at); save(); onChange();
  }
  function cancel(id) {
    const n = d.queue.length; d.queue = d.queue.filter(q => q.id !== id);
    if (d.queue.length === n) throw new Error('이미 보냈거나 없는 예약이에요');
    save(); onChange();
  }
  // 때가 된 예약을 보낸다. 승인 창에 글자가 들어가면 안 되므로 승인 대기 중이면 기다린다. 1시간 넘게 늦으면 보내지 않고 알린다.
  async function tick(sessions) {
    if (busy) return; busy = true;
    try {
      for (const q of d.queue.filter(x => !x.err && x.at <= now())) {
        const s = sessions().find(x => x.id === q.sid) || sessions().find(x => q.tmux && x.tmux === q.tmux); // 세션을 다시 켜면 id 는 바뀌고 tmux 이름은 남는다
        if (now() - q.at > LATE) q.err = '1시간 넘게 늦어져 보내지 않았어요';
        else if (!s) q.err = '세션이 없어서 보내지 못했어요';
        else if (s.status === 'appr') continue;
        else {
          if (!d.queue.includes(q)) continue;               // 기다리는 사이 취소됨
          d.queue = d.queue.filter(x => x !== q); save();   // 먼저 지우고 보낸다: 도중에 꺼져도 두 번 보내지 않는다
          try { await send(s.id, q.text); } catch (e) { q.err = e.message; d.queue.push(q); }
        }
        save(); onChange();
      }
    } finally { busy = false; }
  }
  const range = (from, to) => ({ jobs: d.jobs.filter(j => j.t0 < to && (j.t1 || now()) >= from), use: d.use.filter(u => u.t >= from && u.t < to), forecast: forecast(d.use, now()) });
  return { track, sample, add, cancel, tick, range, flowCall, flow: () => d.flow, queue: () => d.queue, version: () => v };
}
