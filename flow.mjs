export const isFlow = name => /^mcp__\w*flow__/i.test(name || '');
// Flow 내 업무: Claude Code 에 연결된 Flow MCP 도구를 한 번만 부른다. 결과는 도구 응답에서 바로 읽고, 호출 수도 실제로 부른 만큼 센다.
import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';

const pick = t => ({ title: String(t.title || ''), project: String(t.project || ''), status: String(t.status || ''), end: String(t.endDate || ''), link: /^https:\/\/flow\.team\//.test(t.link) ? t.link : '' });
export function worklist(text) {
  let j; try { j = JSON.parse(text); } catch { throw new Error('Flow 응답을 읽지 못했어요'); }
  if (j.code) throw new Error(j.message || j.code);
  const g = j.groups; if (!g) throw new Error('Flow 응답에 업무 목록이 없어요');
  const all = k => g[k] || [], stale = all('overdue').filter(t => t.stale);
  return { overdue: all('overdue').filter(t => !t.stale).map(pick), due: all('dueLater').map(pick), doing: all('inProgressNoDue').map(pick), waiting: all('waitingNoDue').map(pick), stale: stale.map(pick) };
}
export function flowCheck(tool, { bin = 'claude', ms = 60000, onCall = () => {} } = {}) {
  return new Promise((ok, no) => {
    const t0 = Date.now(); let calls = 0, id = '', buf = '', done = false;
    const p = spawn(bin, ['-p', `ToolSearch 로 "select:${tool}" 를 불러온 뒤 그 도구를 {"groups":true,"format":"structured"} 로 딱 한 번만 불러. 그다음 "끝"이라고만 답해.`,
      '--model', 'sonnet', '--tools', 'ToolSearch', '--allowedTools', `ToolSearch,${tool}`, '--settings', '{"disableAllHooks":true}', '--no-session-persistence', '--output-format', 'stream-json', '--verbose'],
    { cwd: homedir(), stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, PATH: `${join(homedir(), '.local/bin')}:${process.env.PATH}`, MCP_CONNECTION_NONBLOCKING: '0', ENABLE_TOOL_SEARCH: 'true' } });
    const end = (err, tasks) => { if (done) return; done = true; clearTimeout(tm); p.kill(); err ? no(new Error(err.message + (calls ? ` (MCP ${calls}번 호출)` : ''))) : ok({ t: Date.now(), ms: Date.now() - t0, calls, tasks }); };
    const tm = setTimeout(() => end(new Error('Flow 응답이 1분 안에 오지 않았어요')), ms);
    p.on('error', () => end(new Error('Claude Code 를 실행하지 못했어요')));
    p.on('close', () => end(new Error(calls ? 'Flow 응답을 받지 못했어요' : 'Flow 도구를 부르지 못했어요. Claude 에 Flow 가 연결돼 있는지 확인해 주세요')));
    p.stdout.setEncoding('utf8');
    p.stdout.on('data', c => {
      buf += c; const L = buf.split('\n'); buf = L.pop();
      for (const l of L) {
        let d; try { d = JSON.parse(l); } catch { continue; }
        const bs = Array.isArray(d.message?.content) ? d.message.content : [];
        for (const b of bs) {
          if (b.type === 'tool_use' && b.name.startsWith('mcp__')) { calls++; id = b.id; onCall(); }
          if (b.type === 'tool_result' && id && b.tool_use_id === id) {
            const s = typeof b.content === 'string' ? b.content : (b.content || []).map(x => x.text || '').join('');
            try { end(null, worklist(s)); } catch (e) { end(e); }
          }
        }
      }
    });
  });
}
