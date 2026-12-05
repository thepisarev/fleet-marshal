import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';
import {Backdrop, Caption, Chip} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {agentById} from './Machines.jsx';

const TG = {bg: '#0E1621', in: '#182533', out: '#2B5278', btn: '#1E2C3A', hi: '#2F6EA5', text: '#F5F5F5', sub: '#8DA2B5'};

const LIMIT_HIT = 110;
const ASK = 168;
const TAP = 190;
const READY = 246;

// ---------- left: what you see ----------
const Bubble = ({side, children, color}) => (
  <div style={{display: 'flex', justifyContent: side === 'out' ? 'flex-end' : 'flex-start'}}>
    <div
      style={{
        maxWidth: 400,
        background: side === 'out' ? TG.out : TG.in,
        color: TG.text,
        fontFamily: SANS,
        fontSize: 22,
        lineHeight: 1.35,
        padding: '13px 18px',
        borderRadius: side === 'out' ? '18px 18px 6px 18px' : '18px 18px 18px 6px',
        borderLeft: color ? `4px solid ${color}` : 'none',
      }}
    >
      {children}
    </div>
  </div>
);

const Btn = ({children, hot}) => (
  <div style={{flex: 1, height: 48, borderRadius: 12, background: hot ? TG.hi : TG.btn, color: TG.text, fontFamily: SANS, fontWeight: 700, fontSize: 20, display: 'flex', alignItems: 'center', justifyContent: 'center', boxShadow: hot ? `0 0 24px ${TG.hi}` : 'none', transform: `scale(${hot ? 0.95 : 1})`}}>
    {children}
  </div>
);

const Chat = ({frame, fps}) => {
  const msgs = [
    {at: 8, el: <Bubble side="out">Ship the CSV export by tonight.</Bubble>},
    {at: 30, el: <Bubble side="in">On it. 6 agents on 3 machines. I'll ping you only if I need you.</Bubble>},
    {at: LIMIT_HIT + 6, el: <Bubble side="in" color={C.violet}>Claude hit its limit — moved its work to Codex. No action needed.</Bubble>},
    {at: ASK, el: (
      <div style={{background: TG.in, borderRadius: 18, padding: '14px 16px', borderLeft: `4px solid ${C.amber}`}}>
        <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 21, color: C.amber}}>❓ One question</div>
        <div style={{fontFamily: SANS, fontSize: 22, color: TG.text, marginTop: 6}}>Keep the header row in an empty export?</div>
        <div style={{display: 'flex', gap: 8, marginTop: 12}}>
          <Btn hot={frame >= TAP && frame < TAP + 8}>Yes</Btn>
          <Btn>No</Btn>
        </div>
      </div>
    )},
    {at: TAP + 8, el: <Bubble side="out">Yes</Bubble>},
    {at: READY, el: (
      <div style={{background: TG.in, borderRadius: 18, padding: '14px 16px', borderLeft: `4px solid ${C.teal}`}}>
        <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 22, color: C.teal}}>✅ Patch ready</div>
        <div style={{fontFamily: MONO, fontSize: 19, color: TG.text, marginTop: 6}}>
          <span style={{color: C.teal}}>+42</span> <span style={{color: C.red}}>−7</span> · 3 files · tests passed
        </div>
        <div style={{display: 'flex', gap: 8, marginTop: 12}}>
          <Btn>Show result</Btn>
          <Btn>Files</Btn>
        </div>
      </div>
    )},
  ];
  const visible = msgs.filter((m) => frame >= m.at);
  // keep the latest messages; older ones scroll away
  const tail = visible.slice(-5);
  return (
    <div style={{position: 'absolute', left: 18, right: 18, bottom: 24, display: 'flex', flexDirection: 'column', gap: 14}}>
      {tail.map((m) => {
        const a = pop(frame, fps, m.at, {damping: 15, stiffness: 220});
        return (
          <div key={m.at} style={{opacity: a, transform: `translateY(${(1 - a) * 30}px)`}}>
            {m.el}
          </div>
        );
      })}
    </div>
  );
};

// ---------- right: what the Marshal handles ----------
const ROWS = [
  {name: 'MacBook', agents: [
    {id: 'claude', task: 'Plan', start: 40, end: 999, limitAt: LIMIT_HIT},
    {id: 'gemini', task: 'Docs', start: 48, end: 150},
  ], queue: []},
  {name: 'Home server', agents: [
    {id: 'codex', task: 'Parser', start: 44, end: 120, next: {task: 'Plan', start: LIMIT_HIT + 8, end: 230, moved: true}},
    {id: 'deepseek', task: 'Schema', start: 52, end: 160},
  ], queue: [{t: 'Fixtures', until: 160}]},
  {name: 'VPS', agents: [
    {id: 'kimi', task: 'Tests', start: 56, end: 140, next: {task: 'Lint', start: 142, end: 200}},
    {id: 'grok', task: 'Review', start: TAP + 10, end: 240},
  ], queue: [{t: 'Lint', until: 142}]},
];

const LIMITS = [
  {id: 'claude', to: 1.0, at: LIMIT_HIT},
  {id: 'codex', to: 0.92},
  {id: 'gemini', to: 0.84},
  {id: 'grok', to: 0.78},
  {id: 'deepseek', to: 0.88},
  {id: 'kimi', to: 0.9},
];

const LOG = [
  {at: 34, t: 'split "CSV export" into 6 jobs'},
  {at: 42, t: 'Plan → Claude @ MacBook'},
  {at: 46, t: 'Parser → Codex @ Home server'},
  {at: 58, t: 'Lint queued @ VPS (no free slot)'},
  {at: LIMIT_HIT, t: 'Claude usage 100% — paused', c: C.red},
  {at: LIMIT_HIT + 8, t: 'Plan rerouted → Codex @ Home server', c: C.violet},
  {at: 142, t: 'Lint started @ VPS (slot freed)'},
  {at: ASK - 4, t: 'question for owner — waiting', c: C.amber},
  {at: TAP + 10, t: 'owner answered — Review → Grok @ VPS'},
  {at: READY - 6, t: 'all jobs done — tests passed ✓', c: C.teal},
];

const stamp = (f) => {
  const m = 14 * 60 + 1 + Math.floor(f / 6);
  return `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
};

const AgentTile = ({ag, frame}) => {
  const a = agentById(ag.id);
  let task = ag.task;
  let start = ag.start;
  let end = ag.end;
  let moved = false;
  if (ag.next && frame >= ag.next.start) {
    task = ag.next.task;
    start = ag.next.start;
    end = ag.next.end;
    moved = ag.next.moved;
  }
  const limited = ag.limitAt && frame >= ag.limitAt;
  const prog = ease(frame, start, end);
  let status = 'idle';
  let col = C.dim;
  if (limited) {
    status = 'limit · paused';
    col = C.red;
  } else if (frame >= start && prog < 1) {
    status = moved ? 'running · moved here' : 'running';
    col = moved ? C.violet : C.amber;
  } else if (prog >= 1) {
    status = 'done ✓';
    col = C.teal;
  }
  return (
    <div style={{width: 330, height: 108, borderRadius: 18, background: C.panel2, border: `1.5px solid ${col}55`, display: 'flex', alignItems: 'center', gap: 14, padding: '0 16px', boxSizing: 'border-box', opacity: limited ? 0.7 : 1}}>
      <Chip agent={a} size={62} glow={status.startsWith('running') ? 0.6 : 0.1} />
      <div style={{flex: 1}}>
        <div style={{display: 'flex', justifyContent: 'space-between', fontFamily: SANS, fontSize: 20, fontWeight: 800, color: C.text}}>
          <span>{a.name}</span>
          <span style={{fontFamily: MONO, fontSize: 17, color: C.dim}}>{frame >= start ? task : ''}</span>
        </div>
        <div style={{fontFamily: MONO, fontSize: 16, color: col, marginTop: 4}}>{status}</div>
        <div style={{marginTop: 8, height: 7, borderRadius: 4, background: 'rgba(255,255,255,0.07)', overflow: 'hidden'}}>
          <div style={{width: `${(limited ? 0.4 : prog) * 100}%`, height: '100%', background: col}} />
        </div>
      </div>
    </div>
  );
};

const Dashboard = ({frame, fps}) => (
  <div style={{position: 'absolute', left: 760, top: 120, width: 1110, height: 900, borderRadius: 28, background: 'rgba(16,22,30,0.92)', border: '1.5px solid rgba(94,240,207,0.25)', boxShadow: `0 40px 100px rgba(0,0,0,0.6), 0 0 80px ${C.teal}18`, overflow: 'hidden'}}>
    <div style={{display: 'flex', alignItems: 'center', gap: 14, padding: '18px 26px', borderBottom: '1px solid rgba(255,255,255,0.07)'}}>
      <Mark size={44} glow={0.8} />
      <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 26, color: C.text}}>Marshal</div>
      <div style={{fontFamily: MONO, fontSize: 18, color: C.dim}}>fleet · 3 machines · 6 agents</div>
      <div style={{marginLeft: 'auto', fontFamily: MONO, fontSize: 20, color: C.teal}}>● live {stamp(frame)}</div>
    </div>
    {/* limits */}
    <div style={{display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap: 14, padding: '18px 26px 6px'}}>
      {LIMITS.map((l, i) => {
        const v = l.at ? (frame < l.at ? ease(frame, 30, l.at, 0.3, 0.97) : 1) : ease(frame, 30, 230, 0.25, l.to);
        const full = v >= 0.999;
        return (
          <div key={l.id}>
            <div style={{display: 'flex', alignItems: 'center', gap: 8, fontFamily: MONO, fontSize: 16, color: full ? C.red : C.dim}}>
              <Chip agent={agentById(l.id)} size={30} />
              {Math.round(v * 100)}%
            </div>
            <div style={{marginTop: 6, height: 8, borderRadius: 4, background: 'rgba(255,255,255,0.07)', overflow: 'hidden'}}>
              <div style={{width: `${v * 100}%`, height: '100%', background: full ? C.red : `linear-gradient(90deg, ${C.teal2}, ${C.teal})`}} />
            </div>
          </div>
        );
      })}
    </div>
    <div style={{padding: '2px 26px', fontFamily: SANS, fontSize: 15, fontWeight: 700, letterSpacing: 2, color: C.dim}}>SUBSCRIPTION LIMITS — USED TO THE MAX</div>
    {/* machines */}
    <div style={{display: 'flex', flexDirection: 'column', gap: 14, padding: '16px 26px'}}>
      {ROWS.map((r, ri) => (
        <div key={r.name} style={{display: 'flex', alignItems: 'center', gap: 16, opacity: pop(frame, fps, 4 + ri * 4)}}>
          <div style={{width: 150, fontFamily: MONO, fontSize: 20, color: C.text}}>{r.name}</div>
          {r.agents.map((ag) => (
            <AgentTile key={ag.id} ag={ag} frame={frame} />
          ))}
          <div style={{display: 'flex', flexDirection: 'column', gap: 6, width: 110}}>
            <div style={{fontFamily: SANS, fontSize: 13, fontWeight: 700, letterSpacing: 2, color: C.dim}}>QUEUE</div>
            {r.queue.filter((q) => frame >= 50 && frame < q.until).map((q) => (
              <div key={q.t} style={{fontFamily: SANS, fontWeight: 700, fontSize: 16, color: C.amber, background: `${C.amber}22`, border: `1px solid ${C.amber}66`, borderRadius: 8, padding: '4px 8px'}}>{q.t}</div>
            ))}
            {r.queue.filter((q) => frame >= 50 && frame < q.until).length === 0 ? <div style={{fontFamily: MONO, fontSize: 15, color: C.dim}}>empty</div> : null}
          </div>
        </div>
      ))}
    </div>
    {/* log */}
    <div style={{position: 'absolute', left: 26, right: 26, bottom: 18, height: 200, borderRadius: 16, background: '#0B0F15', padding: '12px 18px', boxSizing: 'border-box', overflow: 'hidden'}}>
      <div style={{fontFamily: SANS, fontSize: 14, fontWeight: 700, letterSpacing: 2, color: C.dim, marginBottom: 6}}>EVENT LOG</div>
      {LOG.filter((l) => frame >= l.at).slice(-5).map((l) => (
        <div key={l.at} style={{fontFamily: MONO, fontSize: 19, color: l.c || '#C9D1D9', lineHeight: 1.5, opacity: ease(frame, l.at, l.at + 6)}}>
          <span style={{color: C.dim}}>{stamp(l.at)}</span> {l.t}
        </div>
      ))}
    </div>
  </div>
);

export const S4Split = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const phone = pop(frame, fps, 0, {damping: 16, stiffness: 150});
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.1} glowX={70} />
      <div style={{position: 'absolute', left: 90, top: 46, fontFamily: SANS, fontWeight: 800, fontSize: 24, letterSpacing: 3, color: C.dim}}>WHAT YOU SEE</div>
      <div style={{position: 'absolute', left: 760, top: 46, fontFamily: SANS, fontWeight: 800, fontSize: 24, letterSpacing: 3, color: C.teal}}>WHAT THE MARSHAL HANDLES</div>
      {/* phone */}
      <div style={{position: 'absolute', left: 90, top: 100, width: 610, height: 820, borderRadius: 56, background: '#05070A', border: '3px solid #2A333D', boxShadow: '0 50px 100px rgba(0,0,0,0.7)', transform: `translateY(${(1 - phone) * 600}px)`, overflow: 'hidden'}}>
        <div style={{position: 'absolute', inset: 12, borderRadius: 46, background: TG.bg, overflow: 'hidden'}}>
          <div style={{height: 86, display: 'flex', alignItems: 'center', gap: 14, padding: '18px 22px 0', background: '#17212B'}}>
            <div style={{width: 48, height: 48, borderRadius: 24, background: '#0B0F15', display: 'flex', alignItems: 'center', justifyContent: 'center'}}>
              <Mark size={36} glow={0.3} />
            </div>
            <div>
              <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 23, color: TG.text}}>Marshal</div>
              <div style={{fontFamily: SANS, fontSize: 16, color: '#6AB2F2'}}>{frame > 30 && frame < READY ? 'running 6 agents…' : 'online'}</div>
            </div>
          </div>
          <Chat frame={frame} fps={fps} />
        </div>
      </div>
      <div style={{opacity: pop(frame, fps, 10), transform: `translateX(${(1 - pop(frame, fps, 10)) * 120}px)`}}>
        <Dashboard frame={frame} fps={fps} />
      </div>
      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.9) 0%, transparent 14%)'}} />
      {frame < 60 ? (
        <Caption text="You talk to one Marshal." from={2} accent={['Marshal.']} x={90} y={975} size={50} />
      ) : frame < LIMIT_HIT ? (
        <Caption text="It runs the whole fleet for you." from={60} accent={['whole', 'fleet']} x={90} y={975} size={50} />
      ) : frame < ASK ? (
        <Caption text="Limits, queues, switching models — handled." from={LIMIT_HIT} accent={['handled.']} x={90} y={975} size={50} />
      ) : frame < READY ? (
        <Caption text="You only answer what matters." from={ASK} accent={['matters.']} x={90} y={975} size={50} />
      ) : (
        <Caption text="You get one answer." from={READY} accent={['one']} x={90} y={975} size={50} />
      )}
    </AbsoluteFill>
  );
};
