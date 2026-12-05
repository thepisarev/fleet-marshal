import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, pop, ease, qb} from './theme.js';
import {Backdrop, Caption, Chip} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {agentById} from './Machines.jsx';

// Who works where, with a role the viewer can read.
const NODES = {
  claude: {x: 330, y: 330, machine: 'MacBook', role: 'PLANS', id: 'claude'},
  codex: {x: 960, y: 330, machine: 'Home server', role: 'BUILDS', id: 'codex'},
  gemini: {x: 1590, y: 330, machine: 'VPS', role: 'REVIEWS', id: 'gemini'},
  marshal: {x: 960, y: 760},
};

const STEP = 42;
const STEPS = [
  {from: 'marshal', to: 'claude', text: 'Task: CSV export', cap: 'Marshal hands out the work.', acc: ['Marshal']},
  {from: 'claude', to: 'codex', text: 'Plan → build it', cap: 'Claude plans. Codex builds.', acc: ['plans.', 'builds.']},
  {from: 'codex', to: 'gemini', text: 'Review this diff', cap: 'Gemini reviews.', acc: ['reviews.']},
  {from: 'gemini', to: 'claude', text: 'Approved ✓', cap: 'They talk to each other.', acc: ['talk'], color: C.teal},
  {from: 'claude', to: 'marshal', text: 'Patch ready ✓', cap: 'One task in. A verified patch out.', acc: ['verified'], color: C.teal},
].map((s, i) => ({...s, at: 12 + i * STEP}));

const ctrl = (a, b) => ({x: (a.x + b.x) / 2, y: Math.min(a.y, b.y) - (Math.abs(a.x - b.x) > 300 ? 170 : 0) + (a.y === b.y ? 0 : 0)});

const pathD = (a, b) => {
  const c = ctrl(a, b);
  return `M${a.x},${a.y} Q${c.x},${c.y} ${b.x},${b.y}`;
};

const AgentCard = ({n, active, appear}) => {
  const a = agentById(n.id);
  return (
    <div
      style={{
        position: 'absolute',
        left: n.x - 210,
        top: n.y - 150,
        width: 420,
        height: 300,
        borderRadius: 30,
        background: `linear-gradient(160deg, ${C.panel2}, ${C.panel})`,
        border: `2px solid ${active ? C.teal : 'rgba(255,255,255,0.10)'}`,
        boxShadow: `0 40px 80px rgba(0,0,0,0.55), 0 0 ${active * 90}px ${C.teal}66`,
        transform: `scale(${(0.85 + 0.15 * appear) * (1 + active * 0.04)})`,
        opacity: appear,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 12,
      }}
    >
      <div style={{fontFamily: MONO, fontSize: 22, color: C.dim}}>{n.machine}</div>
      <Chip agent={a} size={120} glow={0.4 + active} />
      <div style={{fontFamily: SANS, fontSize: 32, fontWeight: 800, color: C.text}}>{a.name}</div>
      <div style={{fontFamily: SANS, fontSize: 20, fontWeight: 800, letterSpacing: 3, color: active ? C.teal : C.dim}}>{n.role}</div>
    </div>
  );
};

export const S4Relay = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const cur = STEPS.filter((s) => frame >= s.at).slice(-1)[0];
  const activeOf = (key) => {
    const s = STEPS.find((st) => st.to === key && frame >= st.at + 22 && frame < st.at + STEP + 10);
    return s ? 1 : 0;
  };
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.1} glowY={40} />
      <svg width="1920" height="1080" style={{position: 'absolute'}}>
        {STEPS.map((s, i) => {
          const a = NODES[s.from];
          const b = NODES[s.to];
          const p = ease(frame, s.at, s.at + 24);
          if (frame < s.at) return null;
          return (
            <path
              key={i}
              d={pathD(a, b)}
              fill="none"
              stroke={s.color || C.amber}
              strokeOpacity="0.5"
              strokeWidth="4"
              strokeLinecap="round"
              pathLength="1"
              strokeDasharray="1"
              strokeDashoffset={1 - p}
            />
          );
        })}
      </svg>

      {['claude', 'codex', 'gemini'].map((k, i) => (
        <AgentCard key={k} n={NODES[k]} active={activeOf(k)} appear={pop(frame, fps, i * 4)} />
      ))}

      {/* Marshal coordinator */}
      <div
        style={{
          position: 'absolute',
          left: NODES.marshal.x - 120,
          top: NODES.marshal.y - 110,
          width: 240,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          transform: `scale(${pop(frame, fps, 6) * (1 + activeOf('marshal') * 0.08)})`,
        }}
      >
        <Mark size={150} glow={1 + activeOf('marshal') * 1.5} />
        <div style={{marginTop: 8, fontFamily: SANS, fontSize: 30, fontWeight: 800, color: C.text}}>Marshal</div>
      </div>

      {/* Messages */}
      {STEPS.map((s, i) => {
        const t = ease(frame, s.at, s.at + 24);
        if (frame < s.at || frame > s.at + 32) return null;
        const a = NODES[s.from];
        const b = NODES[s.to];
        const p = qb(a, ctrl(a, b), b, t);
        const col = s.color || C.amber;
        return (
          <div
            key={i}
            style={{
              position: 'absolute',
              left: p.x,
              top: p.y,
              transform: `translate(-50%, -50%) scale(${pop(frame, fps, s.at, {damping: 12})})`,
              fontFamily: SANS,
              fontWeight: 800,
              fontSize: 28,
              color: '#0B0F15',
              background: col,
              padding: '14px 26px',
              borderRadius: 999,
              boxShadow: `0 0 50px ${col}aa`,
              whiteSpace: 'nowrap',
              opacity: frame > s.at + 26 ? Math.max(0, 1 - (frame - s.at - 26) / 6) : 1,
            }}
          >
            ✉ {s.text}
          </div>
        );
      })}

      {/* Step dots */}
      <div style={{position: 'absolute', right: 110, bottom: 96, display: 'flex', gap: 12}}>
        {STEPS.map((s, i) => (
          <div key={i} style={{width: 16, height: 16, borderRadius: 8, background: frame >= s.at ? C.teal : 'rgba(255,255,255,0.15)'}} />
        ))}
      </div>

      {cur ? <Caption key={cur.at} text={cur.cap} from={cur.at} accent={cur.acc} x={120} y={950} size={60} /> : null}
    </AbsoluteFill>
  );
};
