import React from 'react';
import {C, SANS, MONO, AGENTS} from './theme.js';
import {Chip} from './parts.jsx';

const A = Object.fromEntries(AGENTS.map((a) => [a.id, a]));

export const MACHINES = [
  {name: 'MacBook', kind: 'laptop', x: 230, y: 700, slots: ['claude', 'codex', 'gemini', 'kimi']},
  {name: 'Home server', kind: 'server', x: 770, y: 700, slots: ['codex', 'deepseek', 'qwen', 'claude']},
  {name: 'VPS', kind: 'vps', x: 1310, y: 700, slots: ['grok', 'opencode', 'gemini', 'codex']},
];
export const CARD_W = 380;
export const CARD_H = 230;
export const slotPos = (m, k) => ({x: m.x + 34 + k * 82 + 34, y: m.y + 112 + 34});
export const agentById = (id) => A[id];

const Icon = ({kind}) => {
  const s = {stroke: C.teal, strokeWidth: 2.4, fill: 'none', strokeLinecap: 'round', strokeLinejoin: 'round'};
  if (kind === 'laptop')
    return (
      <svg width="40" height="40" viewBox="0 0 40 40">
        <rect x="8" y="9" width="24" height="16" rx="2" {...s} />
        <path d="M4 30h32" {...s} />
      </svg>
    );
  if (kind === 'server')
    return (
      <svg width="40" height="40" viewBox="0 0 40 40">
        <rect x="6" y="8" width="28" height="10" rx="2" {...s} />
        <rect x="6" y="22" width="28" height="10" rx="2" {...s} />
        <circle cx="11" cy="13" r="1.5" fill={C.teal} />
        <circle cx="11" cy="27" r="1.5" fill={C.teal} />
      </svg>
    );
  return (
    <svg width="40" height="40" viewBox="0 0 40 40">
      <path d="M9 8H5v24h4M31 8h4v24h-4" {...s} />
      <rect x="12" y="12" width="16" height="16" rx="2" {...s} />
    </svg>
  );
};

// fill(k) in [0,1] for each slot; load in [0,1]; done flashes 0..1
export const MachineCard = ({m, appear = 1, fill = () => 1, load = 0, done = 0, scale = 1, style}) => (
  <div
    style={{
      position: 'absolute',
      left: m.x,
      top: m.y,
      width: CARD_W,
      height: CARD_H,
      borderRadius: 26,
      background: `linear-gradient(160deg, ${C.panel2}, ${C.panel})`,
      border: `1.5px solid ${done > 0 ? `rgba(94,240,207,${0.25 + done * 0.6})` : 'rgba(255,255,255,0.10)'}`,
      boxShadow: `0 30px 70px rgba(0,0,0,0.55), 0 0 ${done * 60}px ${C.teal}66`,
      transform: `translateY(${(1 - appear) * 120}px) scale(${scale})`,
      transformOrigin: 'center top',
      opacity: appear,
      ...style,
    }}
  >
    <div style={{display: 'flex', alignItems: 'center', gap: 12, padding: '20px 24px 0'}}>
      <Icon kind={m.kind} />
      <div style={{fontFamily: MONO, fontSize: 26, color: C.text, fontWeight: 600}}>{m.name}</div>
      <div style={{marginLeft: 'auto', width: 10, height: 10, borderRadius: 5, background: C.teal, boxShadow: `0 0 12px ${C.teal}`}} />
    </div>
    <div style={{display: 'flex', gap: 14, padding: '22px 24px 0'}}>
      {m.slots.map((id, k) => {
        const f = fill(k);
        return (
          <div key={k} style={{width: 68, height: 68, borderRadius: 18, border: '1.5px dashed rgba(255,255,255,0.14)', position: 'relative'}}>
            {f > 0 ? (
              <Chip agent={A[id]} size={68} glow={0.4 * f} style={{position: 'absolute', left: -1.5, top: -1.5, transform: `scale(${f})`}} />
            ) : null}
          </div>
        );
      })}
    </div>
    <div style={{margin: '22px 24px 0', height: 8, borderRadius: 4, background: 'rgba(255,255,255,0.07)', overflow: 'hidden'}}>
      <div style={{width: `${load * 100}%`, height: '100%', background: `linear-gradient(90deg, ${C.teal2}, ${C.teal})`}} />
    </div>
  </div>
);

export const MachineLabel = ({text, x, y, opacity = 1}) => (
  <div style={{position: 'absolute', left: x, top: y, fontFamily: SANS, color: C.dim, fontSize: 20, fontWeight: 600, opacity}}>{text}</div>
);
