import React from 'react';
import {Img, staticFile} from 'remotion';
import {C, SANS, MONO} from './theme.js';
import {Chip} from './parts.jsx';
import {agentById} from './Machines.jsx';

// Three machines, each with a reason to exist.
export const BOXES = {
  laptop: {x: 90, y: 330, w: 540, name: 'Your laptop', role: 'WHERE YOU ARE', why: 'quick tasks · you can close it', icon: 'laptop', os: 'apple.svg'},
  muscle: {x: 690, y: 330, w: 540, name: 'Home server', role: 'THE MUSCLE', why: '32 cores · heavy builds & tests', icon: 'server', os: 'linux.svg'},
  vps: {x: 1290, y: 330, w: 540, name: 'VPS · $5/mo', role: 'ALWAYS ON', why: 'works 24/7 · nights & weekends', icon: 'vps', os: 'linux.svg'},
};
export const BOX_H = 560;
export const jobSlot = (key, n) => ({x: BOXES[key].x + 30 + 240, y: BOXES[key].y + 220 + n * 96 + 41});

const Icon = ({kind, color}) => {
  const s = {stroke: color, strokeWidth: 2.4, fill: 'none', strokeLinecap: 'round', strokeLinejoin: 'round'};
  if (kind === 'laptop')
    return (
      <svg width="64" height="64" viewBox="0 0 40 40">
        <rect x="8" y="9" width="24" height="16" rx="2" {...s} />
        <path d="M4 30h32" {...s} />
      </svg>
    );
  if (kind === 'server')
    return (
      <svg width="64" height="64" viewBox="0 0 40 40">
        <rect x="6" y="6" width="28" height="9" rx="2" {...s} />
        <rect x="6" y="17" width="28" height="9" rx="2" {...s} />
        <rect x="6" y="28" width="28" height="6" rx="2" {...s} />
        <circle cx="11" cy="10.5" r="1.4" fill={color} />
        <circle cx="11" cy="21.5" r="1.4" fill={color} />
      </svg>
    );
  return (
    <svg width="64" height="64" viewBox="0 0 40 40">
      <path d="M12 28h17a7 7 0 0 0 0-14 9 9 0 0 0-17 2 6 6 0 0 0 0 12z" {...s} />
    </svg>
  );
};

export const JobRow = ({job, prog, state}) => {
  const col = state === 'done' ? C.teal : state === 'offline' ? C.dim : C.amber;
  return (
    <div style={{width: 480, height: 82, borderRadius: 16, background: C.panel2, border: `1.5px solid ${col}55`, display: 'flex', alignItems: 'center', gap: 14, padding: '0 16px', boxSizing: 'border-box'}}>
      <Chip agent={agentById(job.agent)} size={50} glow={state === 'run' ? 0.5 : 0} />
      <div style={{flex: 1}}>
        <div style={{display: 'flex', justifyContent: 'space-between', fontFamily: SANS, fontSize: 21, fontWeight: 800, color: C.text}}>
          <span>{job.title}</span>
          <span style={{fontFamily: MONO, fontSize: 17, color: col}}>{state === 'done' ? '✓ done' : state === 'offline' ? 'paused' : `${Math.round(prog * 100)}%`}</span>
        </div>
        <div style={{marginTop: 8, height: 7, borderRadius: 4, background: 'rgba(255,255,255,0.07)', overflow: 'hidden'}}>
          <div style={{width: `${prog * 100}%`, height: '100%', background: col}} />
        </div>
      </div>
    </div>
  );
};

export const MachineBox = ({k, appear = 1, offline = 0, highlight = 0, children}) => {
  const b = BOXES[k];
  const color = offline > 0.5 ? C.dim : C.teal;
  return (
    <div
      style={{
        position: 'absolute',
        left: b.x,
        top: b.y,
        width: b.w,
        height: BOX_H,
        borderRadius: 30,
        background: `linear-gradient(165deg, ${C.panel2}, ${C.panel})`,
        border: `2px solid ${highlight ? C.teal : 'rgba(255,255,255,0.10)'}`,
        boxShadow: `0 40px 90px rgba(0,0,0,0.55), 0 0 ${highlight * 70}px ${C.teal}55`,
        transform: `translateY(${(1 - appear) * 140}px)`,
        opacity: appear * (1 - offline * 0.55),
        filter: offline > 0.5 ? 'grayscale(0.8)' : 'none',
      }}
    >
      <div style={{display: 'flex', alignItems: 'center', gap: 16, padding: '26px 30px 0'}}>
        <Icon kind={b.icon} color={color} />
        <div style={{flex: 1}}>
          <div style={{fontFamily: SANS, fontSize: 32, fontWeight: 800, color: C.text}}>{b.name}</div>
          <div style={{fontFamily: SANS, fontSize: 18, fontWeight: 800, letterSpacing: 3, color: offline > 0.5 ? C.dim : C.teal, marginTop: 4}}>{offline > 0.5 ? 'OFFLINE · LID CLOSED' : b.role}</div>
        </div>
        <Img src={staticFile(`logos/${b.os}`)} style={{width: 34, height: 34, opacity: 0.6}} />
      </div>
      <div style={{padding: '14px 30px 0', fontFamily: MONO, fontSize: 20, color: C.dim}}>{b.why}</div>
      <div style={{position: 'absolute', left: 30, right: 30, top: 200, height: 1, background: 'rgba(255,255,255,0.07)'}} />
      {children}
    </div>
  );
};
