import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, AGENTS, pop, ease, noise} from './theme.js';
import {Backdrop, Caption, Logo} from './parts.jsx';

const STATUS = [
  {t: 'Limit reached', c: C.red},
  {t: 'Waiting for you', c: C.amber},
  {t: 'Idle', c: C.dim},
  {t: 'Rate limited', c: C.red},
  {t: 'Waiting for you', c: C.amber},
  {t: 'Idle', c: C.dim},
  {t: 'Limit reached', c: C.red},
  {t: 'Context full', c: C.amber},
];

// Scattered window layout (x, y, rotation).
const SPOTS = [
  [60, 120, -3], [520, 80, 2], [985, 120, -1.5], [1440, 150, 3],
  [110, 440, 2.5], [575, 410, -2], [1035, 450, 1.5], [1480, 470, -3],
];

const Window = ({agent, i, frame, fps}) => {
  const p = pop(frame, fps, i * 4);
  const b = pop(frame, fps, 26 + i * 5, {damping: 10, stiffness: 260});
  const shake = Math.min(1, Math.max(0, (frame - 60) / 60));
  const [x, y, r] = SPOTS[i];
  const jx = noise(i + 1, frame) * 6 * shake;
  const jy = noise(i + 7, frame) * 5 * shake;
  const st = STATUS[i];
  const blink = st.c === C.red ? 0.65 + 0.35 * Math.abs(Math.sin(frame / 5 + i)) : 1;
  return (
    <div
      style={{
        position: 'absolute',
        left: x + jx,
        top: y + jy,
        width: 420,
        height: 270,
        transform: `rotate(${r}deg) scale(${0.6 + 0.4 * p})`,
        opacity: p,
        borderRadius: 18,
        background: `linear-gradient(160deg, ${C.panel2}, ${C.panel})`,
        border: '1px solid rgba(255,255,255,0.09)',
        boxShadow: '0 30px 60px rgba(0,0,0,0.55)',
        overflow: 'hidden',
      }}
    >
      <div style={{height: 38, display: 'flex', alignItems: 'center', gap: 8, padding: '0 14px', background: 'rgba(255,255,255,0.03)'}}>
        {['#FF5F57', '#FEBC2E', '#28C840'].map((c) => (
          <div key={c} style={{width: 11, height: 11, borderRadius: 6, background: c, opacity: 0.85}} />
        ))}
        <div style={{marginLeft: 10, display: 'flex', alignItems: 'center', gap: 10, fontFamily: SANS, fontSize: 21, color: C.dim, fontWeight: 600}}>
          <Logo agent={agent} size={24} />
          {agent.name}
        </div>
      </div>
      <div style={{display: 'flex', alignItems: 'center', gap: 22, padding: '26px 24px'}}>
        <Logo agent={agent} size={84} style={{filter: `drop-shadow(0 0 24px ${agent.color}55)`}} />
        <div style={{fontFamily: MONO, fontSize: 17, color: '#6C7D89', lineHeight: 1.7}}>
          <div>&gt; fix the csv export…</div>
          <div style={{opacity: 0.6}}>&gt; ▍</div>
        </div>
      </div>
      <div
        style={{
          position: 'absolute',
          right: 14,
          bottom: 14,
          transform: `scale(${b})`,
          transformOrigin: 'right bottom',
          fontFamily: SANS,
          fontWeight: 700,
          fontSize: 20,
          color: st.c,
          background: `${st.c}22`,
          border: `1px solid ${st.c}66`,
          padding: '6px 12px',
          borderRadius: 999,
          opacity: blink,
        }}
      >
        {st.t}
      </div>
    </div>
  );
};

const Cursor = ({frame}) => {
  // Hop between window centers; draw ghost trail for motion blur.
  const path = [0, 2, 5, 1, 7, 3, 4, 6, 2, 5];
  const pos = (f) => {
    const seg = Math.max(0, f - 30) / 11;
    const i = Math.min(path.length - 2, Math.floor(seg));
    const t = Math.min(1, seg - i);
    const e = t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
    const a = SPOTS[path[i]];
    const b = SPOTS[path[i + 1]];
    return {x: a[0] + 210 + (b[0] - a[0]) * e, y: a[1] + 140 + (b[1] - a[1]) * e};
  };
  if (frame < 30) return null;
  return (
    <>
      {[4, 3, 2, 1, 0].map((k) => {
        const p = pos(frame - k * 0.9);
        return (
          <svg key={k} width="34" height="34" viewBox="0 0 24 24" style={{position: 'absolute', left: p.x, top: p.y, opacity: k === 0 ? 1 : 0.14 * (5 - k)}}>
            <path d="M3 2l7 19 2.6-7.6L20 11z" fill="white" stroke="#0B0F15" strokeWidth="1.2" />
          </svg>
        );
      })}
    </>
  );
};

export const S1Chaos = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const zoom = 1 + ease(frame, 0, 150, 0, 0.07);
  const waiting = Math.round(ease(frame, 20, 140, 3, 14));
  return (
    <AbsoluteFill>
      <Backdrop glow={C.red} strength={0.1} glowY={40} />
      <AbsoluteFill style={{transform: `scale(${zoom})`}}>
        {AGENTS.map((a, i) => (
          <Window key={a.id} agent={a} i={i} frame={frame} fps={fps} />
        ))}
        <Cursor frame={frame} />
      </AbsoluteFill>
      <div style={{position: 'absolute', right: 90, top: 60, fontFamily: SANS, textAlign: 'right', opacity: ease(frame, 15, 30)}}>
        <div style={{fontSize: 20, color: C.dim, fontWeight: 600, letterSpacing: 2}}>TASKS WAITING</div>
        <div style={{fontSize: 84, fontWeight: 800, color: C.amber, lineHeight: 1}}>{waiting}</div>
      </div>
      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.95) 0%, transparent 38%)'}} />
      {frame < 78 ? (
        <Caption text="8 AI subscriptions." from={8} accent={['8']} />
      ) : (
        <Caption text="You're the bottleneck." from={78} accent={['bottleneck']} />
      )}
    </AbsoluteFill>
  );
};
