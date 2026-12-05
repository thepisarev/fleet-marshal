import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, AGENTS, pop, ease} from './theme.js';
import {Backdrop, Caption, Logo} from './parts.jsx';

const PLAN = ['Max', 'Pro', 'Advanced', 'SuperGrok', 'Pro', 'Platform', 'Max', 'Zen'];

export const S1Subs = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const count = AGENTS.filter((_, i) => frame >= 10 + i * 9).length;
  return (
    <AbsoluteFill>
      <Backdrop glow={C.violet} strength={0.12} />
      {AGENTS.map((a, i) => {
        const at = 6 + i * 9;
        const p = pop(frame, fps, at, {damping: 12, stiffness: 200});
        const tick = pop(frame, fps, at + 10, {damping: 9, stiffness: 300});
        const col = i % 4;
        const row = Math.floor(i / 4);
        const x = 90 + col * 440;
        const y = 290 + row * 290;
        return (
          <div
            key={a.id}
            style={{
              position: 'absolute',
              left: x,
              top: y,
              width: 410,
              height: 250,
              borderRadius: 26,
              background: `linear-gradient(150deg, ${C.panel2}, ${C.panel})`,
              border: '1.5px solid rgba(255,255,255,0.10)',
              boxShadow: `0 30px 60px rgba(0,0,0,0.5), 0 0 60px ${a.color}22`,
              transform: `translateY(${(1 - p) * 80}px) scale(${0.85 + 0.15 * p})`,
              opacity: p,
              display: 'flex',
              alignItems: 'center',
              gap: 26,
              padding: '0 30px',
              boxSizing: 'border-box',
            }}
          >
            <Logo agent={a} size={108} style={{filter: `drop-shadow(0 0 22px ${a.color}66)`}} />
            <div>
              <div style={{fontFamily: SANS, fontSize: 36, fontWeight: 800, color: C.text}}>{a.name}</div>
              <div style={{fontFamily: MONO, fontSize: 20, color: C.dim, marginTop: 4}}>{PLAN[i]} plan</div>
              <div
                style={{
                  marginTop: 12,
                  display: 'inline-block',
                  fontFamily: SANS,
                  fontWeight: 700,
                  fontSize: 19,
                  color: C.teal,
                  background: 'rgba(94,240,207,0.12)',
                  border: `1px solid ${C.teal}55`,
                  borderRadius: 999,
                  padding: '5px 14px',
                  transform: `scale(${tick})`,
                  transformOrigin: 'left center',
                }}
              >
                ✓ Subscribed
              </div>
            </div>
          </div>
        );
      })}
      <div style={{position: 'absolute', right: 110, top: 60, fontFamily: SANS, textAlign: 'right'}}>
        <div style={{fontSize: 20, color: C.dim, fontWeight: 600, letterSpacing: 2}}>AI SUBSCRIPTIONS</div>
        <div style={{fontSize: 92, fontWeight: 800, color: C.text, lineHeight: 1}}>{count}</div>
      </div>
      <Caption text="You subscribed to every AI." from={8} accent={['every']} x={130} y={80} size={72} />
      <div style={{position: 'absolute', left: 134, bottom: 90, fontFamily: MONO, fontSize: 28, color: C.dim, opacity: ease(frame, 70, 85)}}>
        …and now you're running all of them by hand.
      </div>
    </AbsoluteFill>
  );
};
