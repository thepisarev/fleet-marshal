import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';
import {Backdrop, Flash} from './parts.jsx';
import {Mark} from './Mark.jsx';

export const S2Install = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const slam = pop(frame, fps, 0, {damping: 12, stiffness: 260, mass: 0.6});
  const cmd = 'marshal install';
  const typed = Math.max(0, Math.min(cmd.length, Math.floor((frame - 16) / 1.6)));
  const enter = 16 + cmd.length * 1.6 + 6;
  const ring = interpolate(frame, [enter, enter + 22], [0, 1], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'});
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.12 + ring * 0.2} />
      <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 50}}>
        <div style={{display: 'flex', alignItems: 'center', gap: 34, transform: `scale(${2.2 - 1.2 * slam})`, filter: `blur(${(1 - slam) * 14}px)`, opacity: Math.min(1, slam * 1.4)}}>
          <Mark size={130} />
          <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 132, letterSpacing: -5, color: C.text}}>Fleet Marshal</div>
        </div>
        <div
          style={{
            fontFamily: MONO,
            fontSize: 40,
            color: C.text,
            background: 'rgba(255,255,255,0.05)',
            border: `1.5px solid ${frame > enter ? C.teal : 'rgba(255,255,255,0.14)'}`,
            borderRadius: 18,
            padding: '20px 34px',
            minWidth: 520,
            opacity: ease(frame, 10, 18),
            boxShadow: frame > enter ? `0 0 60px ${C.teal}55` : 'none',
          }}
        >
          <span style={{color: C.teal}}>$ </span>
          {cmd.slice(0, typed)}
          <span style={{opacity: Math.floor(frame / 8) % 2 ? 0 : 1, color: C.teal}}>▍</span>
        </div>
      </AbsoluteFill>
      {ring > 0 && ring < 1 ? (
        <div
          style={{
            position: 'absolute',
            left: 960 - 1400 * ring,
            top: 540 - 1400 * ring,
            width: 2800 * ring,
            height: 2800 * ring,
            borderRadius: '50%',
            border: `${6 * (1 - ring)}px solid ${C.teal}`,
            opacity: 1 - ring,
          }}
        />
      ) : null}
      <Flash at={enter} dur={10} />
    </AbsoluteFill>
  );
};
