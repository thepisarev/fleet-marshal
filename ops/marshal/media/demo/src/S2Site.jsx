import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';
import {Backdrop, Flash} from './parts.jsx';
import {Mark} from './Mark.jsx';

const CLICK = 44;

export const S2Site = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const win = pop(frame, fps, 0, {damping: 15, stiffness: 170});
  const cx = interpolate(frame, [8, CLICK - 4], [1500, 960], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp', easing: (t) => 1 - Math.pow(1 - t, 3)});
  const cy = interpolate(frame, [8, CLICK - 4], [930, 690], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp', easing: (t) => 1 - Math.pow(1 - t, 3)});
  const pressed = frame >= CLICK && frame < CLICK + 6;
  const ripple = interpolate(frame, [CLICK, CLICK + 18], [0, 1], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'});
  const done = ease(frame, CLICK + 10, CLICK + 20);
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.14 + ripple * 0.2} />
      <div
        style={{
          position: 'absolute',
          left: 260,
          top: 120,
          width: 1400,
          height: 820,
          borderRadius: 28,
          background: '#0F151D',
          border: '1.5px solid rgba(255,255,255,0.12)',
          boxShadow: '0 60px 140px rgba(0,0,0,0.7)',
          transform: `scale(${0.9 + 0.1 * win}) translateY(${(1 - win) * 60}px)`,
          opacity: win,
          overflow: 'hidden',
        }}
      >
        <div style={{height: 64, display: 'flex', alignItems: 'center', gap: 10, padding: '0 22px', background: '#161E28', borderBottom: '1px solid rgba(255,255,255,0.06)'}}>
          {['#FF5F57', '#FEBC2E', '#28C840'].map((c) => (
            <div key={c} style={{width: 14, height: 14, borderRadius: 7, background: c}} />
          ))}
          <div style={{marginLeft: 24, flex: 1, height: 36, borderRadius: 10, background: '#0B0F15', display: 'flex', alignItems: 'center', padding: '0 18px', fontFamily: MONO, fontSize: 20, color: C.dim}}>
            🔒 github.com/thepisarev/fleet-marshal
          </div>
        </div>
        <div style={{display: 'flex', flexDirection: 'column', alignItems: 'center', paddingTop: 110}}>
          <div style={{display: 'flex', alignItems: 'center', gap: 28}}>
            <Mark size={120} />
            <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 110, letterSpacing: -4, color: C.text}}>Fleet Marshal</div>
          </div>
          <div style={{marginTop: 26, fontFamily: SANS, fontSize: 36, color: C.dim}}>One remote for every AI agent on every machine you own.</div>
          <div
            style={{
              marginTop: 70,
              fontFamily: SANS,
              fontWeight: 800,
              fontSize: 44,
              color: '#05231C',
              background: done > 0 ? C.teal : `linear-gradient(180deg, ${C.teal}, ${C.teal2})`,
              padding: '26px 90px',
              borderRadius: 20,
              transform: `scale(${pressed ? 0.94 : 1 + 0.03 * Math.sin(frame / 4)})`,
              boxShadow: `0 0 ${60 + ripple * 80}px ${C.teal}aa`,
              position: 'relative',
            }}
          >
            {done > 0.5 ? '✓ Installing your fleet…' : 'Install'}
          </div>
        </div>
      </div>
      {ripple > 0 && ripple < 1 ? (
        <div style={{position: 'absolute', left: 960 - 500 * ripple, top: 690 - 500 * ripple, width: 1000 * ripple, height: 1000 * ripple, borderRadius: '50%', border: `${8 * (1 - ripple)}px solid ${C.teal}`, opacity: 1 - ripple}} />
      ) : null}
      <svg width="46" height="46" viewBox="0 0 24 24" style={{position: 'absolute', left: cx, top: cy, transform: `scale(${pressed ? 0.85 : 1})`}}>
        <path d="M3 2l7 19 2.6-7.6L20 11z" fill="white" stroke="#0B0F15" strokeWidth="1.2" />
      </svg>
      <Flash at={CLICK + 2} dur={8} />
    </AbsoluteFill>
  );
};
