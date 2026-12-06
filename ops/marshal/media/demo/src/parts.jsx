import React from 'react';
import {AbsoluteFill, Img, staticFile, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';

export const Backdrop = ({glow = C.teal, glowX = 50, glowY = 45, strength = 0.16}) => {
  const frame = useCurrentFrame();
  const drift = Math.sin(frame / 40) * 2;
  return (
    <AbsoluteFill style={{background: C.bg, overflow: 'hidden'}}>
      <AbsoluteFill
        style={{
          background: `radial-gradient(ellipse 60% 55% at ${glowX + drift}% ${glowY}%, ${glow}${Math.round(strength * 255)
            .toString(16)
            .padStart(2, '0')} 0%, transparent 70%)`,
        }}
      />
      <AbsoluteFill
        style={{
          backgroundImage: `linear-gradient(${C.line} 1px, transparent 1px), linear-gradient(90deg, ${C.line} 1px, transparent 1px)`,
          backgroundSize: '64px 64px',
          opacity: 0.35,
          maskImage: 'radial-gradient(ellipse 75% 70% at 50% 50%, black 30%, transparent 85%)',
          WebkitMaskImage: 'radial-gradient(ellipse 75% 70% at 50% 50%, black 30%, transparent 85%)',
        }}
      />
      <AbsoluteFill style={{boxShadow: 'inset 0 0 220px 60px rgba(0,0,0,0.75)'}} />
    </AbsoluteFill>
  );
};

// Word-by-word kinetic caption.
export const Caption = ({text, from = 0, x = 120, y = 860, size = 76, color = C.text, accent}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const words = text.split(' ');
  return (
    <div
      style={{
        position: 'absolute',
        left: x,
        top: y,
        fontFamily: SANS,
        fontWeight: 800,
        fontSize: size,
        letterSpacing: -2,
        color,
        display: 'flex',
        flexWrap: 'wrap',
        gap: '0 0.28em',
        maxWidth: 1500,
      }}
    >
      {words.map((w, i) => {
        const p = pop(frame, fps, from + i * 3, {damping: 16, stiffness: 220});
        const isAccent = accent && accent.includes(w.replace(/[.,]/g, ''));
        return (
          <span
            key={i}
            style={{
              display: 'inline-block',
              transform: `translateY(${(1 - p) * 60}px)`,
              opacity: p,
              filter: `blur(${(1 - p) * 8}px)`,
              color: isAccent ? C.teal : color,
              textShadow: isAccent ? `0 0 40px ${C.teal}66` : 'none',
            }}
          >
            {w}
          </span>
        );
      })}
    </div>
  );
};

export const Logo = ({agent, size = 56, style}) => (
  <Img src={staticFile(`logos/${agent.logo}`)} style={{width: size, height: size, ...style}} />
);

// Rounded tile with a logo, used everywhere agents move around.
export const Chip = ({agent, size = 96, glow = 0, style}) => (
  <div
    style={{
      width: size,
      height: size,
      borderRadius: size * 0.26,
      background: `linear-gradient(145deg, ${C.panel2}, ${C.panel})`,
      border: `1.5px solid rgba(255,255,255,0.10)`,
      boxShadow: `0 ${size * 0.12}px ${size * 0.35}px rgba(0,0,0,0.55), 0 0 ${glow * 50}px ${agent.color}${Math.round(
        Math.min(1, glow) * 160,
      )
        .toString(16)
        .padStart(2, '0')}`,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      ...style,
    }}
  >
    <Logo agent={agent} size={size * 0.56} />
  </div>
);

export const Pill = ({children, color = C.teal, bg = 'rgba(94,240,207,0.12)', style}) => (
  <div
    style={{
      fontFamily: MONO,
      fontSize: 22,
      fontWeight: 600,
      color,
      background: bg,
      border: `1px solid ${color}55`,
      borderRadius: 999,
      padding: '8px 18px',
      whiteSpace: 'nowrap',
      ...style,
    }}
  >
    {children}
  </div>
);

export const Flash = ({at, dur = 8}) => {
  const frame = useCurrentFrame();
  const o = interpolate(frame, [at, at + 1, at + dur], [0, 0.4, 0], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'});
  return <AbsoluteFill style={{background: 'white', opacity: o, pointerEvents: 'none'}} />;
};

export const Counter = ({from, to, a, b, frame, format = (v) => String(Math.round(v))}) =>
  format(ease(frame, a, b, from, to));
