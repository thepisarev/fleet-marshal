import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, AGENTS, pop, ease, noise, lerp} from './theme.js';
import {Backdrop, Caption, Chip, Flash} from './parts.jsx';

const CX = 960;
const CY = 520;
const BOOM = 112;

const ASKS = [
  'Waiting for you', 'Limit reached', 'Paste the context again', 'Which branch?',
  'Tests failed', 'Need approval', 'Rate limited', 'Continue?', 'Context full',
  'Waiting for you', 'Which file?', 'Retry?',
];

const seat = (i) => {
  const a = (i / AGENTS.length) * Math.PI * 2 - Math.PI / 2;
  return {x: CX + Math.cos(a) * 640, y: CY + Math.sin(a) * 360};
};

// red/amber heat: 0 calm teal → 1 red
const heatColor = (h) => (h < 0.5 ? C.amber : C.red);

export const S1Overload = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const heat = ease(frame, 0, BOOM, 0, 1, (t) => t * t);
  const shake = frame < BOOM ? heat * 14 : 0;
  const sx = noise(3, frame) * shake;
  const sy = noise(9, frame) * shake;
  const exploded = frame >= BOOM;
  const boomT = interpolate(frame, [BOOM, BOOM + 26], [0, 1], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'});
  const beat = 1 + 0.06 * Math.sin(frame * (0.25 + heat * 0.9)) + heat * 0.25;

  return (
    <AbsoluteFill>
      <Backdrop glow={C.red} strength={0.06 + heat * 0.22} />
      <AbsoluteFill style={{transform: `translate(${sx}px, ${sy}px)`}}>
        <svg width="1920" height="1080" style={{position: 'absolute'}}>
          {AGENTS.map((a, i) => {
            const s = seat(i);
            const p = ease(frame, i * 3, i * 3 + 14);
            return (
              <line
                key={a.id}
                x1={s.x}
                y1={s.y}
                x2={lerp(s.x, CX, p)}
                y2={lerp(s.y, CY, p)}
                stroke={heatColor(heat)}
                strokeOpacity={exploded ? 0 : 0.25 + heat * 0.4}
                strokeWidth={2 + heat * 3}
              />
            );
          })}
        </svg>

        {/* Requests flying at you */}
        {!exploded
          ? ASKS.map((text, k) => {
              const at = 8 + k * 8;
              const t = ease(frame, at, at + 22);
              if (frame < at || t >= 1) return null;
              const s = seat(k % AGENTS.length);
              const x = lerp(s.x, CX, t);
              const y = lerp(s.y, CY, t);
              const red = /Limit|failed|Rate|full/.test(text);
              return (
                <div
                  key={k}
                  style={{
                    position: 'absolute',
                    left: x,
                    top: y,
                    transform: `translate(-50%, -50%) scale(${1 - t * 0.45})`,
                    fontFamily: SANS,
                    fontWeight: 700,
                    fontSize: 24,
                    color: '#0B0F15',
                    background: red ? C.red : C.amber,
                    padding: '9px 18px',
                    borderRadius: 999,
                    whiteSpace: 'nowrap',
                    boxShadow: `0 0 30px ${red ? C.red : C.amber}88`,
                    opacity: t > 0.85 ? (1 - t) / 0.15 : 1,
                  }}
                >
                  {text}
                </div>
              );
            })
          : null}

        {/* Agents around */}
        {AGENTS.map((a, i) => {
          const s = seat(i);
          const p = pop(frame, fps, i * 3);
          const blow = exploded ? boomT : 0;
          const dx = (s.x - CX) * blow * 0.9;
          const dy = (s.y - CY) * blow * 0.9;
          return (
            <div key={a.id} style={{position: 'absolute', left: s.x - 60 + dx, top: s.y - 60 + dy, transform: `scale(${p}) rotate(${blow * (i % 2 ? 40 : -40)}deg)`, opacity: 1 - blow}}>
              <Chip agent={a} size={120} glow={0.6} />
            </div>
          );
        })}

        {/* The brain */}
        {!exploded ? (
          <div
            style={{
              position: 'absolute',
              left: CX - 120,
              top: CY - 120,
              width: 240,
              height: 240,
              borderRadius: '50%',
              background: `radial-gradient(circle at 40% 35%, ${heatColor(heat)}55, #1A1014 70%)`,
              border: `4px solid ${heatColor(heat)}`,
              boxShadow: `0 0 ${60 + heat * 140}px ${heatColor(heat)}`,
              transform: `scale(${beat})`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: 130,
            }}
          >
            🧠
          </div>
        ) : null}

        {/* Explosion */}
        {exploded
          ? Array.from({length: 46}).map((_, k) => {
              const ang = (k / 46) * Math.PI * 2 + noise(k, 1) * 0.3;
              const speed = 600 + (k % 7) * 120;
              const d = speed * (1 - Math.pow(1 - boomT, 3));
              const size = 10 + (k % 5) * 6;
              return (
                <div
                  key={k}
                  style={{
                    position: 'absolute',
                    left: CX + Math.cos(ang) * d - size / 2,
                    top: CY + Math.sin(ang) * d - size / 2,
                    width: size,
                    height: size,
                    borderRadius: '50%',
                    background: k % 3 ? C.red : C.amber,
                    opacity: 1 - boomT,
                    boxShadow: `0 0 20px ${C.red}`,
                  }}
                />
              );
            })
          : null}
        {exploded ? (
          <div style={{position: 'absolute', left: CX - 90, top: CY - 90, fontSize: 180, transform: `scale(${1 + boomT * 0.6})`, opacity: 1 - boomT}}>🤯</div>
        ) : null}
      </AbsoluteFill>
      <Flash at={BOOM} dur={12} />
      {frame < 56 ? (
        <Caption text="Every agent needs you." from={4} accent={['you.']} x={130} y={940} size={66} />
      ) : (
        <Caption text="Your brain can't keep up." from={56} accent={['brain']} x={130} y={940} size={66} />
      )}
    </AbsoluteFill>
  );
};
