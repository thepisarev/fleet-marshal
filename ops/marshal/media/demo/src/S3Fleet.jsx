import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, AGENTS, pop, ease, qb} from './theme.js';
import {Backdrop, Caption, Chip} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {MACHINES, MachineCard, slotPos, agentById} from './Machines.jsx';

const BOX = {x: 960, y: 420};

// Start positions on a ring around the frame.
const ringPos = (i) => {
  const a = (i / AGENTS.length) * Math.PI * 2 - Math.PI / 2;
  return {x: 960 + Math.cos(a) * 640, y: 450 + Math.sin(a) * 330};
};

export const S3Fleet = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();

  // Phase A: chips fly into the box (0..80)
  const lid = frame < 82 ? 1 - ease(frame, 70, 82) : frame < 98 ? 0 : ease(frame, 98, 108);
  const boxMoveT = ease(frame, 92, 116);
  const boxPos = {x: BOX.x, y: BOX.y - boxMoveT * 170};
  const boxScale = 2.5 - boxMoveT * 1.2;
  const pulse = frame >= 80 && frame < 100 ? interpolate(frame, [80, 100], [0, 1]) : 0;
  const boxIn = pop(frame, fps, 0, {damping: 13});

  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.14 + pulse * 0.12} glowY={40} />

      {/* Machines appear for phase C */}
      {MACHINES.map((m, mi) => {
        const appear = pop(frame, fps, 94 + mi * 4);
        const fill = (k) => {
          const land = 118 + (mi * 4 + k) * 3 + 16;
          return pop(frame, fps, land, {damping: 11, stiffness: 240});
        };
        const load = ease(frame, 140 + mi * 6, 190, 0, [0.82, 0.64, 0.73][mi]);
        return <MachineCard key={m.name} m={m} appear={appear} fill={fill} load={load} />;
      })}

      {/* The box */}
      <div style={{position: 'absolute', left: boxPos.x - 60 * boxScale, top: boxPos.y - 60 * boxScale, transform: `scale(${boxIn})`}}>
        <div style={{transform: `scale(${boxScale})`, transformOrigin: '0 0'}}>
          <Mark size={120} lid={lid} glow={1 + pulse * 2} />
        </div>
      </div>
      {pulse > 0
        ? [0, 0.33, 0.66].map((d) => {
            const t = (pulse + d) % 1;
            return (
              <div
                key={d}
                style={{
                  position: 'absolute',
                  left: BOX.x - 400 * t,
                  top: BOX.y + 20 - 400 * t,
                  width: 800 * t,
                  height: 800 * t,
                  borderRadius: '50%',
                  border: `3px solid ${C.teal}`,
                  opacity: (1 - t) * 0.6,
                }}
              />
            );
          })
        : null}

      {/* Phase A chips: ring -> box */}
      {AGENTS.map((a, i) => {
        const start = 16 + i * 5;
        const t = ease(frame, start, start + 24);
        if (frame < start) {
          // waiting on the ring before flying
          const appear = pop(frame, fps, i * 2);
          const p = ringPos(i);
          return <Chip key={a.id} agent={a} size={140} glow={0.5} style={{position: 'absolute', left: p.x - 70, top: p.y - 70, transform: `scale(${appear})`}} />;
        }
        if (t >= 1) return null;
        const p0 = ringPos(i);
        const p2 = {x: BOX.x, y: BOX.y};
        const p1 = {x: (p0.x + p2.x) / 2, y: Math.min(p0.y, p2.y) - 260};
        const p = qb(p0, p1, p2, t);
        const s = 1 - t * 0.75;
        return (
          <Chip
            key={a.id}
            agent={a}
            size={140}
            glow={0.5 + t}
            style={{position: 'absolute', left: p.x - 70, top: p.y - 70, transform: `scale(${s}) rotate(${(1 - t) * 20}deg)`, opacity: t > 0.92 ? (1 - t) * 12 : 1}}
          />
        );
      })}

      {/* Phase C chips: box -> slots */}
      {MACHINES.flatMap((m, mi) =>
        m.slots.map((id, k) => {
          const start = 118 + (mi * 4 + k) * 3;
          const t = ease(frame, start, start + 16);
          if (frame < start || t >= 1) return null;
          const p0 = {x: boxPos.x, y: boxPos.y};
          const p2 = slotPos(m, k);
          const p1 = {x: (p0.x + p2.x) / 2 + (mi - 1) * 120, y: p0.y - 160};
          const p = qb(p0, p1, p2, t);
          return (
            <Chip
              key={`${mi}-${k}`}
              agent={agentById(id)}
              size={68}
              glow={1 - t}
              style={{position: 'absolute', left: p.x - 34, top: p.y - 34, transform: `scale(${0.4 + 0.6 * t})`}}
            />
          );
        }),
      )}

      {/* Counter */}
      <div style={{position: 'absolute', right: 90, top: 60, fontFamily: SANS, textAlign: 'right', opacity: ease(frame, 120, 132)}}>
        <div style={{fontSize: 20, color: C.dim, fontWeight: 600, letterSpacing: 2}}>AGENTS WORKING</div>
        <div style={{fontSize: 84, fontWeight: 800, color: C.teal, lineHeight: 1}}>{Math.round(ease(frame, 125, 165, 0, 12))}</div>
      </div>

      {frame < 100 ? (
        <Caption text="One fleet." from={74} accent={['fleet']} x={120} y={90} />
      ) : (
        <Caption text="Across all your machines." from={98} accent={['machines']} x={120} y={90} />
      )}
    </AbsoluteFill>
  );
};
