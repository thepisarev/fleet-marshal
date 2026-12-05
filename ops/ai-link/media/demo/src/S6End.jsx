import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';
import {Backdrop, Caption} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {MACHINES, MachineCard} from './Machines.jsx';

export const S6Timelapse = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const minutes = Math.round(ease(frame, 0, 80, 8 * 60, 18 * 60, (t) => t));
  const hh = String(Math.floor(minutes / 60)).padStart(2, '0');
  const mm = String(minutes % 60).padStart(2, '0');
  const done = Math.round(ease(frame, 4, 82, 0, 37, (t) => t));
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.12} />
      <div style={{position: 'absolute', left: 0, right: 0, top: 120, textAlign: 'center', fontFamily: MONO, fontWeight: 700, fontSize: 200, color: C.text, letterSpacing: -6}}>
        {hh}:{mm}
      </div>
      <div style={{position: 'absolute', left: 0, right: 0, top: 360, textAlign: 'center', fontFamily: SANS, fontWeight: 800, fontSize: 64, color: C.teal}}>
        {done} tasks done
      </div>
      {MACHINES.map((m, i) => {
        const flash = Math.max(0, Math.sin((frame / 7 + i * 1.7) * Math.PI)) ** 6;
        return <MachineCard key={m.name} m={m} appear={pop(frame, fps, i * 3)} load={0.5 + 0.4 * Math.abs(Math.sin(frame / 15 + i))} done={flash} />;
      })}
      <Caption text="While you live your life." from={6} accent={['life.']} x={120} y={970} size={56} />
    </AbsoluteFill>
  );
};

export const S7End = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const a = pop(frame, fps, 0, {damping: 13});
  const sweep = ease(frame, 10, 50, -30, 130);
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.2} />
      <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', flexDirection: 'column'}}>
        <div style={{display: 'flex', alignItems: 'center', gap: 36, transform: `scale(${0.8 + 0.2 * a})`, opacity: a}}>
          <Mark size={150} glow={1.6} />
          <div
            style={{
              fontFamily: SANS,
              fontWeight: 800,
              fontSize: 140,
              letterSpacing: -5,
              color: C.text,
              backgroundImage: `linear-gradient(100deg, ${C.text} ${sweep - 20}%, #ffffff ${sweep}%, ${C.text} ${sweep + 20}%)`,
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
            }}
          >
            Fleet Marshal
          </div>
        </div>
        <div style={{marginTop: 40, fontFamily: SANS, fontSize: 48, fontWeight: 700, color: C.text, opacity: ease(frame, 14, 26), transform: `translateY(${(1 - ease(frame, 14, 26)) * 20}px)`}}>
          Give the task once. <span style={{color: C.teal}}>Let your agents take it from here.</span>
        </div>
        <div style={{marginTop: 46, display: 'flex', gap: 24, alignItems: 'center', opacity: ease(frame, 26, 38)}}>
          <div style={{fontFamily: MONO, fontSize: 34, color: C.teal, border: `1.5px solid ${C.teal}66`, background: 'rgba(94,240,207,0.1)', borderRadius: 14, padding: '12px 26px'}}>$ marshal install</div>
          <div style={{fontFamily: MONO, fontSize: 30, color: C.dim}}>github.com/thepisarev/fleet-marshal</div>
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
