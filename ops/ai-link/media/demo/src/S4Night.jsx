import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, ease} from './theme.js';
import {Backdrop, Caption} from './parts.jsx';
import {FleetBoard, JOBS} from './S3Route.jsx';

export const S4Night = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const off = ease(frame, 12, 26);
  // Time runs fast through the night: map scene frames into job progress.
  const night = ease(frame, 30, 190, 0, 1, (t) => t);
  const shift = 34 + night * 345;
  const minutes = Math.round(23 * 60 + night * 8 * 60);
  const hh = String(Math.floor(minutes / 60) % 24).padStart(2, '0');
  const mm = String(minutes % 60).padStart(2, '0');
  const done = JOBS.filter((j) => Math.min(1, Math.max(0, (166 + shift - j.at - 22) / j.dur)) >= 1).length;
  return (
    <AbsoluteFill>
      <Backdrop glow="#3D4BFF" strength={0.12 + night * 0.04} glowY={20} />
      <div style={{position: 'absolute', left: 0, right: 0, top: 70, textAlign: 'center'}}>
        <div style={{fontFamily: MONO, fontWeight: 700, fontSize: 150, letterSpacing: -4, color: C.text, lineHeight: 1}}>
          {hh}:{mm}
        </div>
        <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 34, color: C.teal, marginTop: 10}}>done while you slept: {done}</div>
      </div>
      <FleetBoard frame={166} fps={fps} landedAll offlineLaptop={off} timeShift={shift} />
      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.92) 0%, transparent 12%)'}} />
      {frame < 30 ? (
        <Caption text="Close your laptop." from={4} accent={['Close']} x={90} y={970} size={60} />
      ) : (
        <Caption text="The fleet keeps working." from={30} accent={['keeps', 'working.']} x={90} y={970} size={60} />
      )}
    </AbsoluteFill>
  );
};
