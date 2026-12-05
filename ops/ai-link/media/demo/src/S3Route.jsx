import React from 'react';
import {AbsoluteFill, Sequence, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, pop, ease, qb} from './theme.js';
import {Backdrop, Caption} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {S2Site} from './S2Site.jsx';
import {MachineBox, JobRow, jobSlot, BOXES} from './Fleet.jsx';

const HUB = {x: 960, y: 175};

// Each job, where it goes and why.
export const JOBS = [
  {title: 'Quick question', agent: 'claude', box: 'laptop', n: 0, why: 'quick → laptop', at: 40, dur: 40},
  {title: 'Full test suite', agent: 'codex', box: 'muscle', n: 0, why: 'needs power → server', at: 58, dur: 260},
  {title: 'Overnight refactor', agent: 'claude', box: 'vps', n: 0, why: 'takes all night → VPS', at: 76, dur: 330},
  {title: 'Build Docker image', agent: 'deepseek', box: 'muscle', n: 1, why: 'needs power → server', at: 94, dur: 220},
  {title: 'Dependency updates', agent: 'kimi', box: 'vps', n: 1, why: 'runs 24/7 → VPS', at: 112, dur: 300},
  {title: 'Review PR #42', agent: 'gemini', box: 'laptop', n: 1, why: 'quick → laptop', at: 130, dur: 60},
  {title: 'Index the monorepo', agent: 'qwen', box: 'muscle', n: 2, why: 'big repo → server', at: 148, dur: 280},
  {title: 'Nightly security scan', agent: 'grok', box: 'vps', n: 2, why: 'scheduled → VPS', at: 166, dur: 320},
];

export const FleetBoard = ({frame, fps, landedAll = false, offlineLaptop = 0, timeShift = 0}) => (
  <>
    {Object.keys(BOXES).map((k, i) => (
      <MachineBox key={k} k={k} appear={landedAll ? 1 : pop(frame, fps, 4 + i * 5)} offline={k === 'laptop' ? offlineLaptop : 0}>
        {JOBS.filter((j) => j.box === k).map((j) => {
          const landed = landedAll || frame >= j.at + 22;
          if (!landed) return null;
          const f = frame + timeShift;
          const prog = Math.min(1, Math.max(0, (f - j.at - 22) / j.dur));
          const state = prog >= 1 ? 'done' : k === 'laptop' && offlineLaptop > 0.5 ? 'offline' : 'run';
          const a = landedAll ? 1 : pop(frame, fps, j.at + 22, {damping: 14});
          return (
            <div key={j.title} style={{position: 'absolute', left: 30, top: 220 + j.n * 96, transform: `scale(${a})`, transformOrigin: 'left center'}}>
              <JobRow job={j} prog={prog} state={state} />
            </div>
          );
        })}
      </MachineBox>
    ))}
  </>
);

const Route = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.12} glowY={30} />
      <div style={{position: 'absolute', left: HUB.x - 200, top: HUB.y - 105, width: 400, display: 'flex', flexDirection: 'column', alignItems: 'center', transform: `scale(${pop(frame, fps, 0)})`}}>
        <Mark size={130} glow={1.3} />
        <div style={{fontFamily: SANS, fontSize: 26, fontWeight: 800, color: C.text}}>Marshal</div>
      </div>
      <FleetBoard frame={frame} fps={fps} />
      {JOBS.map((j) => {
        if (frame < j.at || frame >= j.at + 22) return null;
        const t = ease(frame, j.at, j.at + 22);
        const to = jobSlot(j.box, j.n);
        const from = {x: HUB.x, y: HUB.y + 110};
        const p = qb(from, {x: (from.x + to.x) / 2, y: from.y - 20}, to, t);
        return (
          <div key={j.title} style={{position: 'absolute', left: p.x, top: p.y, transform: 'translate(-50%,-50%)', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8}}>
            <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 24, color: '#0B0F15', background: C.amber, padding: '10px 20px', borderRadius: 999, boxShadow: `0 0 30px ${C.amber}99`, whiteSpace: 'nowrap'}}>{j.title}</div>
            <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 20, color: C.teal, whiteSpace: 'nowrap', textShadow: '0 2px 10px #000'}}>{j.why}</div>
          </div>
        );
      })}
      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.92) 0%, transparent 12%)'}} />
      {frame < 40 ? (
        <Caption text="Your machines. Each one for a reason." from={2} accent={['reason.']} x={90} y={970} size={56} />
      ) : (
        <Caption text="Every job goes where it runs best." from={40} accent={['best.']} x={90} y={970} size={56} />
      )}
    </AbsoluteFill>
  );
};

// The turn: a question, then the install click, then routing.
export const S3Turn = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  return (
    <AbsoluteFill>
      <Sequence durationInFrames={60}>
        <AbsoluteFill>
          <Backdrop glow={C.teal} strength={0.12} />
          <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', padding: '0 200px'}}>
            <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 84, lineHeight: 1.15, color: C.text, textAlign: 'center', letterSpacing: -2, opacity: pop(frame, fps, 0), transform: `translateY(${(1 - pop(frame, fps, 0)) * 40}px)`}}>
              What if your agents lived on <span style={{color: C.teal}}>your machines</span> — not in your terminal?
            </div>
          </AbsoluteFill>
        </AbsoluteFill>
      </Sequence>
      <Sequence from={60} durationInFrames={75}>
        <S2Site />
      </Sequence>
      <Sequence from={135}>
        <Route />
      </Sequence>
    </AbsoluteFill>
  );
};
