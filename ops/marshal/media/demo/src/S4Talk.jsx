import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, pop, ease, lerp} from './theme.js';
import {Backdrop, Caption, Chip} from './parts.jsx';
import {agentById} from './Machines.jsx';

const N = {
  claude: {x: 290, y: 560},
  codex: {x: 760, y: 330},
  gemini: {x: 760, y: 800},
};

const MSG = [
  {from: 'claude', to: 'codex', text: 'Implement fix', at: 14},
  {from: 'codex', to: 'gemini', text: 'Review this diff', at: 62},
  {from: 'gemini', to: 'claude', text: 'LGTM ✓', at: 110, color: C.teal},
];

const TASKS = [
  {t: 'Fix CSV export', who: 'codex', moves: [[0, 0], [30, 1], [120, 2]]},
  {t: 'Rate-limit /upload', who: 'claude', moves: [[0, 0], [50, 1], [150, 2]]},
  {t: 'Migrate users table', who: 'deepseek', moves: [[0, 1], [80, 2]]},
  {t: 'Write e2e tests', who: 'gemini', moves: [[0, 0], [95, 1]]},
  {t: 'Review auth PR', who: 'grok', moves: [[0, 1], [130, 2]]},
  {t: 'Bump dependencies', who: 'qwen', moves: [[0, 0]]},
];
const COLS = ['Queued', 'Running', 'Done'];
const COL_X = (c) => 1040 + c * 280;

const Edge = ({a, b, frame, at}) => {
  const p = ease(frame, at - 10, at + 4);
  const A = N[a];
  const B = N[b];
  const len = Math.hypot(B.x - A.x, B.y - A.y);
  return (
    <line
      x1={A.x}
      y1={A.y}
      x2={B.x}
      y2={B.y}
      stroke={C.teal}
      strokeOpacity="0.45"
      strokeWidth="3"
      strokeDasharray={`${len}`}
      strokeDashoffset={`${len * (1 - p)}`}
    />
  );
};

export const S4Talk = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  return (
    <AbsoluteFill>
      <Backdrop glow={C.violet} strength={0.1} glowX={30} />
      <svg width="1920" height="1080" style={{position: 'absolute'}}>
        {MSG.map((m) => (
          <Edge key={m.text} a={m.from} b={m.to} frame={frame} at={m.at} />
        ))}
      </svg>
      {Object.entries(N).map(([id, p], i) => {
        const appear = pop(frame, fps, i * 4);
        const hit = MSG.find((m) => m.to === id && frame >= m.at + 26 && frame < m.at + 40);
        const bump = hit ? 1 + 0.12 * Math.sin(((frame - hit.at - 26) / 14) * Math.PI) : 1;
        return (
          <div key={id} style={{position: 'absolute', left: p.x - 75, top: p.y - 75, transform: `scale(${appear * bump})`}}>
            <Chip agent={agentById(id)} size={150} glow={hit ? 1 : 0.35} />
            <div style={{textAlign: 'center', marginTop: 14, fontFamily: SANS, fontSize: 24, fontWeight: 700, color: C.text}}>
              {agentById(id).name}
            </div>
          </div>
        );
      })}
      {MSG.map((m) => {
        const t = ease(frame, m.at, m.at + 26);
        if (frame < m.at || frame > m.at + 34) return null;
        const A = N[m.from];
        const B = N[m.to];
        const x = lerp(A.x, B.x, t);
        const y = lerp(A.y, B.y, t);
        const s = pop(frame, fps, m.at, {damping: 12});
        const col = m.color || C.amber;
        return (
          <div
            key={m.text}
            style={{
              position: 'absolute',
              left: x,
              top: y,
              transform: `translate(-50%, -50%) scale(${s})`,
              fontFamily: SANS,
              fontSize: 26,
              fontWeight: 700,
              color: '#0B0F15',
              background: col,
              padding: '12px 22px',
              borderRadius: 999,
              boxShadow: `0 0 40px ${col}88`,
              whiteSpace: 'nowrap',
              opacity: frame > m.at + 28 ? Math.max(0, 1 - (frame - m.at - 28) / 6) : 1,
            }}
          >
            {m.text}
          </div>
        );
      })}

      {/* Board */}
      {COLS.map((c, i) => (
        <div key={c} style={{position: 'absolute', left: COL_X(i), top: 230, width: 250, fontFamily: SANS, fontSize: 22, fontWeight: 700, color: i === 2 ? C.teal : i === 1 ? C.amber : C.dim, letterSpacing: 2, opacity: ease(frame, 4, 16)}}>
          {c.toUpperCase()}
          <div style={{marginTop: 10, height: 2, background: 'rgba(255,255,255,0.08)'}} />
        </div>
      ))}
      {TASKS.map((task, i) => {
        // current column with spring between moves
        let x = COL_X(task.moves[0][1]);
        for (let k = 1; k < task.moves.length; k++) {
          const [at, col] = task.moves[k];
          const p = pop(frame, fps, at, {damping: 15, stiffness: 160});
          x = lerp(x, COL_X(col), p);
        }
        const col = task.moves.filter((m) => frame >= m[0]).slice(-1)[0][1];
        const y = 300 + i * 112;
        const appear = pop(frame, fps, 6 + i * 3);
        const border = col === 2 ? C.teal : col === 1 ? C.amber : 'rgba(255,255,255,0.12)';
        return (
          <div
            key={task.t}
            style={{
              position: 'absolute',
              left: x,
              top: y,
              width: 250,
              height: 90,
              borderRadius: 16,
              background: C.panel2,
              border: `1.5px solid ${border}`,
              boxShadow: '0 16px 40px rgba(0,0,0,0.45)',
              transform: `scale(${appear})`,
              display: 'flex',
              alignItems: 'center',
              gap: 14,
              padding: '0 16px',
            }}
          >
            <Chip agent={agentById(task.who)} size={48} />
            <div>
              <div style={{fontFamily: SANS, fontSize: 19, fontWeight: 700, color: C.text}}>{task.t}</div>
              <div style={{fontFamily: MONO, fontSize: 15, color: col === 2 ? C.teal : C.dim, marginTop: 4}}>{col === 2 ? '✓ patch ready' : col === 1 ? 'running…' : 'queued'}</div>
            </div>
          </div>
        );
      })}
      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.9) 0%, transparent 25%)'}} />
      {frame < 92 ? (
        <Caption text="They split the work." from={6} accent={['split']} x={120} y={930} size={64} />
      ) : (
        <Caption text="They talk to each other." from={92} accent={['talk']} x={120} y={930} size={64} />
      )}
    </AbsoluteFill>
  );
};
