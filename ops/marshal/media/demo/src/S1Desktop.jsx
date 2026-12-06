import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, MONO, AGENTS, pop, ease, noise, lerp} from './theme.js';
import {Caption, Logo, Flash} from './parts.jsx';

const BOOM = 150;

// Realistic windows: what a power user actually juggles.
export const WIN = [
  {a: 0, x: 40, y: 80, w: 620, h: 360, lines: ['$ claude', '> fix the CSV export bug', '● Reading src/export.ts…', '⚠ You\'ve reached your usage limit.', '  Resets at 17:00.'], warn: 3},
  {a: 1, x: 560, y: 120, w: 600, h: 340, lines: ['$ codex', '> fix the CSV export bug', '● Plan: 4 steps', '? Allow command: npm test  [y/N]', '  waiting for approval…'], warn: 3},
  {a: 2, x: 1110, y: 70, w: 560, h: 330, lines: ['gemini › fix the CSV export bug', '✦ I need more context.', '  Paste src/export.ts and the tests', '  so I can continue.', ''], warn: 1},
  {a: 3, x: 200, y: 420, w: 560, h: 320, lines: ['grok › review export.ts', '⚠ Rate limited. Try again in 4m.', '', '', ''], warn: 1},
  {a: 5, x: 760, y: 470, w: 560, h: 320, lines: ['deepseek › write tests for export', '● Writing tests…', '✗ Context window full (128k).', '  Start a new chat?', ''], warn: 2},
  {a: 4, x: 1300, y: 420, w: 560, h: 320, lines: ['kimi › explain the bug', '● Done. Want me to fix it?', '  (needs your answer)', '', ''], warn: 2},
];

const NOTES = [
  {a: 0, t: 'Usage limit reached', b: 'Resets at 17:00'},
  {a: 1, t: 'Approval needed', b: 'Run "npm test"?'},
  {a: 2, t: 'Waiting for you', b: 'Paste more context'},
  {a: 3, t: 'Rate limited', b: 'Try again in 4 min'},
  {a: 5, t: 'Context window full', b: 'Start a new chat?'},
  {a: 4, t: 'Needs your answer', b: 'Should I fix it?'},
  {a: 6, t: 'Session expired', b: 'Log in again'},
  {a: 7, t: 'Build failed', b: 'Check the logs'},
];

export const TermWindow = ({w, i, frame, fps, heat}) => {
  const agent = AGENTS[w.a];
  const p = pop(frame, fps, i * 6);
  const shake = heat * 10;
  const jx = noise(i + 2, frame) * shake;
  const jy = noise(i + 5, frame) * shake;
  const shown = Math.floor(ease(frame, 8 + i * 6, 70 + i * 6, 0, w.lines.length * 18));
  let budget = shown;
  return (
    <div
      style={{
        position: 'absolute',
        left: w.x + jx,
        top: w.y + jy,
        width: w.w,
        height: w.h,
        borderRadius: 14,
        background: '#0D1117',
        border: '1px solid rgba(255,255,255,0.12)',
        boxShadow: '0 30px 80px rgba(0,0,0,0.7)',
        transform: `scale(${0.85 + 0.15 * p})`,
        opacity: p,
        overflow: 'hidden',
      }}
    >
      <div style={{height: 40, display: 'flex', alignItems: 'center', gap: 8, padding: '0 14px', background: '#1A2029'}}>
        {['#FF5F57', '#FEBC2E', '#28C840'].map((c) => (
          <div key={c} style={{width: 12, height: 12, borderRadius: 6, background: c}} />
        ))}
        <div style={{marginLeft: 12, display: 'flex', alignItems: 'center', gap: 10, fontFamily: SANS, fontSize: 19, fontWeight: 600, color: '#C9D1D9'}}>
          <Logo agent={agent} size={22} />
          {agent.name} — ~/projects/shop
        </div>
      </div>
      <div style={{padding: '16px 20px', fontFamily: MONO, fontSize: 21, lineHeight: 1.6}}>
        {w.lines.map((line, k) => {
          const take = Math.max(0, Math.min(line.length, budget));
          budget -= 18;
          const isWarn = k === w.warn || k === w.warn + 1;
          const color = isWarn ? (line.includes('limit') || line.includes('✗') || line.includes('Rate') ? C.red : C.amber) : k === 0 ? '#7EE787' : '#C9D1D9';
          return (
            <div key={k} style={{color, whiteSpace: 'pre', minHeight: 33}}>
              {line.slice(0, take)}
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const S1Desktop = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const heat = ease(frame, 60, BOOM, 0, 1, (t) => t * t);
  const exploded = frame >= BOOM;
  const boomT = interpolate(frame, [BOOM, BOOM + 24], [0, 1], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'});
  const minutes = Math.round(ease(frame, 0, BOOM, 9 * 60, 25 * 60 + 40, (t) => t));
  const hh = String(Math.floor(minutes / 60) % 24).padStart(2, '0');
  const mm = String(minutes % 60).padStart(2, '0');
  const notesShown = Math.min(NOTES.length, Math.floor(ease(frame, 30, 130, 0, NOTES.length + 0.99, (t) => t)));
  const overflow = Math.round(ease(frame, 110, BOOM, 0, 23, (t) => t));
  // the one task the human keeps copy-pasting between windows
  const hops = [0, 1, 2, 4, 3, 5];
  const hopT = Math.max(0, frame - 20) / 18;
  const hi = Math.min(hops.length - 2, Math.floor(hopT));
  const ht = Math.min(1, hopT - hi);
  const A = WIN[hops[hi]];
  const B = WIN[hops[hi + 1]];
  const clip = {x: lerp(A.x + A.w / 2, B.x + B.w / 2, ht), y: lerp(A.y + 100, B.y + 100, ht) - Math.sin(ht * Math.PI) * 120};
  const glitch = frame > BOOM - 22 && frame < BOOM + 6 ? 1 : 0;

  const Scene = ({dx = 0, tint}) => (
    <AbsoluteFill style={{transform: `translateX(${dx}px)`, mixBlendMode: tint ? 'screen' : 'normal', opacity: tint ? 0.55 : 1, filter: tint ? `drop-shadow(0 0 0 ${tint})` : 'none'}}>
      {WIN.map((w, i) => (
        <TermWindow key={i} w={w} i={i} frame={frame} fps={fps} heat={heat} />
      ))}
    </AbsoluteFill>
  );

  return (
    <AbsoluteFill style={{background: '#0A0D12', overflow: 'hidden'}}>
      <AbsoluteFill style={{background: `radial-gradient(ellipse at 50% 50%, rgba(255,60,80,${0.05 + heat * 0.25}), transparent 70%)`}} />
      {/* menu bar */}
      <div style={{position: 'absolute', left: 0, right: 0, top: 0, height: 40, background: 'rgba(20,24,30,0.9)', display: 'flex', alignItems: 'center', padding: '0 24px', fontFamily: SANS, fontSize: 19, color: '#E6EDF3', gap: 26}}>
        <span style={{fontWeight: 700}}>Terminal</span>
        <span style={{opacity: 0.6}}>Shell</span>
        <span style={{opacity: 0.6}}>Window</span>
        <span style={{marginLeft: 'auto', fontVariantNumeric: 'tabular-nums', fontWeight: 700, color: heat > 0.5 ? C.red : '#E6EDF3'}}>
          {minutes >= 24 * 60 ? 'Wed' : 'Tue'} {hh}:{mm}
        </span>
      </div>

      {!exploded ? (
        <>
          <Scene />
          {glitch ? (
            <>
              <Scene dx={14} tint="#ff0040" />
              <Scene dx={-14} tint="#00e5ff" />
            </>
          ) : null}

          {/* clipboard: the same task, again and again */}
          {frame > 20 && frame < BOOM - 10 ? (
            <div style={{position: 'absolute', left: clip.x, top: clip.y, transform: 'translate(-50%,-50%) rotate(-3deg)', fontFamily: MONO, fontSize: 22, fontWeight: 700, color: '#0B0F15', background: '#FFFFFF', padding: '10px 16px', borderRadius: 10, boxShadow: '0 14px 30px rgba(0,0,0,0.6)'}}>
              {ht < 0.5 ? '⌘C' : '⌘V'} · "fix the CSV export bug"
            </div>
          ) : null}

          {/* notifications */}
          <div style={{position: 'absolute', right: 24, top: 56, width: 420, display: 'flex', flexDirection: 'column', gap: 10}}>
            {NOTES.slice(0, notesShown).slice(-5).map((n, k) => (
              <div key={n.t} style={{display: 'flex', gap: 14, alignItems: 'center', background: 'rgba(40,46,56,0.92)', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 18, padding: '14px 16px', boxShadow: '0 16px 40px rgba(0,0,0,0.5)'}}>
                <Logo agent={AGENTS[n.a]} size={40} />
                <div>
                  <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 20, color: '#F0F3F6'}}>{AGENTS[n.a].name}: {n.t}</div>
                  <div style={{fontFamily: SANS, fontSize: 17, color: '#A9B4BE'}}>{n.b}</div>
                </div>
              </div>
            ))}
            {overflow > 0 ? (
              <div style={{alignSelf: 'flex-end', fontFamily: SANS, fontWeight: 800, fontSize: 22, color: '#0B0F15', background: C.red, borderRadius: 999, padding: '6px 14px'}}>+{overflow} more</div>
            ) : null}
          </div>
        </>
      ) : (
        <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center'}}>
          {Array.from({length: 50}).map((_, k) => {
            const ang = (k / 50) * Math.PI * 2;
            const d = (500 + (k % 6) * 140) * (1 - Math.pow(1 - boomT, 3));
            const s = 12 + (k % 4) * 8;
            return <div key={k} style={{position: 'absolute', left: 960 + Math.cos(ang) * d - s / 2, top: 540 + Math.sin(ang) * d - s / 2, width: s, height: s, borderRadius: 4, background: k % 3 ? C.red : C.amber, opacity: 1 - boomT, transform: `rotate(${k * 30 + boomT * 200}deg)`}} />;
          })}
          <div style={{fontSize: 260, transform: `scale(${0.6 + 0.6 * pop(frame, fps, BOOM, {damping: 8})})`}}>🤯</div>
        </AbsoluteFill>
      )}
      <Flash at={BOOM} dur={10} />
      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(10,13,18,0.92) 0%, transparent 26%)'}} />
      {frame < 60 ? (
        <Caption text="8 AI subscriptions. 8 terminals." from={4} accent={['8']} x={110} y={950} size={64} />
      ) : frame < BOOM ? (
        <Caption text="One of you." from={60} accent={['One']} x={110} y={950} size={64} />
      ) : (
        <Caption text="Your brain can't keep up." from={BOOM} accent={['brain']} x={110} y={950} size={64} />
      )}
    </AbsoluteFill>
  );
};
