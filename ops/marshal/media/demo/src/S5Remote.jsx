import React from 'react';
import {AbsoluteFill, Img, staticFile, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';
import {Backdrop, Caption, Chip} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {agentById} from './Machines.jsx';

const TAP = 120;

const ROWS = [
  {agent: 'codex', title: 'Full test suite', where: 'Home server', st: 'done'},
  {agent: 'claude', title: 'Overnight refactor', where: 'VPS', st: 'done'},
  {agent: 'kimi', title: 'Dependency updates', where: 'VPS', st: 'done'},
  {agent: 'gemini', title: 'Keep header row in empty export?', where: 'Laptop', st: 'ask'},
  {agent: 'deepseek', title: 'Build Docker image', where: 'Home server', st: 'run'},
];

export const S5Remote = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const ph = pop(frame, fps, 0, {damping: 16, stiffness: 140});
  const answered = frame >= TAP + 6;
  return (
    <AbsoluteFill>
      <Backdrop glow="#2F6EA5" strength={0.16} glowX={62} />
      <div style={{position: 'absolute', left: 110, top: 300, width: 760}}>
        <Caption text="One remote" from={6} x={0} y={0} size={104} />
        <Caption text="for every agent" from={14} x={0} y={120} size={70} color={C.dim} />
        <Caption text="on every machine." from={22} accent={['every', 'machine.']} x={0} y={210} size={70} color={C.dim} />
        <div style={{position: 'absolute', top: 360, fontFamily: MONO, fontSize: 26, color: C.dim, opacity: ease(frame, 40, 54), lineHeight: 1.6}}>
          laptop · home server · VPS
          <br />
          one chat, one list, one tap
        </div>
      </div>
      <div style={{position: 'absolute', left: 1060, top: 60, width: 640, height: 960, borderRadius: 64, background: '#05070A', border: '3px solid #2A333D', boxShadow: '0 60px 120px rgba(0,0,0,0.7)', transform: `translateY(${(1 - ph) * 800}px)`, overflow: 'hidden'}}>
        <div style={{position: 'absolute', inset: 14, borderRadius: 52, background: '#0E1621', overflow: 'hidden'}}>
          <div style={{height: 100, display: 'flex', alignItems: 'center', gap: 16, padding: '24px 26px 0', background: '#17212B'}}>
            <div style={{width: 54, height: 54, borderRadius: 27, background: '#0B0F15', display: 'flex', alignItems: 'center', justifyContent: 'center'}}>
              <Mark size={40} glow={0.3} />
            </div>
            <div>
              <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 25, color: '#F5F5F5'}}>Marshal</div>
              <div style={{fontFamily: SANS, fontSize: 17, color: '#6AB2F2'}}>3 machines · 8 agents</div>
            </div>
          </div>
          <div style={{padding: '22px 22px 0'}}>
            <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 30, color: '#F5F5F5', opacity: ease(frame, 10, 20)}}>Good morning ☀️</div>
            <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 22, color: C.teal, marginTop: 6, opacity: ease(frame, 16, 26)}}>{answered ? '4 patches ready' : '3 patches ready'} · 1 question</div>
          </div>
          <div style={{padding: '18px 18px', display: 'flex', flexDirection: 'column', gap: 12}}>
            {ROWS.map((r, i) => {
              const a = pop(frame, fps, 24 + i * 6, {damping: 15});
              const st = r.st === 'ask' && answered ? 'done' : r.st;
              const col = st === 'done' ? C.teal : st === 'ask' ? C.amber : C.violet;
              return (
                <div key={r.title} style={{background: '#182533', borderRadius: 18, padding: '14px 16px', borderLeft: `5px solid ${col}`, opacity: a, transform: `translateX(${(1 - a) * 60}px)`}}>
                  <div style={{display: 'flex', alignItems: 'center', gap: 12}}>
                    <Chip agent={agentById(r.agent)} size={44} />
                    <div style={{flex: 1}}>
                      <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 21, color: '#F5F5F5'}}>{r.title}</div>
                      <div style={{fontFamily: MONO, fontSize: 16, color: '#8DA2B5', marginTop: 3}}>
                        {agentById(r.agent).name} · {r.where}
                      </div>
                    </div>
                    <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 18, color: col}}>{st === 'done' ? '✓' : st === 'ask' ? '❓' : '●'}</div>
                  </div>
                  {r.st === 'ask' && !answered ? (
                    <div style={{display: 'flex', gap: 8, marginTop: 12}}>
                      {['Yes', 'No'].map((b, k) => (
                        <div key={b} style={{flex: 1, height: 46, borderRadius: 12, background: k === 0 && frame >= TAP ? '#2F6EA5' : '#1E2C3A', color: '#F5F5F5', fontFamily: SANS, fontWeight: 700, fontSize: 20, display: 'flex', alignItems: 'center', justifyContent: 'center', transform: `scale(${k === 0 && frame >= TAP ? 0.94 : 1})`}}>
                          {b}
                        </div>
                      ))}
                    </div>
                  ) : null}
                  {r.st === 'run' ? (
                    <div style={{marginTop: 10, height: 7, borderRadius: 4, background: 'rgba(255,255,255,0.08)', overflow: 'hidden'}}>
                      <div style={{width: `${ease(frame, 20, 200, 62, 96)}%`, height: '100%', background: C.violet}} />
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const S6Anywhere = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const cmd = 'marshal node add office-pc';
  const typed = Math.max(0, Math.min(cmd.length, Math.floor((frame - 24) / 1.3)));
  const ok = frame > 24 + cmd.length * 1.3 + 8;
  const items = [
    {logo: 'apple.svg', t: 'Mac'},
    {logo: 'linux.svg', t: 'Linux'},
    {cloud: true, t: 'Any VPS'},
  ];
  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.14} />
      <AbsoluteFill style={{alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 60}}>
        <div style={{display: 'flex', gap: 90}}>
          {items.map((it, i) => {
            const p = pop(frame, fps, i * 5);
            return (
              <div key={it.t} style={{display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 16, transform: `scale(${p})`}}>
                <div style={{width: 150, height: 150, borderRadius: 36, background: C.panel2, border: '1.5px solid rgba(255,255,255,0.12)', display: 'flex', alignItems: 'center', justifyContent: 'center'}}>
                  {it.cloud ? (
                    <svg width="86" height="86" viewBox="0 0 40 40">
                      <path d="M12 28h17a7 7 0 0 0 0-14 9 9 0 0 0-17 2 6 6 0 0 0 0 12z" stroke="#fff" strokeWidth="2.4" fill="none" strokeLinejoin="round" />
                    </svg>
                  ) : (
                    <Img src={staticFile(`logos/${it.logo}`)} style={{width: 84, height: 84}} />
                  )}
                </div>
                <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 30, color: C.text}}>{it.t}</div>
              </div>
            );
          })}
        </div>
        <div style={{fontFamily: MONO, fontSize: 40, color: C.text, background: 'rgba(255,255,255,0.05)', border: `1.5px solid ${ok ? C.teal : 'rgba(255,255,255,0.14)'}`, borderRadius: 18, padding: '20px 34px', minWidth: 760, opacity: ease(frame, 18, 26)}}>
          <span style={{color: C.teal}}>$ </span>
          {cmd.slice(0, typed)}
          {ok ? (
            <div style={{fontSize: 30, color: C.teal, marginTop: 12}}>✓ office-pc joined the fleet · 4 machines</div>
          ) : (
            <span style={{opacity: Math.floor(frame / 8) % 2 ? 0 : 1, color: C.teal}}>▍</span>
          )}
        </div>
      </AbsoluteFill>
      <Caption text="Add any machine in one command." from={4} accent={['any', 'machine']} x={90} y={970} size={56} />
    </AbsoluteFill>
  );
};
