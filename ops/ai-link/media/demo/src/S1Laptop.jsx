import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, MONO, AGENTS, pop, ease, noise} from './theme.js';
import {Backdrop, Caption, Logo} from './parts.jsx';
import {WIN, TermWindow} from './S1Desktop.jsx';

const CLOSE = 128; // lid starts closing
const SHUT = 150; // lid closed

// Screen 1920x1080 scaled into the laptop display.
const SCR = {x: 200, y: 90, w: 1260, h: 709};
const K = SCR.w / 1920;

export const S1Laptop = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const heat = ease(frame, 10, CLOSE, 0.2, 1);
  const lid = ease(frame, CLOSE, SHUT, 0, 1, (t) => t * t);
  const dying = frame >= CLOSE - 10;
  const cpu = Math.min(100, Math.round(ease(frame, 0, 70, 38, 100)));
  const shake = frame < CLOSE ? heat * 3 : 0;
  return (
    <AbsoluteFill>
      <Backdrop glow={C.red} strength={0.05 + heat * 0.12} glowY={45} />

      {/* CPU / fan readout */}
      <div style={{position: 'absolute', right: 70, top: 50, textAlign: 'right', fontFamily: SANS, opacity: frame < SHUT ? 1 : 0.3}}>
        <div style={{fontSize: 20, color: C.dim, fontWeight: 700, letterSpacing: 2}}>YOUR LAPTOP · CPU</div>
        <div style={{fontSize: 92, fontWeight: 800, color: cpu > 90 ? C.red : C.amber, lineHeight: 1}}>{frame < SHUT ? cpu : 0}%</div>
        <div style={{fontFamily: MONO, fontSize: 20, color: C.dim, marginTop: 6}}>fan {frame < SHUT ? Math.round(2400 + heat * 4100) : 0} rpm</div>
      </div>

      {/* laptop */}
      <div style={{position: 'absolute', left: 0, top: 0, width: 1920, height: 1080, transform: `translate(${noise(1, frame) * shake}px, ${noise(4, frame) * shake}px)`}}>
        {/* lid (screen) */}
        <div
          style={{
            position: 'absolute',
            left: SCR.x - 22,
            top: SCR.y - 22,
            width: SCR.w + 44,
            height: SCR.h + 44,
            borderRadius: '26px 26px 6px 6px',
            background: '#1C2129',
            border: '2px solid #333B46',
            transformOrigin: '50% 100%',
            transform: `perspective(1600px) rotateX(${-lid * 88}deg)`,
            boxShadow: '0 40px 100px rgba(0,0,0,0.6)',
          }}
        >
          <div style={{position: 'absolute', left: 22, top: 22, width: SCR.w, height: SCR.h, background: '#0A0D12', overflow: 'hidden', borderRadius: 6}}>
            <div style={{position: 'absolute', left: 0, top: 0, width: 1920, height: 1080, transform: `scale(${K})`, transformOrigin: '0 0'}}>
              {WIN.map((w, i) => (
                <TermWindow key={i} w={w} i={i} frame={frame} fps={fps} heat={heat * 0.4} />
              ))}
              {dying
                ? WIN.map((w, i) => {
                    const a = ease(frame, CLOSE - 10 + i * 2, CLOSE - 4 + i * 2);
                    return (
                      <div key={i} style={{position: 'absolute', left: w.x, top: w.y + 40, width: w.w, height: w.h - 40, background: `rgba(10,10,14,${0.82 * a})`, display: 'flex', alignItems: 'center', justifyContent: 'center', fontFamily: MONO, fontSize: 34, fontWeight: 700, color: C.red, opacity: a}}>
                        ✗ session terminated
                      </div>
                    );
                  })
                : null}
            </div>
            <AbsoluteFill style={{background: `rgba(0,0,0,${lid})`}} />
          </div>
        </div>
        {/* base */}
        <div style={{position: 'absolute', left: SCR.x - 120, top: SCR.y + SCR.h + 22, width: SCR.w + 240, height: 34, borderRadius: '6px 6px 30px 30px', background: 'linear-gradient(180deg, #3A424E, #232931)', boxShadow: '0 30px 60px rgba(0,0,0,0.6)'}} />
      </div>

      {/* after the lid shuts: what died */}
      {frame >= SHUT ? (
        <div style={{position: 'absolute', left: 0, right: 0, top: 240, display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: '16px 22px', padding: '0 220px'}}>
          {AGENTS.map((a, i) => {
            const p = pop(frame, fps, SHUT + 2 + i * 3, {damping: 14});
            return (
              <div key={a.id} style={{display: 'flex', alignItems: 'center', gap: 12, background: 'rgba(255,93,108,0.1)', border: `1px solid ${C.red}66`, borderRadius: 14, padding: '12px 18px', transform: `scale(${p})`, opacity: p}}>
                <Logo agent={a} size={34} style={{filter: 'grayscale(1)', opacity: 0.7}} />
                <span style={{fontFamily: MONO, fontSize: 24, color: C.red}}>{a.name} — stopped</span>
              </div>
            );
          })}
        </div>
      ) : null}

      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.95) 0%, transparent 24%)'}} />
      {frame < 64 ? (
        <Caption text="8 AI agents. All on one laptop." from={4} accent={['one']} x={110} y={950} size={66} />
      ) : frame < CLOSE ? (
        <Caption text="Limits. Prompts. Waiting. Copy, paste." from={64} accent={['Waiting.']} x={110} y={950} size={66} />
      ) : (
        <Caption text="Close the laptop — and every agent dies." from={CLOSE} accent={['dies.']} x={110} y={950} size={66} />
      )}
    </AbsoluteFill>
  );
};
