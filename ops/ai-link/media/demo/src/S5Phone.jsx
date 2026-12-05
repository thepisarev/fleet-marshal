import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig} from 'remotion';
import {C, SANS, MONO, pop, ease} from './theme.js';
import {Backdrop, Caption} from './parts.jsx';
import {Mark} from './Mark.jsx';

const TG = {bg: '#0E1621', in: '#182533', out: '#2B5278', btn: '#1E2C3A', btnHi: '#2F6EA5', text: '#F5F5F5', sub: '#8DA2B5'};

const Btn = ({children, press = 0, w = '100%'}) => (
  <div
    style={{
      width: w,
      height: 54,
      borderRadius: 12,
      background: press > 0 ? TG.btnHi : TG.btn,
      color: TG.text,
      fontFamily: SANS,
      fontWeight: 600,
      fontSize: 21,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      transform: `scale(${1 - press * 0.06})`,
      boxShadow: press > 0 ? `0 0 30px ${TG.btnHi}` : 'none',
    }}
  >
    {children}
  </div>
);

const Card = ({head, headColor, title, body, sub, buttons}) => (
  <div style={{background: TG.in, borderRadius: 20, padding: '20px 22px', width: 470, boxSizing: 'border-box'}}>
    <div style={{fontFamily: SANS, fontWeight: 800, fontSize: 24, color: headColor}}>{head}</div>
    <div style={{fontFamily: MONO, fontSize: 19, color: TG.sub, marginTop: 10}}>{title}</div>
    {body ? <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 25, color: TG.text, marginTop: 10, lineHeight: 1.3}}>{body}</div> : null}
    {sub ? <div style={{fontFamily: MONO, fontSize: 18, color: TG.sub, marginTop: 8}}>{sub}</div> : null}
    <div style={{display: 'flex', flexDirection: 'column', gap: 8, marginTop: 16}}>{buttons}</div>
  </div>
);

export const S5Phone = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const slide = pop(frame, fps, 0, {damping: 16, stiffness: 140});
  const press1 = frame >= 46 && frame < 58 ? 1 : 0;
  const press2 = frame >= 132 && frame < 144 ? 1 : 0;

  const msgs = [
    {at: 8, h: 330, align: 'left', node: (
      <Card
        head="❓ Claude is waiting for an answer"
        headColor={C.amber}
        title="Fix CSV export"
        body="Keep the header row in an empty export?"
        buttons={[
          <div key="r" style={{display: 'flex', gap: 8}}>
            <Btn press={press1}>Reply with text</Btn>
            <Btn w="46%">Stop…</Btn>
          </div>,
          <Btn key="t">Technical details</Btn>,
        ]}
      />
    )},
    {at: 60, h: 80, align: 'right', node: (
      <div style={{background: TG.out, color: TG.text, fontFamily: SANS, fontSize: 25, fontWeight: 500, padding: '16px 22px', borderRadius: '20px 20px 6px 20px'}}>
        Keep the header row. <span style={{fontSize: 16, color: '#9CC6EE'}}>✓✓</span>
      </div>
    )},
    {at: 78, h: 50, align: 'center', node: (
      <div style={{fontFamily: SANS, fontSize: 18, color: TG.sub, background: 'rgba(255,255,255,0.06)', padding: '8px 16px', borderRadius: 999}}>Accepted by Claude · working</div>
    )},
    {at: 104, h: 270, align: 'left', node: (
      <Card
        head="✅ Claude finished"
        headColor={C.teal}
        title="Fix CSV export"
        sub="demo/exporter · 8 min"
        buttons={[
          <div key="r" style={{display: 'flex', gap: 8}}>
            <Btn press={press2}>Show result</Btn>
            <Btn w="46%">Files</Btn>
          </div>,
        ]}
      />
    )},
    {at: 146, h: 110, align: 'left', node: (
      <div style={{background: TG.in, borderRadius: 20, padding: '18px 22px', width: 470, boxSizing: 'border-box', fontFamily: MONO, fontSize: 20, color: TG.text, lineHeight: 1.5}}>
        <span style={{color: C.teal}}>+42</span> <span style={{color: C.red}}>−7</span> · 3 files
        <br />
        <span style={{color: C.teal}}>✓ tests passed · patch ready</span>
      </div>
    )},
  ];

  // Bottom-anchored stack: messages push older ones up.
  const GAP = 18;
  let y = 0;
  const placed = [];
  for (let i = msgs.length - 1; i >= 0; i--) {
    const m = msgs[i];
    const a = pop(frame, fps, m.at, {damping: 15, stiffness: 200});
    if (frame < m.at) continue;
    placed.push({...m, a, bottom: y});
    y += (m.h + GAP) * a;
  }

  return (
    <AbsoluteFill>
      <Backdrop glow="#2F6EA5" strength={0.16} glowX={65} />
      <Caption text="You decide." from={4} accent={['decide.']} x={130} y={380} size={92} />
      <Caption text="From your phone." from={18} x={130} y={490} size={92} color={C.dim} />
      <div
        style={{
          position: 'absolute',
          left: 1080,
          top: 70,
          width: 540,
          height: 1000,
          borderRadius: 64,
          background: '#05070A',
          border: '3px solid #2A333D',
          boxShadow: '0 60px 120px rgba(0,0,0,0.7), 0 0 0 10px #10151C',
          transform: `translateY(${(1 - slide) * 900}px) rotate(${(1 - slide) * 8}deg)`,
          overflow: 'hidden',
        }}
      >
        <div style={{position: 'absolute', inset: 14, borderRadius: 52, background: TG.bg, overflow: 'hidden'}}>
          <div style={{height: 96, display: 'flex', alignItems: 'center', gap: 16, padding: '24px 26px 0', background: '#17212B'}}>
            <div style={{width: 52, height: 52, borderRadius: 26, background: '#0B0F15', display: 'flex', alignItems: 'center', justifyContent: 'center'}}>
              <Mark size={40} glow={0.3} />
            </div>
            <div>
              <div style={{fontFamily: SANS, fontWeight: 700, fontSize: 24, color: TG.text}}>Fleet Marshal</div>
              <div style={{fontFamily: SANS, fontSize: 17, color: '#6AB2F2'}}>bot</div>
            </div>
          </div>
          {placed.map((m, i) => (
            <div
              key={i}
              style={{
                position: 'absolute',
                bottom: 28 + m.bottom,
                left: 20,
                right: 20,
                display: 'flex',
                justifyContent: m.align === 'right' ? 'flex-end' : m.align === 'center' ? 'center' : 'flex-start',
                opacity: m.a,
                transform: `translateY(${(1 - m.a) * 40}px) scale(${0.92 + 0.08 * m.a})`,
                transformOrigin: m.align === 'right' ? 'right bottom' : 'left bottom',
              }}
            >
              {m.node}
            </div>
          ))}
        </div>
      </div>
      <div style={{position: 'absolute', left: 134, top: 640, fontFamily: MONO, fontSize: 26, color: C.dim, opacity: ease(frame, 30, 44)}}>
        one question · one tap · patch ready
      </div>
    </AbsoluteFill>
  );
};
