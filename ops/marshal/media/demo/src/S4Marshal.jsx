import React from 'react';
import {AbsoluteFill, useCurrentFrame, useVideoConfig, interpolate} from 'remotion';
import {C, SANS, MONO, pop, ease, qb, lerp} from './theme.js';
import {Backdrop, Caption, Chip} from './parts.jsx';
import {Mark} from './Mark.jsx';
import {agentById} from './Machines.jsx';

// Hub and spoke: every line goes through the Marshal. Agents never talk to each other.
const HUB = {x: 900, y: 560};
const USER = {x: 190, y: 560};

const MACH = [
  {name: 'MacBook', x: 1390, y: 130, slots: ['claude', 'gemini']},
  {name: 'Home server', x: 1390, y: 430, slots: ['codex', 'deepseek']},
  {name: 'VPS', x: 1390, y: 730, slots: ['grok', 'kimi']},
];
const SLOT = (m, k) => ({x: m.x + 190 + k * 140, y: m.y + 120});

// Jobs: dispatched from the hub to a machine slot; some wait in the queue first.
// reroute: Claude hits its limit and the Marshal moves the job to Codex.
const JOBS = [
  {label: 'Plan', m: 0, k: 0, at: 40, done: 150, reroute: {at: 104, m: 1, k: 0}},
  {label: 'Parser', m: 1, k: 0, at: 46, done: 120},
  {label: 'Tests', m: 2, k: 0, at: 52, done: 135},
  {label: 'Docs', m: 0, k: 1, at: 58, done: 125},
  {label: 'Schema', m: 1, k: 1, at: 64, done: 140},
  {label: 'Review', m: 2, k: 1, at: 70, done: 150},
  {label: 'Fixtures', m: 1, k: 1, at: 76, queued: true, start: 140, done: 178},
  {label: 'Lint', m: 2, k: 0, at: 82, queued: true, start: 135, done: 172},
];

const LIMITS = [
  {id: 'claude', to: 1.0},
  {id: 'codex', to: 0.93},
  {id: 'gemini', to: 0.88},
  {id: 'grok', to: 0.9},
  {id: 'deepseek', to: 0.86},
  {id: 'kimi', to: 0.91},
];

const Spoke = ({a, b, color, opacity, width = 3}) => (
  <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={color} strokeOpacity={opacity} strokeWidth={width} strokeLinecap="round" />
);

const Packet = ({p, text, color, scale = 1}) => (
  <div
    style={{
      position: 'absolute',
      left: p.x,
      top: p.y,
      transform: `translate(-50%, -50%) scale(${scale})`,
      fontFamily: SANS,
      fontWeight: 800,
      fontSize: 20,
      color: '#0B0F15',
      background: color,
      padding: '7px 14px',
      borderRadius: 999,
      whiteSpace: 'nowrap',
      boxShadow: `0 0 26px ${color}99`,
    }}
  >
    {text}
  </div>
);

export const S4Marshal = () => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const radar = (frame * 4) % 360;
  const claudeOut = frame >= 100;

  const slotOf = (job) => (job.reroute && frame >= job.reroute.at ? job.reroute : job);

  return (
    <AbsoluteFill>
      <Backdrop glow={C.teal} strength={0.13} glowX={47} />

      {/* Spokes */}
      <svg width="1920" height="1080" style={{position: 'absolute'}}>
        <Spoke a={USER} b={HUB} color={C.text} opacity={0.18 * ease(frame, 0, 10)} width={4} />
        {MACH.map((m) =>
          m.slots.map((_, k) => <Spoke key={m.name + k} a={HUB} b={SLOT(m, k)} color={C.teal} opacity={0.14 * ease(frame, 20, 34)} />),
        )}
      </svg>

      {/* You */}
      <div style={{position: 'absolute', left: USER.x - 120, top: USER.y - 150, width: 240, textAlign: 'center', transform: `scale(${pop(frame, fps, 0)})`}}>
        <div style={{display: 'flex', justifyContent: 'center', gap: 14, alignItems: 'flex-end'}}>
          <svg width="120" height="90" viewBox="0 0 40 30">
            <rect x="5" y="3" width="30" height="19" rx="2" fill="#121A24" stroke={C.text} strokeWidth="1.6" />
            <path d="M1 26h38" stroke={C.text} strokeWidth="2" strokeLinecap="round" />
          </svg>
          <svg width="46" height="80" viewBox="0 0 16 28">
            <rect x="1" y="1" width="14" height="26" rx="3" fill="#121A24" stroke={C.text} strokeWidth="1.4" />
          </svg>
        </div>
        <div style={{marginTop: 14, fontFamily: SANS, fontSize: 32, fontWeight: 800, color: C.text}}>You</div>
        <div style={{fontFamily: MONO, fontSize: 18, color: C.dim}}>laptop or phone</div>
      </div>

      {/* The Marshal */}
      <div style={{position: 'absolute', left: HUB.x - 170, top: HUB.y - 170, width: 340, height: 340, transform: `scale(${pop(frame, fps, 4)})`}}>
        <div
          style={{
            position: 'absolute',
            inset: 0,
            borderRadius: '50%',
            border: `2px solid ${C.teal}55`,
            background: `conic-gradient(from ${radar}deg, ${C.teal}55, transparent 60deg, transparent 360deg)`,
          }}
        />
        <div style={{position: 'absolute', inset: 50, borderRadius: '50%', border: `1px solid ${C.teal}33`}} />
        <div style={{position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center'}}>
          <Mark size={150} glow={1.4} />
          <div style={{marginTop: 4, fontFamily: SANS, fontSize: 34, fontWeight: 800, color: C.text}}>Marshal</div>
        </div>
      </div>

      {/* Machines */}
      {MACH.map((m, mi) => (
        <div
          key={m.name}
          style={{
            position: 'absolute',
            left: m.x,
            top: m.y,
            width: 470,
            height: 240,
            borderRadius: 26,
            background: `linear-gradient(160deg, ${C.panel2}, ${C.panel})`,
            border: '1.5px solid rgba(255,255,255,0.10)',
            boxShadow: '0 30px 60px rgba(0,0,0,0.5)',
            transform: `translateX(${(1 - pop(frame, fps, 8 + mi * 4)) * 200}px)`,
            opacity: pop(frame, fps, 8 + mi * 4),
          }}
        >
          <div style={{padding: '16px 22px', fontFamily: MONO, fontSize: 22, color: C.dim}}>{m.name}</div>
          {/* queue */}
          <div style={{position: 'absolute', left: 22, top: 70, fontFamily: SANS, fontSize: 15, fontWeight: 700, color: C.dim, letterSpacing: 2}}>QUEUE</div>
          {JOBS.filter((j) => j.queued && j.m === mi && frame >= j.at + 20 && frame < j.start).map((j, qi) => (
            <div key={j.label} style={{position: 'absolute', left: 22, top: 100 + qi * 40, fontFamily: SANS, fontWeight: 700, fontSize: 18, color: C.amber, background: `${C.amber}22`, border: `1px solid ${C.amber}66`, borderRadius: 10, padding: '5px 10px'}}>
              {j.label}
            </div>
          ))}
          {m.slots.map((id, k) => {
            const out = id === 'claude' && claudeOut;
            return (
              <div key={k} style={{position: 'absolute', left: 190 + k * 140 - 50, top: 120 - 50, opacity: out ? 0.35 : 1}}>
                <Chip agent={agentById(id)} size={100} glow={0.3} />
                {out ? (
                  <div style={{position: 'absolute', left: -20, top: 104, width: 140, textAlign: 'center', fontFamily: SANS, fontSize: 16, fontWeight: 800, color: C.red}}>LIMIT REACHED</div>
                ) : (
                  <div style={{position: 'absolute', left: -20, top: 108, width: 140, textAlign: 'center', fontFamily: SANS, fontSize: 17, fontWeight: 700, color: C.text}}>{agentById(id).name}</div>
                )}
              </div>
            );
          })}
        </div>
      ))}

      {/* Limits panel */}
      <div style={{position: 'absolute', left: 470, top: 50, width: 860, opacity: ease(frame, 60, 74)}}>
        <div style={{fontFamily: SANS, fontSize: 22, fontWeight: 800, color: C.dim, letterSpacing: 3, marginBottom: 14}}>SUBSCRIPTION LIMITS IN USE</div>
        <div style={{display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '14px 28px'}}>
          {LIMITS.map((l, i) => {
            const v = ease(frame, 62 + i * 3, 104, 0.1, l.to);
            const full = v > 0.995;
            return (
              <div key={l.id} style={{display: 'flex', alignItems: 'center', gap: 10}}>
                <Chip agent={agentById(l.id)} size={46} />
                <div style={{flex: 1, height: 14, borderRadius: 7, background: 'rgba(255,255,255,0.08)', overflow: 'hidden'}}>
                  <div style={{width: `${v * 100}%`, height: '100%', background: full ? C.red : `linear-gradient(90deg, ${C.teal2}, ${C.teal})`}} />
                </div>
                <div style={{width: 64, fontFamily: MONO, fontSize: 20, color: full ? C.red : C.dim}}>{Math.round(v * 100)}%</div>
              </div>
            );
          })}
        </div>
      </div>

      {/* The one request */}
      {frame >= 6 && frame < 34 ? <Packet p={qb(USER, {x: (USER.x + HUB.x) / 2, y: USER.y - 140}, HUB, ease(frame, 6, 30))} text="Ship CSV export" color={C.text} scale={1.2} /> : null}

      {/* Jobs */}
      {JOBS.map((j) => {
        const s = slotOf(j);
        const target = SLOT(MACH[s.m], s.k);
        const goAt = j.queued ? j.start - 14 : j.at;
        // queued: fly hub -> queue area first
        if (j.queued && frame >= j.at && frame < j.at + 20) {
          const q = {x: MACH[j.m].x + 60, y: MACH[j.m].y + 110};
          return <Packet key={j.label} p={qb(HUB, {x: (HUB.x + q.x) / 2, y: HUB.y - 120}, q, ease(frame, j.at, j.at + 20))} text={j.label} color={C.amber} />;
        }
        if (frame >= goAt && frame < goAt + 16) {
          const from = j.queued ? {x: MACH[j.m].x + 60, y: MACH[j.m].y + 110} : HUB;
          return <Packet key={j.label} p={qb(from, {x: (from.x + target.x) / 2, y: Math.min(from.y, target.y) - 80}, target, ease(frame, goAt, goAt + 16))} text={j.label} color={C.amber} />;
        }
        // reroute: Marshal pulls the job from Claude and hands it to Codex
        if (j.reroute && frame >= j.reroute.at - 6 && frame < j.reroute.at + 24) {
          const a = SLOT(MACH[j.m], j.k);
          const b = SLOT(MACH[j.reroute.m], j.reroute.k);
          const t = ease(frame, j.reroute.at - 6, j.reroute.at + 20);
          const p = t < 0.5 ? qb(a, {x: (a.x + HUB.x) / 2, y: a.y - 60}, HUB, t * 2) : qb(HUB, {x: (HUB.x + b.x) / 2, y: b.y - 60}, b, (t - 0.5) * 2);
          return <Packet key={j.label} p={p} text="Plan → Codex" color={C.violet} scale={1.1} />;
        }
        // result back to the hub
        if (frame >= j.done && frame < j.done + 16) {
          return <Packet key={j.label} p={qb(target, {x: (target.x + HUB.x) / 2, y: target.y + 60}, HUB, ease(frame, j.done, j.done + 16))} text={`✓ ${j.label}`} color={C.teal} />;
        }
        return null;
      })}

      {/* Switch notice */}
      {frame >= 100 && frame < 140 ? (
        <div style={{position: 'absolute', left: HUB.x - 230, top: HUB.y + 190, width: 460, textAlign: 'center', fontFamily: SANS, fontWeight: 800, fontSize: 26, color: C.violet, opacity: interpolate(frame, [100, 106, 132, 140], [0, 1, 1, 0])}}>
          Claude limit hit → switched to Codex
        </div>
      ) : null}

      {/* One answer back */}
      {frame >= 196 && frame < 222 ? <Packet p={qb(HUB, {x: (USER.x + HUB.x) / 2, y: USER.y - 140}, USER, ease(frame, 196, 220))} text="✓ Patch ready" color={C.teal} scale={1.3} /> : null}
      {frame >= 220 ? (
        <div style={{position: 'absolute', left: USER.x - 110, top: USER.y + 110, width: 220, textAlign: 'center', fontFamily: SANS, fontWeight: 800, fontSize: 26, color: C.teal, transform: `scale(${pop(frame, fps, 220)})`}}>
          ✓ Patch ready
        </div>
      ) : null}

      <AbsoluteFill style={{background: 'linear-gradient(0deg, rgba(11,15,21,0.85) 0%, transparent 22%)'}} />
      {frame < 40 ? (
        <Caption text="You talk to one Marshal." from={2} accent={['Marshal.']} x={120} y={960} size={58} />
      ) : frame < 96 ? (
        <Caption text="It splits the work and queues it." from={40} accent={['queues']} x={120} y={960} size={58} />
      ) : frame < 150 ? (
        <Caption text="Limit hit? It switches models." from={96} accent={['switches']} x={120} y={960} size={58} />
      ) : frame < 196 ? (
        <Caption text="It watches every agent, every limit." from={150} accent={['watches']} x={120} y={960} size={58} />
      ) : (
        <Caption text="You get one answer." from={196} accent={['one']} x={120} y={960} size={58} />
      )}
    </AbsoluteFill>
  );
};
