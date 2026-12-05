import React from 'react';
import {AbsoluteFill, Composition, Sequence, registerRoot, useCurrentFrame, interpolate} from 'remotion';
import {S1Subs} from './S1Subs.jsx';
import {S1Laptop} from './S1Laptop.jsx';
import {S3Turn} from './S3Route.jsx';
import {S4Night} from './S4Night.jsx';
import {S5Remote, S6Anywhere} from './S5Remote.jsx';
import {S7End} from './S6End.jsx';
import {C} from './theme.js';

export const SCENES = [
  [S1Subs, 0, 80],
  [S1Laptop, 80, 210],
  [S3Turn, 290, 335],
  [S4Night, 625, 210],
  [S5Remote, 835, 220],
  [S6Anywhere, 1055, 120],
  [S7End, 1175, 90],
];
const TOTAL = 1265;

// Punchy cut: each scene lands with a short zoom-in and blur release.
const Cut = ({children}) => {
  const f = useCurrentFrame();
  const t = interpolate(f, [0, 7], [1, 0], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'});
  return <AbsoluteFill style={{transform: `scale(${1 + t * 0.06})`, filter: `blur(${t * 10}px)`}}>{children}</AbsoluteFill>;
};

const Main = () => (
  <AbsoluteFill style={{background: C.bg}}>
    {SCENES.map(([S, from, dur]) => (
      <Sequence key={from} from={from} durationInFrames={dur}>
        <Cut>
          <S />
        </Cut>
      </Sequence>
    ))}
  </AbsoluteFill>
);

const Root = () => (
  <Composition id="FleetMarshal" component={Main} durationInFrames={TOTAL} fps={30} width={1920} height={1080} />
);

registerRoot(Root);
