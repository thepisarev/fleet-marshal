import React from 'react';
import {C} from './theme.js';

// Brand mark: an isometric box with a fleet of three dots leaving it.
export const Mark = ({size = 120, lid = 0, glow = 1}) => (
  <svg width={size} height={size} viewBox="0 0 120 120" style={{overflow: 'visible', filter: `drop-shadow(0 0 ${18 * glow}px ${C.teal}88)`}}>
    <defs>
      <linearGradient id="mk-l" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#1E3A3A" />
        <stop offset="1" stopColor="#13262A" />
      </linearGradient>
      <linearGradient id="mk-r" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#24524C" />
        <stop offset="1" stopColor="#173B37" />
      </linearGradient>
    </defs>
    <polygon points="60,58 18,36 18,82 60,104" fill="url(#mk-l)" stroke={C.teal} strokeWidth="3" strokeLinejoin="round" />
    <polygon points="60,58 102,36 102,82 60,104" fill="url(#mk-r)" stroke={C.teal} strokeWidth="3" strokeLinejoin="round" />
    <g style={{transform: `translate(0px, ${-lid * 18}px) rotate(${-lid * 14}deg)`, transformOrigin: '60px 36px'}}>
      <polygon points="60,14 102,36 60,58 18,36" fill="#0F1A1F" stroke={C.teal} strokeWidth="3" strokeLinejoin="round" />
    </g>
    <circle cx="60" cy="81" r="5" fill={C.teal} />
    <circle cx="44" cy="72" r="3.5" fill={C.teal} opacity="0.7" />
    <circle cx="76" cy="72" r="3.5" fill={C.teal} opacity="0.7" />
  </svg>
);
