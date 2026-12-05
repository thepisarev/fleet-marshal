import {Easing, interpolate, spring} from 'remotion';

export const C = {
  bg: '#0B0F15',
  bg2: '#111823',
  panel: '#161F2B',
  panel2: '#1C2735',
  line: 'rgba(160,190,210,0.16)',
  text: '#F1F5F4',
  dim: '#8FA1AD',
  teal: '#5EF0CF',
  teal2: '#1FB894',
  amber: '#FFC86B',
  red: '#FF5D6C',
  violet: '#8B7BFF',
};

export const SANS = '-apple-system, "SF Pro Display", "Helvetica Neue", Inter, Arial, sans-serif';
export const MONO = '"SF Mono", Menlo, "IBM Plex Mono", monospace';

export const AGENTS = [
  {id: 'claude', name: 'Claude Code', logo: 'claude-color.svg', color: '#D97757'},
  {id: 'codex', name: 'Codex', logo: 'codex-color.svg', color: '#7A7CFF'},
  {id: 'gemini', name: 'Gemini', logo: 'gemini-color.svg', color: '#4E8BFF'},
  {id: 'grok', name: 'Grok', logo: 'grok.svg', color: '#E8E8E8'},
  {id: 'kimi', name: 'Kimi', logo: 'kimi-color.svg', color: '#3B82F6'},
  {id: 'deepseek', name: 'DeepSeek', logo: 'deepseek-color.svg', color: '#4D6BFE'},
  {id: 'qwen', name: 'Qwen', logo: 'qwen-color.svg', color: '#7C5CFF'},
  {id: 'opencode', name: 'OpenCode', logo: 'opencode.svg', color: '#CFCFCF'},
];

export const pop = (frame, fps, delay = 0, cfg = {}) =>
  spring({frame: frame - delay, fps, config: {damping: 14, stiffness: 170, mass: 0.7, ...cfg}});

export const ease = (frame, a, b, from = 0, to = 1, e = Easing.bezier(0.2, 0.8, 0.2, 1)) =>
  interpolate(frame, [a, b], [from, to], {extrapolateLeft: 'clamp', extrapolateRight: 'clamp', easing: e});

export const lerp = (a, b, t) => a + (b - a) * t;

// Quadratic bezier point.
export const qb = (p0, p1, p2, t) => ({
  x: (1 - t) * (1 - t) * p0.x + 2 * (1 - t) * t * p1.x + t * t * p2.x,
  y: (1 - t) * (1 - t) * p0.y + 2 * (1 - t) * t * p1.y + t * t * p2.y,
});

// Deterministic pseudo-noise for jitter.
export const noise = (seed, frame) =>
  Math.sin(seed * 12.9898 + frame * 0.71) * 0.5 + Math.sin(seed * 4.1 + frame * 1.37) * 0.5;
