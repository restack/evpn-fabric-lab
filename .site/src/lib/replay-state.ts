export const REPLAY_IDS = ['host', 'vtep', 'prefix'] as const;
export type ReplayId = (typeof REPLAY_IDS)[number];

export type Phase = 'before' | 'active' | 'removed';

export interface ReplayState {
  replay: ReplayId;
  phase: Phase;
}

export type ReplayAction = { type: 'add'; replay: ReplayId } | { type: 'leave' } | { type: 'reset' };

export const INITIAL: ReplayState = { replay: 'host', phase: 'before' };

export function next(state: ReplayState, action: ReplayAction): ReplayState {
  switch (action.type) {
    case 'add':
      return { replay: action.replay, phase: 'active' };
    case 'leave':
      if (state.phase !== 'active') return state;
      return { replay: state.replay, phase: 'removed' };
    case 'reset':
      return INITIAL;
  }
}

export function stateKey(state: ReplayState): string {
  return `${state.replay}-${state.phase}`;
}

export function isPressed(state: ReplayState, replay: ReplayId): boolean {
  return state.phase === 'active' && state.replay === replay;
}
