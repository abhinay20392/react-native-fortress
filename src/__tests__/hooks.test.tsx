import { describe, expect, it } from '@jest/globals';
import { useFortressStatus, useThreatListener } from '../hooks';

describe('hooks exports', () => {
  it('exports useFortressStatus and useThreatListener', () => {
    expect(typeof useFortressStatus).toBe('function');
    expect(typeof useThreatListener).toBe('function');
  });
});
