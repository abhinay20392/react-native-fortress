import { useEffect, useRef, useState } from 'react';
import { Fortress } from './Fortress';
import type {
  FortressStatus,
  FortressSubscription,
  ThreatEvent,
} from './types';

/**
 * Subscribe to live Fortress threat events. Cleans up on unmount.
 */
export function useThreatListener(
  callback: (event: ThreatEvent) => void,
  enabled = true
): void {
  const callbackRef = useRef(callback);
  callbackRef.current = callback;

  useEffect(() => {
    if (!enabled) {
      return;
    }

    const subscription: FortressSubscription = Fortress.addThreatListener(
      (event) => {
        callbackRef.current(event);
      }
    );

    return () => {
      subscription.remove();
    };
  }, [enabled]);
}

export interface UseFortressStatusOptions {
  /** Poll interval for getStatus refresh. Default 5000ms. Set 0 to disable polling. */
  pollIntervalMs?: number;
  /** Also refresh after each threat event. Default true. */
  refreshOnThreat?: boolean;
}

export interface UseFortressStatusResult {
  status: FortressStatus | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
}

/**
 * Track Fortress monitoring status with optional polling.
 */
export function useFortressStatus(
  options: UseFortressStatusOptions = {}
): UseFortressStatusResult {
  const { pollIntervalMs = 5000, refreshOnThreat = true } = options;
  const [status, setStatus] = useState<FortressStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = async () => {
    try {
      const next = await Fortress.getStatus();
      setStatus(next);
      setError(null);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to read Fortress status'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;

    const run = async () => {
      try {
        const next = await Fortress.getStatus();
        if (!cancelled) {
          setStatus(next);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error
              ? err.message
              : 'Failed to read Fortress status'
          );
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    run();

    let intervalId: ReturnType<typeof setInterval> | undefined;
    if (pollIntervalMs > 0) {
      intervalId = setInterval(run, pollIntervalMs);
    }

    return () => {
      cancelled = true;
      if (intervalId != null) {
        clearInterval(intervalId);
      }
    };
  }, [pollIntervalMs]);

  useThreatListener(() => {
    if (refreshOnThreat) {
      refresh().catch(() => undefined);
    }
  }, refreshOnThreat);

  return { status, loading, error, refresh };
}
