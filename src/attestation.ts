import type {
  FortressAttestationPayload,
  FortressStatus,
  ThreatEvent,
} from './types';

/**
 * Build a server-bound attestation payload from Fortress signals.
 * You verify this on your backend — Fortress does not phone home.
 */
export function buildAttestationPayload(input: {
  status: FortressStatus;
  compromised: boolean;
  confidence: number;
  threats: ThreatEvent[];
  signals: Record<string, string | number | boolean | string[] | null>;
}): FortressAttestationPayload {
  return {
    version: input.status.version,
    platform: input.status.platform,
    collectedAt: Date.now(),
    compromised: input.compromised,
    confidence: input.confidence,
    monitoring: input.status.monitoring,
    mode: input.status.mode,
    exitOn: input.status.exitOn,
    sslPinningConfigured: Boolean(input.status.sslPinningConfigured),
    threats: input.threats,
    signals: input.signals,
  };
}
