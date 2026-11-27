import { NativeEventEmitter } from 'react-native';
import { buildAttestationPayload } from './attestation';
import NativeFortress from './NativeFortress';
import type {
  FortressAttestationPayload,
  FortressConfig,
  FortressStatus,
  FortressSubscription,
  PinnedFetchRequest,
  PinnedFetchResult,
  SslPinConfig,
  SslPinningStatus,
  ThreatEvent,
} from './types';

const THREAT_EVENT = 'onFortressThreat';
const fortressEmitter = new NativeEventEmitter(NativeFortress);

function parseThreat(raw: Object): ThreatEvent {
  const threat = raw as ThreatEvent;
  return {
    type: threat.type,
    severity: threat.severity,
    message: threat.message,
    platform: threat.platform,
    timestamp: threat.timestamp,
    code: threat.code,
    detector: threat.detector,
    evidence: threat.evidence,
  };
}

function parseThreats(raw: Object[]): ThreatEvent[] {
  return raw.map(parseThreat);
}

function toPinnedOptions(
  request: string | PinnedFetchRequest
): PinnedFetchRequest {
  if (typeof request === 'string') {
    return { url: request, method: 'GET' };
  }
  return {
    url: request.url,
    method: request.method ?? 'GET',
    headers: request.headers,
    body: request.body,
  };
}

export const Fortress = {
  configure(config: FortressConfig): Promise<void> {
    return NativeFortress.configure(config);
  },

  startMonitoring(): Promise<void> {
    return NativeFortress.startMonitoring();
  },

  stopMonitoring(): Promise<void> {
    return NativeFortress.stopMonitoring();
  },

  async runChecks(): Promise<ThreatEvent[]> {
    const result = await NativeFortress.runChecks();
    return parseThreats(result);
  },

  isDeviceCompromised(): Promise<boolean> {
    return NativeFortress.isDeviceCompromised();
  },

  getThreatConfidence(): Promise<number> {
    return NativeFortress.getThreatConfidence();
  },

  configureSslPinning(pins: SslPinConfig[]): Promise<void> {
    return NativeFortress.configureSslPinning(pins);
  },

  /**
   * Perform a pinned HTTP request.
   * Accepts a URL string (GET) or `{ url, method?, headers?, body? }`.
   */
  async fetchPinned(
    request: string | PinnedFetchRequest
  ): Promise<PinnedFetchResult> {
    const result = await NativeFortress.performPinnedRequest(
      toPinnedOptions(request)
    );
    return result as PinnedFetchResult;
  },

  async getSslPinningStatus(): Promise<SslPinningStatus> {
    const status = await NativeFortress.getSslPinningStatus();
    return status as SslPinningStatus;
  },

  async getStatus(): Promise<FortressStatus> {
    const status = await NativeFortress.getStatus();
    return status as FortressStatus;
  },

  showBlockOverlay(message?: string): Promise<void> {
    return NativeFortress.showBlockOverlay(
      message ?? 'Security threat detected (demo).'
    );
  },

  /**
   * Collect a server-bound attestation payload (no phone-home).
   * POST to your verifier; optionally include a nonce your server issued.
   */
  async collectAttestation(options?: {
    nonce?: string;
  }): Promise<FortressAttestationPayload> {
    const [status, rawSignals] = await Promise.all([
      Fortress.getStatus(),
      NativeFortress.collectAttestationSignals(),
    ]);

    const signals = rawSignals as Record<string, unknown>;
    const threats = Array.isArray(signals.threats)
      ? parseThreats(signals.threats as Object[])
      : [];
    const compromised = Boolean(signals.compromised);
    const confidence =
      typeof signals.confidence === 'number' ? signals.confidence : 0;

    const restSignals: Record<string, unknown> = { ...signals };
    delete restSignals.threats;
    delete restSignals.compromised;
    delete restSignals.confidence;

    return buildAttestationPayload({
      status,
      compromised,
      confidence,
      threats,
      signals: {
        ...(restSignals as Record<
          string,
          string | number | boolean | string[] | null
        >),
        ...(options?.nonce ? { nonce: options.nonce } : {}),
      },
    });
  },

  /** Block screenshots / screen recording where the OS allows it. */
  setScreenCaptureBlocked(blocked: boolean): Promise<void> {
    return NativeFortress.setScreenCaptureBlocked(blocked);
  },

  /**
   * Re-assert Android OkHttp factory after another networking library
   * may have overwritten it. No-op on iOS (returns current SSL status).
   */
  async ensureOkHttpFactory(): Promise<SslPinningStatus> {
    const status = await NativeFortress.reassertOkHttpFactory();
    return status as SslPinningStatus;
  },

  addThreatListener(
    callback: (event: ThreatEvent) => void
  ): FortressSubscription {
    const subscription = fortressEmitter.addListener(THREAT_EVENT, (event) => {
      callback(parseThreat(event as Object));
    });

    return {
      remove: () => subscription.remove(),
    };
  },
};
