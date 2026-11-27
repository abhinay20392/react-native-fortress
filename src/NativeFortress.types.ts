/**
 * Structural shapes expected across the Turbo Module bridge.
 * Codegen keeps Spec methods typed as `Object`; use these when narrowing.
 */
import type {
  FortressConfig,
  FortressStatus,
  PinnedFetchRequest,
  PinnedFetchResult,
  SslPinConfig,
  SslPinningStatus,
  ThreatEvent,
} from './types';

export type NativeConfigurePayload = FortressConfig;
export type NativeSslPinPayload = SslPinConfig;
export type NativePinnedRequestPayload = PinnedFetchRequest;
export type NativePinnedResultPayload = PinnedFetchResult;
export type NativeSslStatusPayload = SslPinningStatus;
export type NativeStatusPayload = FortressStatus;
export type NativeThreatPayload = ThreatEvent;
export type NativeAttestationSignalsPayload = Record<
  string,
  string | number | boolean | string[] | null
>;
