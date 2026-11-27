import { TurboModuleRegistry, type TurboModule } from 'react-native';

/**
 * Turbo Module Spec (codegen source of truth).
 * Bridge payloads stay as `Object` for RN codegen; the JS `Fortress` API
 * applies the strict TypeScript shapes from `./types`.
 */
export interface Spec extends TurboModule {
  configure(config: Object): Promise<void>;
  startMonitoring(): Promise<void>;
  stopMonitoring(): Promise<void>;
  runChecks(): Promise<Object[]>;
  isDeviceCompromised(): Promise<boolean>;
  getThreatConfidence(): Promise<number>;
  configureSslPinning(pins: Object[]): Promise<void>;
  performPinnedRequest(options: Object): Promise<Object>;
  getSslPinningStatus(): Promise<Object>;
  getStatus(): Promise<Object>;
  showBlockOverlay(message: string): Promise<void>;
  /** Collect device/app signals for server-side attestation. */
  collectAttestationSignals(): Promise<Object>;
  /** Enable/disable FLAG_SECURE (Android) / screen capture deterrence (iOS). */
  setScreenCaptureBlocked(blocked: boolean): Promise<void>;
  /** Re-assert Android OkHttp factory; returns SSL pinning status. */
  reassertOkHttpFactory(): Promise<Object>;
  addListener(eventName: string): void;
  removeListeners(count: number): void;
}

export default TurboModuleRegistry.getEnforcing<Spec>('Fortress');
