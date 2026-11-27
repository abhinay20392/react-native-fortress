import { describe, expect, it, jest } from '@jest/globals';
import { Fortress } from '../Fortress';
import {
  generateAtsPinnedDomains,
  generateNetworkSecurityConfigXml,
} from '../sslHelpers';
import { buildAttestationPayload } from '../attestation';

describe('Fortress (JS fallback)', () => {
  it('configures and returns status', async () => {
    await Fortress.configure({
      monitor: true,
      pollIntervalMs: 10_000,
      mode: 'dev',
      exitOn: 'critical',
    });

    const status = await Fortress.getStatus();

    expect(status.configured).toBe(true);
    expect(status.monitoring).toBe(true);
    expect(status.version).toBe('2.1.0');
    expect(status.mode).toBe('dev');
    expect(status.exitOn).toBe('critical');
  });

  it('rejects repackaging without certificate hash', async () => {
    await expect(
      Fortress.configure({
        checks: { repackaging: true },
      })
    ).rejects.toThrow(/E_CONFIG|expectedSigningCertificateSha256/);
  });

  it('returns stub threats from runChecks', async () => {
    const threats = await Fortress.runChecks();

    expect(threats.length).toBeGreaterThan(0);
    expect(threats[0]).toMatchObject({
      severity: 'low',
      message: expect.any(String),
      timestamp: expect.any(Number),
      code: 'STUB_OK',
      detector: 'StubDetector',
    });
  });

  it('reports device as not compromised in stub mode', async () => {
    await expect(Fortress.isDeviceCompromised()).resolves.toBe(false);
  });

  it('supports addThreatListener subscription', () => {
    const callback = jest.fn();
    const subscription = Fortress.addThreatListener(callback);

    expect(subscription.remove).toEqual(expect.any(Function));
    subscription.remove();
  });

  it('supports showBlockOverlay in stub mode', async () => {
    await expect(Fortress.showBlockOverlay('demo')).resolves.toBeUndefined();
  });

  it('returns stub pinned fetch result for URL and options', async () => {
    await Fortress.configureSslPinning([
      { host: 'example.com', publicKeyHashes: ['abc='] },
    ]);

    const fromUrl = await Fortress.fetchPinned('https://example.com');
    expect(fromUrl).toMatchObject({
      ok: true,
      pinned: true,
      sslPinVerified: true,
      method: 'GET',
    });

    const fromOptions = await Fortress.fetchPinned({
      url: 'https://example.com/items',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"a":1}',
    });
    expect(fromOptions).toMatchObject({
      ok: true,
      url: 'https://example.com/items',
      method: 'POST',
    });

    const sslStatus = await Fortress.getSslPinningStatus();
    expect(sslStatus.configured).toBe(true);
    expect(sslStatus.hosts.length).toBeGreaterThan(0);
  });

  it('supports getThreatConfidence in stub mode', async () => {
    await expect(Fortress.getThreatConfidence()).resolves.toBe(0);
  });

  it('accepts threatTuning in configure', async () => {
    await Fortress.configure({
      threatTuning: {
        allowlist: ['emulator'],
        severityOverrides: { debugger: 'medium' },
        dedupeEvents: true,
      },
    });
    const status = await Fortress.getStatus();
    expect(status.configured).toBe(true);
  });

  it('accepts environment and screenCapture checks', async () => {
    await Fortress.configure({
      checks: {
        mockLocation: true,
        developerOptions: true,
        untrustedInstall: true,
        screenCapture: true,
      },
    });
    const status = await Fortress.getStatus();
    expect(status.configured).toBe(true);
  });

  it('supports screen capture block and attestation in stub mode', async () => {
    await Fortress.setScreenCaptureBlocked(true);
    const attestation = await Fortress.collectAttestation({ nonce: 'n-1' });
    expect(attestation.version).toBe('2.1.0');
    expect(attestation.compromised).toBe(false);
    expect(attestation.signals.nonce).toBe('n-1');
    expect(attestation.signals.screenCaptureBlocked).toBe(true);
  });

  it('supports ensureOkHttpFactory in stub mode', async () => {
    const status = await Fortress.ensureOkHttpFactory();
    expect(status.configured).toEqual(expect.any(Boolean));
  });
});

describe('SSL helpers', () => {
  const pins = [
    {
      host: 'api.example.com',
      publicKeyHashes: ['sha256/ABC=', 'DEF='],
      includeSubdomains: true,
    },
  ];

  it('generates ATS pinned domains', () => {
    const ats = generateAtsPinnedDomains(pins) as {
      NSAppTransportSecurity: {
        NSPinnedDomains: Record<string, { NSIncludesSubdomains: boolean }>;
      };
    };
    expect(
      ats.NSAppTransportSecurity.NSPinnedDomains['api.example.com']
        ?.NSIncludesSubdomains
    ).toBe(true);
  });

  it('generates network security config XML', () => {
    const xml = generateNetworkSecurityConfigXml(pins);
    expect(xml).toContain('api.example.com');
    expect(xml).toContain('digest="SHA-256"');
    expect(xml).toContain('ABC=');
  });
});

describe('attestation helper', () => {
  it('builds server-bound payload', () => {
    const payload = buildAttestationPayload({
      status: {
        monitoring: true,
        configured: true,
        platform: 'android',
        version: '2.1.0',
        sslPinningConfigured: true,
      },
      compromised: false,
      confidence: 12,
      threats: [],
      signals: { adbEnabled: false },
    });
    expect(payload.platform).toBe('android');
    expect(payload.confidence).toBe(12);
    expect(payload.signals.adbEnabled).toBe(false);
  });
});
