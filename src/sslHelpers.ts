import type { SslPinConfig } from './types';

/**
 * Build an iOS `NSAppTransportSecurity` → `NSPinnedDomains` dictionary
 * suitable for Info.plist / Expo config plugin merge.
 *
 * Global `fetch` on iOS is not intercepted by Fortress; use ATS pins
 * (and/or keep calling `fetchPinned`) for app-wide coverage.
 */
export function generateAtsPinnedDomains(
  pins: SslPinConfig[]
): Record<string, unknown> {
  const domains: Record<string, unknown> = {};

  for (const pin of pins) {
    const host = pin.host?.trim();
    if (!host || !pin.publicKeyHashes?.length) {
      continue;
    }

    const hashes = pin.publicKeyHashes
      .map((hash) => hash.replace(/^sha256\//i, '').trim())
      .filter(Boolean);

    if (hashes.length === 0) {
      continue;
    }

    domains[host] = {
      NSIncludesSubdomains: Boolean(pin.includeSubdomains),
      NSPinnedLeafIdentities: hashes.map((hash) => ({
        'SPKI-SHA256-BASE64': hash,
      })),
    };
  }

  return {
    NSAppTransportSecurity: {
      NSPinnedDomains: domains,
    },
  };
}

/**
 * Emit a fragment of Android Network Security Config XML for certificate pinning.
 * Merge into `res/xml/network_security_config.xml` (or generate via Expo plugin).
 */
export function generateNetworkSecurityConfigXml(pins: SslPinConfig[]): string {
  const domainConfigs = pins
    .map((pin) => {
      const host = pin.host?.trim();
      if (!host || !pin.publicKeyHashes?.length) {
        return null;
      }

      const hashes = pin.publicKeyHashes
        .map((hash) => hash.replace(/^sha256\//i, '').trim())
        .filter(Boolean);

      if (hashes.length === 0) {
        return null;
      }

      const includeSubdomains = pin.includeSubdomains
        ? ' includeSubdomains="true"'
        : '';
      const pinLines = hashes
        .map((hash) => `        <pin digest="SHA-256">${escapeXml(hash)}</pin>`)
        .join('\n');

      return `    <domain-config>
      <domain${includeSubdomains}>${escapeXml(host)}</domain>
      <pin-set>
${pinLines}
      </pin-set>
    </domain-config>`;
    })
    .filter(Boolean)
    .join('\n');

  return `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
${domainConfigs}
</network-security-config>
`;
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}
