import { BlockList, isIP } from "node:net";

const IPV4_PREFIX_BITS = 32;
const IPV6_PREFIX_BITS = 128;

type ProxyRange = {
  address: string;
  prefix: number;
  family: "ipv4" | "ipv6";
};

function readProxyRange(range: string): ProxyRange | null {
  const slash = range.indexOf("/");
  if (slash <= 0 || slash !== range.lastIndexOf("/")) return null;

  const address = range.slice(0, slash);
  const prefixText = range.slice(slash + 1);
  const ipVersion = isIP(address);
  if (ipVersion === 0 || !/^\d+$/.test(prefixText)) return null;

  const prefix = Number(prefixText);
  const maxPrefix = ipVersion === 6 ? IPV6_PREFIX_BITS : IPV4_PREFIX_BITS;
  if (prefix > maxPrefix) return null;

  return { address, prefix, family: ipVersion === 6 ? "ipv6" : "ipv4" };
}

/** Parses ROME_TRUSTED_PROXIES, a comma-separated list of CIDR ranges. */
export function parseTrustedProxyRanges(raw: string | undefined): string[] | undefined {
  if (raw === undefined) return undefined;

  const ranges = raw.split(",").map((range) => range.trim());
  if (ranges.every((range) => range.length === 0)) {
    throw new Error("ROME_TRUSTED_PROXIES must list at least one CIDR range");
  }
  for (const range of ranges) {
    if (range.length === 0) {
      throw new Error("ROME_TRUSTED_PROXIES contains an empty range");
    }
    if (readProxyRange(range) === null) {
      throw new Error(
        `Invalid ROME_TRUSTED_PROXIES entry "${range}": expected an IPv4 or IPv6 CIDR range`,
      );
    }
  }
  return ranges;
}

/** Checks whether an address belongs to a configured proxy range. */
export class TrustedProxies {
  private readonly blockList = new BlockList();

  constructor(readonly ranges: readonly string[]) {
    for (const range of ranges) {
      const parsed = readProxyRange(range);
      if (parsed === null) {
        throw new Error(`Invalid trusted proxy range "${range}"`);
      }
      this.blockList.addSubnet(parsed.address, parsed.prefix, parsed.family);
    }
  }

  contains(address: string): boolean {
    const ipVersion = isIP(address);
    if (ipVersion === 0) return false;
    return this.blockList.check(address, ipVersion === 6 ? "ipv6" : "ipv4");
  }
}

/**
 * Returns the client address from an X-Forwarded-For chain. Entries are read
 * from right to left so a value a client supplied before the first proxy cannot
 * name the address Rome uses.
 */
export function clientIpFromForwardedFor(
  forwardedFor: string | undefined,
  trustedProxies: TrustedProxies,
): string | null {
  const hops = (forwardedFor ?? "").split(",").map((hop) => hop.trim());
  let nearestValid: string | null = null;

  for (let index = hops.length - 1; index >= 0; index--) {
    const hop = hops[index];
    if (isIP(hop) === 0) continue;
    nearestValid ??= hop;
    if (!trustedProxies.contains(hop)) return hop;
  }
  return nearestValid;
}

/** Address the login limit counts by. */
export function loginClientAddress(
  forwardedFor: string | undefined,
  realIp: string | undefined,
  trustedProxies: TrustedProxies | undefined,
): string {
  if (!trustedProxies) {
    return forwardedFor?.split(",")[0]?.trim() || realIp || "unknown";
  }
  return clientIpFromForwardedFor(forwardedFor, trustedProxies) ?? "unknown";
}
