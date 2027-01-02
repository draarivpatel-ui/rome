import { BlockList, isIP } from "node:net";

const IPV4_PREFIX_BITS = 32;
const IPV6_PREFIX_BITS = 128;
// Some load balancers write "203.0.113.8:55123" or "[2001:db8::1]:443".
const HOP_WITH_PORT = /^\[([^\]]+)\](?::\d+)?$|^([\d.]+):\d+$/;

function readProxyRange(range: string) {
  const match = /^([^/]+)\/(\d+)$/.exec(range);
  if (!match) return null;
  const [, address, prefixText] = match;
  const ipVersion = isIP(address);
  const prefix = Number(prefixText);
  const maxPrefix = ipVersion === 6 ? IPV6_PREFIX_BITS : IPV4_PREFIX_BITS;
  if (ipVersion === 0 || prefix > maxPrefix) return null;
  const family = ipVersion === 6 ? ("ipv6" as const) : ("ipv4" as const);
  return { address, prefix, family };
}

export function parseTrustedProxyRanges(raw: string | undefined): string[] | undefined {
  if (!raw?.trim()) return undefined;
  const ranges = raw.split(",").map((range) => range.trim());
  for (const range of ranges) {
    if (range.length === 0) throw new Error("ROME_TRUSTED_PROXIES contains an empty range");
    if (readProxyRange(range) === null) {
      throw new Error(
        `Invalid ROME_TRUSTED_PROXIES entry "${range}": expected an IPv4 or IPv6 CIDR range`,
      );
    }
  }
  return ranges;
}

export type TrustedProxyMatcher = (address: string) => boolean;

export function createTrustedProxyMatcher(ranges: readonly string[]): TrustedProxyMatcher {
  const blockList = new BlockList();
  for (const range of ranges) {
    const parsed = readProxyRange(range);
    if (parsed === null) throw new Error(`Invalid trusted proxy range "${range}"`);
    blockList.addSubnet(parsed.address, parsed.prefix, parsed.family);
  }
  return (address) => {
    const ipVersion = isIP(address);
    if (ipVersion === 0) return false;
    return blockList.check(address, ipVersion === 6 ? "ipv6" : "ipv4");
  };
}

function readForwardedHop(rawHop: string): string {
  const match = HOP_WITH_PORT.exec(rawHop);
  return match?.[1] ?? match?.[2] ?? rawHop;
}

// Entries are read from right to left so text a client supplied before the
// first proxy cannot name the address Rome uses. An unreadable entry ends the
// walk because text to its left may have come from the client.
export function clientIpFromForwardedFor(
  forwardedFor: string | undefined,
  isTrustedProxy: TrustedProxyMatcher,
): string | null {
  const hops = (forwardedFor ?? "").split(",").map((hop) => hop.trim());
  let nearestTrusted: string | null = null;
  for (let index = hops.length - 1; index >= 0; index--) {
    const hop = readForwardedHop(hops[index]);
    if (isIP(hop) === 0) break;
    if (isTrustedProxy(hop)) {
      nearestTrusted ??= hop;
      continue;
    }
    return hop;
  }
  return nearestTrusted;
}

export function loginClientAddress(
  forwardedFor: string | undefined,
  realIp: string | undefined,
  isTrustedProxy: TrustedProxyMatcher | undefined,
): string {
  if (!isTrustedProxy) {
    return forwardedFor?.split(",")[0]?.trim() || realIp || "unknown";
  }
  return clientIpFromForwardedFor(forwardedFor, isTrustedProxy) ?? "unknown";
}
