import { describe, expect, it } from "@rstest/core";
import {
  clientIpFromForwardedFor,
  createTrustedProxyMatcher,
  loginClientAddress,
  parseTrustedProxyRanges,
} from "./trusted-proxies.js";

describe("parseTrustedProxyRanges", () => {
  it("parses IPv4 and IPv6 CIDR ranges", () => {
    expect(parseTrustedProxyRanges("10.0.0.0/8, 2001:db8::/32")).toEqual([
      "10.0.0.0/8",
      "2001:db8::/32",
    ]);
  });

  it.each(["", "  "])("treats a blank value as unset: %s", (value) => {
    expect(parseTrustedProxyRanges(value)).toBeUndefined();
  });

  it.each([
    "proxy.internal",
    "10.0.0.0/33",
    "2001:db8::/129",
    "10.0.0.0/-1",
    ",",
    "10.0.0.0/8,,2001:db8::/32",
  ])("rejects a bad range: %s", (value) => {
    expect(() => parseTrustedProxyRanges(value)).toThrow("ROME_TRUSTED_PROXIES");
  });
});

describe("clientIpFromForwardedFor", () => {
  const isTrustedProxy = createTrustedProxyMatcher(["10.0.0.2/32"]);
  const joinedHeaderLines = ["198.51.100.7", "203.0.113.8", "10.0.0.2"].join(", ");

  it.each([
    ["a lone untrusted entry", "198.51.100.7", "198.51.100.7"],
    ["a client behind one proxy", "198.51.100.7, 203.0.113.8, 10.0.0.2", "203.0.113.8"],
    ["several header lines as Node joins them", joinedHeaderLines, "203.0.113.8"],
    [
      "an IPv4 client entry with a port",
      "198.51.100.7, 203.0.113.8:55123, 10.0.0.2",
      "203.0.113.8",
    ],
    [
      "an IPv6 client entry with a port",
      "198.51.100.7, [2001:db8::1]:443, 10.0.0.2",
      "2001:db8::1",
    ],
    ["a bracketed IPv6 client entry", "198.51.100.7, [2001:db8::1], 10.0.0.2", "2001:db8::1"],
    ["an unreadable entry", "198.51.100.7, unknown, 10.0.0.2", "10.0.0.2"],
    ["an empty entry", "198.51.100.7, , 10.0.0.2", "10.0.0.2"],
    ["a zone id as written", "198.51.100.7, fe80::1%eth0, 10.0.0.2", "fe80::1%eth0"],
    ["an IPv4-mapped IPv6 visitor", "::ffff:203.0.113.8, 10.0.0.2", "::ffff:203.0.113.8"],
    [
      "a long IPv6 form as written",
      "2001:0db8:0000:0000:0000:0000:0000:0001, 10.0.0.2",
      "2001:0db8:0000:0000:0000:0000:0000:0001",
    ],
    ["IPv6 case as written", "2001:DB8::1, 10.0.0.2", "2001:DB8::1"],
    ["an IPv4-mapped IPv6 proxy", "203.0.113.8, ::ffff:10.0.0.2", "203.0.113.8"],
    ["a proxy that adds nothing", "10.0.0.2", "10.0.0.2"],
  ])("%s", (_name, header, expected) => {
    expect(clientIpFromForwardedFor(header, isTrustedProxy)).toBe(expected);
  });

  it("counts the nearest proxy when the whole chain is trusted", () => {
    const allTrusted = createTrustedProxyMatcher(["10.0.0.0/24"]);
    expect(clientIpFromForwardedFor("10.0.0.3, 10.0.0.2", allTrusted)).toBe("10.0.0.2");
  });

  it("stops at an entry that is not an address", () => {
    expect(clientIpFromForwardedFor("198.51.100.7, unknown, 10.0.0.2", isTrustedProxy)).toBe(
      "10.0.0.2",
    );
  });
});

describe("loginClientAddress", () => {
  const isTrustedProxy = createTrustedProxyMatcher(["10.0.0.2/32"]);

  it("keeps the old header order when no proxies are trusted", () => {
    expect(loginClientAddress("198.51.100.7, 203.0.113.8", "203.0.113.9", undefined)).toBe(
      "198.51.100.7",
    );
    expect(loginClientAddress(undefined, "203.0.113.9", undefined)).toBe("203.0.113.9");
  });

  it("never lets X-Real-IP name a client when proxy ranges are trusted", () => {
    expect(loginClientAddress(undefined, "198.51.100.7", isTrustedProxy)).toBe("unknown");
  });
});
