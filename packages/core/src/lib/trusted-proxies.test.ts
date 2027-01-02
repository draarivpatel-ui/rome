import { describe, expect, it } from "@rstest/core";
import {
  clientIpFromForwardedFor,
  loginClientAddress,
  parseTrustedProxyRanges,
  TrustedProxies,
} from "./trusted-proxies.js";

describe("parseTrustedProxyRanges", () => {
  it("parses IPv4 and IPv6 CIDR ranges", () => {
    expect(parseTrustedProxyRanges("10.0.0.0/8, 2001:db8::/32")).toEqual([
      "10.0.0.0/8",
      "2001:db8::/32",
    ]);
  });

  it.each([
    "proxy.internal",
    "10.0.0.0/33",
    "2001:db8::/129",
    "10.0.0.0/-1",
    "",
  ])("rejects a bad range: %s", (value) => {
    expect(() => parseTrustedProxyRanges(value)).toThrow("ROME_TRUSTED_PROXIES");
  });
});

describe("clientIpFromForwardedFor", () => {
  const proxies = new TrustedProxies(["10.0.0.2/32"]);

  it("takes the first entry when no proxy is trusted", () => {
    expect(clientIpFromForwardedFor("198.51.100.7", proxies)).toBe("198.51.100.7");
  });

  it("takes the rightmost untrusted entry, so a client cannot prepend a fake one", () => {
    expect(clientIpFromForwardedFor("198.51.100.7, 203.0.113.8, 10.0.0.2", proxies)).toBe(
      "203.0.113.8",
    );
  });

  it("ignores malformed entries and falls back to the nearest valid hop", () => {
    expect(clientIpFromForwardedFor("made.up, 203.0.113.8, 10.0.0.2", proxies)).toBe("203.0.113.8");
    expect(clientIpFromForwardedFor("made.up, 10.0.0.2", proxies)).toBe("10.0.0.2");
  });
});

describe("loginClientAddress", () => {
  const proxies = new TrustedProxies(["10.0.0.2/32"]);

  it("keeps the old header order when no proxies are trusted", () => {
    expect(loginClientAddress("198.51.100.7, 203.0.113.8", "203.0.113.9", undefined)).toBe(
      "198.51.100.7",
    );
    expect(loginClientAddress(undefined, "203.0.113.9", undefined)).toBe("203.0.113.9");
  });

  it("never lets X-Real-IP name a client when proxy ranges are trusted", () => {
    expect(loginClientAddress(undefined, "198.51.100.7", proxies)).toBe("unknown");
  });
});
