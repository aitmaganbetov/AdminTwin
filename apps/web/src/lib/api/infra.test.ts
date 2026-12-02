import { describe, expect, it } from "vitest";
import { ipInCidr, isProblemState } from "./infra";

describe("infra helpers", () => {
  it("checks IPv4 membership in scope ranges", () => {
    expect(ipInCidr("127.0.0.3", "127.0.0.0/24")).toBe(true);
    expect(ipInCidr("10.0.12.5", "10.0.0.0/16")).toBe(true);
    expect(ipInCidr("10.1.0.5", "10.0.0.0/16")).toBe(false);
    expect(ipInCidr("192.168.1.1", "0.0.0.0/0")).toBe(true);
    expect(ipInCidr("not-an-ip", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("10.0.0.1", "10.0.0.0/33")).toBe(false);
  });
  it("classifies connectivity problems", () => {
    for (const s of ["network_error", "auth_failed", "permission_denied", "host_key_mismatch", "tls_error", "error"]) expect(isProblemState(s)).toBe(true);
    for (const s of ["ok", "via_hypervisor", "not_configured", undefined]) expect(isProblemState(s)).toBe(false);
  });
});
