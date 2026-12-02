import { describe, expect, it } from "vitest";
import { randomSalt, sha512Crypt } from "./sha512crypt";

describe("sha512Crypt", () => {
  it("matches the reference vector", async () => {
    expect(await sha512Crypt("Hello world!", "saltstring")).toBe(
      "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
    );
  });
  it("produces the format the runbook accepts", async () => {
    const h = await sha512Crypt("пароль-123", randomSalt());
    expect(h).toMatch(/^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$/);
  });
});
