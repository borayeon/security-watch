import test from "node:test";
import assert from "node:assert/strict";
import { parseAddress } from "../src/certs.js";

test("인증서 주소 정리", () => {
  assert.deepEqual(parseAddress("https://www.Example.com/path?x=1"), { host: "www.example.com", port: 443 });
  assert.deepEqual(parseAddress("example.com:8443"), { host: "example.com", port: 8443 });
  assert.deepEqual(parseAddress("10.0.0.5:8443"), { host: "10.0.0.5", port: 8443 });
  assert.deepEqual(parseAddress("[::1]:9443"), { host: "::1", port: 9443 });
  assert.deepEqual(parseAddress("user@host.local"), { host: "host.local", port: 443 });
  for (const bad of ["", "bad host!", "a.com:0", "a.com:99999", "-a.com"]) assert.throws(() => parseAddress(bad));
});

test("한글 주소와 너무 긴 주소", () => {
  const a = parseAddress("https://한글.한국/");
  assert.match(a.host, /^xn--.+\.xn--.+$/);
  assert.equal(a.typed, "한글.한국");
  assert.throws(() => parseAddress("x".repeat(300)));
});
