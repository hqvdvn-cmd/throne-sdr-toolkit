import assert from "node:assert/strict";
import test from "node:test";
import { checkFilesForLeaks, scanContentForLeaks } from "../src/check-leaks.mjs";
import { REPO_ROOT } from "../src/paths.mjs";

test("checkFilesForLeaks reports zero findings on the repository itself", () => {
  const res = checkFilesForLeaks({ rootDir: REPO_ROOT });
  assert.ok(res.checkedFiles > 0);
  assert.deepEqual(res.findings, []);
});

test("scanContentForLeaks detects synthetic UUIDs, local user paths, real proxy URIs, public IPs, and emails", () => {
  const fakeUuid = ["a1b2c3d4", "e5f6", "47a8", "9b0c", "1234567890ab"].join("-");
  const fakeUserPath = ["C:", "Users", "alice", "config"].join("\\");
  const fakeUri = "vless://" + fakeUuid + "@" + ["198", "18", "44", "55"].join(".") + ":443#ProdNode";
  const fakeEmail = ["alice", "proton.me"].join("@");

  const uuidHits = scanContentForLeaks("src/sample.mjs", `const id = "${fakeUuid}";`);
  assert.ok(uuidHits.some((f) => f.rule === "uuid"));

  const pathHits = scanContentForLeaks("src/sample.mjs", `const p = "${fakeUserPath}";`);
  assert.ok(pathHits.some((f) => f.rule === "local-path"));

  const uriHits = scanContentForLeaks("src/sample.mjs", `const link = "${fakeUri}";`);
  assert.ok(uriHits.some((f) => f.rule === "proxy-uri"));
  assert.ok(uriHits.some((f) => f.rule === "public-ipv4"));

  const emailHits = scanContentForLeaks("README.md", `Contact: ${fakeEmail}`);
  assert.ok(emailHits.some((f) => f.rule === "email"));
});

test("scanContentForLeaks permits RFC 5737 placeholders in examples/ and tests/", () => {
  const safeLine =
    "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?pbk=REPLACE_ME#Example-Node";
  assert.deepEqual(scanContentForLeaks("examples/nodes.example.txt", safeLine), []);
  assert.deepEqual(scanContentForLeaks("tests/fixture.test.mjs", safeLine), []);
});

test("scanContentForLeaks detects Shadowsocks URIs, Linux home paths, PEM private keys, and THRONE_SDR_EXTRA_DENYLIST", () => {
  const fakeSs = ["ss", "//YWVzLTI1Ni1nY206c2VjcmV0@", ["198", "18", "1", "1"].join("."), ":8388#Node"].join(":");
  const ssHits = scanContentForLeaks("src/sample.mjs", `const s = "${fakeSs}";`);
  assert.ok(ssHits.some((f) => f.rule === "proxy-uri"));
  assert.ok(ssHits.some((f) => f.rule === "public-ipv4"));

  const fakeSsr = ["ssr", "//c29tZVNlY3JldFBheWxvYWQ="].join(":");
  const ssrHits = scanContentForLeaks("src/sample.mjs", `const r = "${fakeSsr}";`);
  assert.ok(ssrHits.some((f) => f.rule === "proxy-uri"));

  const fakeHomePath = ["", "home", "alice", "secrets.txt"].join("/");
  const linuxHomeHits = scanContentForLeaks("src/sample.mjs", `const p = "${fakeHomePath}";`);
  assert.ok(linuxHomeHits.some((f) => f.rule === "local-path"));

  const pemHeader = ["-----BEGIN ", "PRIVATE KEY-----"].join("");
  const keyHits = scanContentForLeaks("src/sample.mjs", pemHeader);
  assert.ok(keyHits.some((f) => f.rule === "private-key"));

  const prev = process.env.THRONE_SDR_EXTRA_DENYLIST;
  process.env.THRONE_SDR_EXTRA_DENYLIST = "CustomSecretToken, InternalCodename";
  try {
    const denyHits = scanContentForLeaks("README.md", "Reference to internalcodename in docs");
    assert.ok(denyHits.some((f) => f.rule === "extra-denylist" && f.sample === "InternalCodename"));
  } finally {
    if (prev === undefined) delete process.env.THRONE_SDR_EXTRA_DENYLIST;
    else process.env.THRONE_SDR_EXTRA_DENYLIST = prev;
  }
});
