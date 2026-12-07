import assert from "node:assert/strict";
import test from "node:test";
import { aggregateRelaysToCidrs, collapseCidrs, intToIp, ipToInt } from "../src/cidr.mjs";

test("CIDR conversion and collapsing merges adjacent and overlapping prefixes", () => {
  assert.equal(intToIp(ipToInt("198.51.100.139")), "198.51.100.139");
  assert.deepEqual(
    collapseCidrs(["198.51.100.0/25", "198.51.100.128/25", "198.51.100.64/26"]),
    ["198.51.100.0/24"],
  );
  assert.deepEqual(
    aggregateRelaysToCidrs(["203.0.113.10", "203.0.113.42", "198.51.100.5"], 24),
    ["198.51.100.0/24", "203.0.113.0/24"],
  );
});

test("CIDR helpers reject invalid IPv4 addresses and prefixes", () => {
  assert.throws(() => ipToInt("999.0.0.1"));
  assert.throws(() => ipToInt("192.0.2"));
  assert.throws(() => collapseCidrs(["192.0.2.0/33"]));
});
