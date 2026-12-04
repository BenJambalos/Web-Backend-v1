import test from "node:test";
import assert from "node:assert/strict";
import { normalizeFarmCoordinates } from "./farmCoordinates.js";

test("normalizes valid numeric coordinate strings", () => {
  assert.deepEqual(normalizeFarmCoordinates("13.4117", "121.1803"), {
    latitude: 13.4117,
    longitude: 121.1803,
  });
});

test("allows clearing both coordinates", () => {
  assert.deepEqual(normalizeFarmCoordinates(null, null), {
    latitude: null,
    longitude: null,
  });
});

test("rejects incomplete or out-of-range coordinates", () => {
  assert.throws(() => normalizeFarmCoordinates(13, null), /must both be provided/);
  assert.throws(() => normalizeFarmCoordinates(91, 121), /Latitude must be a number/);
  assert.throws(() => normalizeFarmCoordinates(13, 181), /Longitude must be a number/);
  assert.throws(() => normalizeFarmCoordinates(true, 121), /Latitude must be a number/);
  assert.throws(() => normalizeFarmCoordinates("", 121), /Latitude must be a number/);
});
