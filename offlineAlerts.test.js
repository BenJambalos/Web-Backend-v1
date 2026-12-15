import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  getDeviceOfflineSince,
  getOfflineAlertTransition,
} from "./offlineAlertLogic.js";

describe("offline alert tracking", () => {
  const now = new Date("2026-12-15T00:10:00.000Z");
  const lastSeenAt = new Date("2026-12-15T00:00:00.000Z");

  it("uses the five-minute stale threshold to determine when the device went offline", () => {
    assert.deepEqual(getDeviceOfflineSince({
      status: "active",
      pond_id: 1,
      connectivity_status: "online",
      last_seen_at: lastSeenAt,
    }, now), new Date("2026-12-15T00:05:00.000Z"));
  });

  it("does not mark a device offline before the five-minute timeout", () => {
    assert.equal(getDeviceOfflineSince({
      status: "active",
      pond_id: 1,
      connectivity_status: "online",
      last_seen_at: new Date("2026-12-15T00:05:01.000Z"),
    }, now), null);
  });

  it("uses the explicit offline report time instead of the stale threshold", () => {
    assert.equal(getDeviceOfflineSince({
      status: "active",
      pond_id: 1,
      connectivity_status: "offline",
      last_seen_at: lastSeenAt,
    }, now), lastSeenAt);
  });

  it("starts one alert per offline period and allows another after recovery", () => {
    assert.equal(getOfflineAlertTransition({ offline_since: null }, lastSeenAt), "start");
    assert.equal(getOfflineAlertTransition({ offline_since: lastSeenAt }, lastSeenAt), "keep");
    assert.equal(getOfflineAlertTransition({ offline_since: lastSeenAt }, null), "resolve");
    assert.equal(getOfflineAlertTransition({ offline_since: null }, null), "keep");
  });
});
