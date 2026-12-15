const OFFLINE_TIMEOUT_MS = 5 * 60 * 1000;

function parseTimestamp(value) {
  if (value == null) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function getDeviceOfflineSince(device, now = new Date()) {
  if (device.status !== "active" || device.pond_id == null) return null;

  const connectivity = String(device.connectivity_status || "").toLowerCase();
  const lastSeen = parseTimestamp(device.last_seen_at);
  if (connectivity === "offline") {
    return lastSeen || parseTimestamp(device.recorded_at) || now;
  }
  if (!lastSeen) {
    return connectivity === "online" || connectivity === "weak"
      ? null
      : now;
  }

  const elapsed = now.getTime() - lastSeen.getTime();
  if (elapsed < 0 || elapsed <= OFFLINE_TIMEOUT_MS) return null;
  return new Date(lastSeen.getTime() + OFFLINE_TIMEOUT_MS);
}

export function getOfflineAlertTransition(state, offlineSince) {
  if (offlineSince && !state?.offline_since) return "start";
  if (!offlineSince && state?.offline_since) return "resolve";
  return "keep";
}
