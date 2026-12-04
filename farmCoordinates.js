export function normalizeFarmCoordinates(latitude, longitude) {
  if (latitude == null && longitude == null) {
    return { latitude: null, longitude: null };
  }
  if (latitude == null || longitude == null) {
    throw new RangeError("Latitude and longitude must both be provided.");
  }

  const parsedLatitude = typeof latitude === "number"
    ? latitude
    : typeof latitude === "string" && latitude.trim() !== ""
      ? Number(latitude)
      : NaN;
  const parsedLongitude = typeof longitude === "number"
    ? longitude
    : typeof longitude === "string" && longitude.trim() !== ""
      ? Number(longitude)
      : NaN;
  if (!Number.isFinite(parsedLatitude) || parsedLatitude < -90 || parsedLatitude > 90) {
    throw new RangeError("Latitude must be a number between -90 and 90.");
  }
  if (!Number.isFinite(parsedLongitude) || parsedLongitude < -180 || parsedLongitude > 180) {
    throw new RangeError("Longitude must be a number between -180 and 180.");
  }

  return { latitude: parsedLatitude, longitude: parsedLongitude };
}
