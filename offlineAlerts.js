import { pool, withTransaction } from "./db.js";
import {
  getDeviceOfflineSince,
  getOfflineAlertTransition,
} from "./offlineAlertLogic.js";

export async function syncDeviceOfflineAlerts() {
  const now = new Date();
  return withTransaction(async (connection) => {
    const { rows: devices } = await connection.query(`
      SELECT d.device_id,d.farm_id,d.pond_id,d.device_name,d.status,
        s.connectivity_status,s.last_seen_at,s.recorded_at
      FROM monitoring_devices d
      LEFT JOIN device_status s ON s.device_id=d.device_id
      WHERE (d.status='active' AND d.pond_id IS NOT NULL)
        OR EXISTS (
          SELECT 1 FROM device_offline_alert_state offline_state
          WHERE offline_state.device_id=d.device_id AND offline_state.offline_since IS NOT NULL
        )
      ORDER BY d.device_id
      FOR UPDATE
    `);

    for (const device of devices) {
      await connection.query(
        "INSERT INTO device_offline_alert_state(device_id) VALUES(?) ON DUPLICATE KEY UPDATE device_id=VALUES(device_id)",
        [device.device_id],
      );
      const { rows: states } = await connection.query(
        "SELECT notification_id,offline_since FROM device_offline_alert_state WHERE device_id=? FOR UPDATE",
        [device.device_id],
      );
      const state = states[0];
      const offlineSince = getDeviceOfflineSince(device, now);
      const transition = getOfflineAlertTransition(state, offlineSince);

      if (transition === "start") {
        const { rows: existingAlerts } = await connection.query(
          `SELECT notification_id,created_at FROM early_warning_notifications
           WHERE device_id=? AND is_resolved=0
             AND (source='device_offline' OR title='Device Offline')
           ORDER BY created_at DESC LIMIT 1 FOR UPDATE`,
          [device.device_id],
        );
        let notificationId = existingAlerts[0]?.notification_id ?? null;
        const createdAt = existingAlerts[0]?.created_at ?? offlineSince;

        if (notificationId == null) {
          const result = await connection.query(
            `INSERT INTO early_warning_notifications
              (farm_id,pond_id,device_id,title,alert_level,alert_message,
                recommended_action,source,created_at)
             VALUES(?,?,?,'Device Offline','low',?,
                'Check the device power supply and network connection.',
                'device_offline',?)`,
            [
              device.farm_id,
              device.pond_id,
              device.device_id,
              "Monitoring device is offline and is not sending readings.",
              offlineSince,
            ],
          );
          notificationId = result.insertId;
        }

        await connection.query(
          "UPDATE device_offline_alert_state SET notification_id=?,offline_since=? WHERE device_id=?",
          [notificationId, createdAt, device.device_id],
        );
      } else if (transition === "resolve") {
        if (state.notification_id != null) {
          await connection.query(
            "UPDATE early_warning_notifications SET is_resolved=1 WHERE notification_id=? AND is_resolved=0",
            [state.notification_id],
          );
        }
        await connection.query(
          "UPDATE device_offline_alert_state SET notification_id=NULL,offline_since=NULL WHERE device_id=?",
          [device.device_id],
        );
      }
    }
  });
}
