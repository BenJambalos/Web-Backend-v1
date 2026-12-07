import "./env.js";
import nodemailer from "nodemailer";
import process from "node:process";
import { pool, withTransaction } from "./db.js";

export function createTransport() {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM } = process.env;
  if (!SMTP_HOST || !SMTP_PORT || !SMTP_USER || !SMTP_PASS || !SMTP_FROM) {
    const error = new Error("SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, and SMTP_FROM are required for email delivery.");
    error.status = 503;
    throw error;
  }
  if (!Number.isInteger(Number(SMTP_PORT)) || Number(SMTP_PORT) < 1 || Number(SMTP_PORT) > 65535) {
    const error = new Error("SMTP_PORT must be a valid TCP port.");
    error.status = 503;
    throw error;
  }

  return {
    from: SMTP_FROM,
    transport: nodemailer.createTransport({
      host: SMTP_HOST,
      port: Number(SMTP_PORT),
      secure: Number(SMTP_PORT) === 465,
      connectionTimeout: 15000,
      greetingTimeout: 15000,
      socketTimeout: 30000,
      auth: { user: SMTP_USER, pass: SMTP_PASS },
    }),
  };
}

export async function sendPasswordResetEmail(recipient, resetUrl) {
  const {
    MAILJET_API_KEY,
    MAILJET_API_SECRET,
    MAILJET_FROM_EMAIL,
    BREVO_API_KEY,
    BREVO_FROM_EMAIL,
    RESEND_API_KEY,
    RESEND_FROM_EMAIL,
  } = process.env;
  const text = `Use this link to reset your HyQual password:\n\n${resetUrl}\n\nThis link expires in one hour.`;
  const html = `<p>Use this link to reset your HyQual password:</p><p><a href="${resetUrl}">Reset password</a></p><p>This link expires in one hour.</p>`;

  if (MAILJET_API_KEY || MAILJET_API_SECRET) {
    if (!MAILJET_API_KEY || !MAILJET_API_SECRET || !MAILJET_FROM_EMAIL) {
      const error = new Error("MAILJET_API_KEY, MAILJET_API_SECRET, and MAILJET_FROM_EMAIL are required for Mailjet email delivery.");
      error.status = 503;
      throw error;
    }

    await sendEmailViaApi({
      provider: "Mailjet",
      endpoint: "https://api.mailjet.com/v3.1/send",
      headers: {
        Authorization: `Basic ${Buffer.from(`${MAILJET_API_KEY}:${MAILJET_API_SECRET}`).toString("base64")}`,
      },
      body: {
        Messages: [{
          From: { Email: MAILJET_FROM_EMAIL, Name: "HyQual" },
          To: [{ Email: recipient }],
          Subject: "HyQual password reset",
          TextPart: text,
          HTMLPart: html,
        }],
      },
      validateResult: (result) => {
        const message = result?.Messages?.[0];
        if (message?.Status === "success") return "";
        const reason = message?.Errors?.map((item) => item.ErrorMessage).filter(Boolean).join("; ");
        return reason || "Mailjet did not accept the message.";
      },
    });
    return;
  }

  if (BREVO_API_KEY) {
    if (!BREVO_FROM_EMAIL) {
      const error = new Error("BREVO_FROM_EMAIL is required when BREVO_API_KEY is configured.");
      error.status = 503;
      throw error;
    }

    await sendEmailViaApi({
      provider: "Brevo",
      endpoint: "https://api.brevo.com/v3/smtp/email",
      headers: { "api-key": BREVO_API_KEY },
      body: {
        sender: { email: BREVO_FROM_EMAIL },
        to: [{ email: recipient }],
        subject: "HyQual password reset",
        textContent: text,
        htmlContent: html,
      },
    });
    return;
  }

  if (RESEND_API_KEY) {
    if (!RESEND_FROM_EMAIL) {
      const error = new Error("RESEND_FROM_EMAIL is required when RESEND_API_KEY is configured.");
      error.status = 503;
      throw error;
    }

    await sendEmailViaApi({
      provider: "Resend",
      endpoint: "https://api.resend.com/emails",
      headers: { Authorization: `Bearer ${RESEND_API_KEY}` },
      body: {
        from: RESEND_FROM_EMAIL,
        to: [recipient],
        subject: "HyQual password reset",
        text,
        html,
      },
    });
    return;
  }

  const { transport, from } = createTransport();
  try {
    await transport.sendMail({
      from,
      to: recipient,
      subject: "HyQual password reset",
      text,
      html,
    });
  } catch (cause) {
    const error = new Error(`SMTP delivery failed: ${cause.message}`);
    error.status = 502;
    throw error;
  }
  console.info("Password reset email accepted by SMTP server.");
}

async function sendEmailViaApi({ provider, endpoint, headers, body, validateResult }) {
  let response;
  try {
    response = await fetch(endpoint, {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      signal: AbortSignal.timeout(15000),
      body: JSON.stringify(body),
    });
  } catch (cause) {
    const error = new Error(`Unable to connect to ${provider} email API: ${cause.message}`);
    error.status = 502;
    throw error;
  }

  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = result && typeof result.message === "string"
      ? result.message
      : "provider rejected the request.";
    const error = new Error(`${provider} email request failed (${response.status}): ${message}`);
    error.status = 502;
    throw error;
  }

  const validationError = validateResult?.(result);
  if (validationError) {
    const error = new Error(`${provider} email request failed: ${validationError}`);
    error.status = 502;
    throw error;
  }

  console.info(`Password reset email accepted by ${provider}.`);
}

export async function queueEmail(recipient, subject, body) {
  createTransport();
  await pool.query(
    "INSERT INTO mail_outbox (recipient, subject, body) VALUES ($1, $2, $3)",
    [recipient, subject, body]
  );
}

export async function deliverQueuedEmails() {
  const { transport, from } = createTransport();
  const rows = await withTransaction(async (client) => {
    const { rows: queued } = await client.query(
      `SELECT id, recipient, subject, body, attempts FROM mail_outbox
       WHERE sent_at IS NULL AND next_attempt_at <= now()
       ORDER BY id LIMIT 10 FOR UPDATE SKIP LOCKED`
    );
    for (const message of queued) {
      await client.query(
        `UPDATE mail_outbox
         SET attempts = attempts + 1, next_attempt_at = DATE_ADD(now(), INTERVAL 10 MINUTE)
         WHERE id = $1`,
        [message.id]
      );
      message.attempts += 1;
    }
    return queued;
  });

  for (const message of rows) {
    try {
      await transport.sendMail({
        from,
        to: message.recipient,
        subject: message.subject,
        text: message.body,
      });
      await pool.query(
        "UPDATE mail_outbox SET sent_at = now(), last_error = NULL WHERE id = $1",
        [message.id]
      );
    } catch (error) {
      const delayMinutes = Math.min(60, 2 ** Math.min(message.attempts, 6));
      console.error(`Unable to deliver queued email ${message.id}:`, error);
      await pool.query(
        `UPDATE mail_outbox
         SET next_attempt_at = DATE_ADD(now(), INTERVAL $2 MINUTE),
             last_error = $3
         WHERE id = $1`,
        [message.id, delayMinutes, String(error.message || error).slice(0, 1000)]
      );
    }
  }
}
