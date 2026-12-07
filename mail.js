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

export function createPasswordResetEmailContent(resetUrl, recipientName = "") {
  const safeName = escapeHtml(recipientName.trim());
  const safeUrl = escapeHtml(resetUrl);
  const greeting = safeName ? `Hello ${safeName},` : "Hello,";
  const textGreeting = recipientName.trim() ? `Hello ${recipientName.trim()},` : "Hello,";
  const text = `${textGreeting}

We received a request to reset the password for your HyQual account.
Use this link to choose a new password:

${resetUrl}

This link expires in one hour and can only be used once. If you did not request a password reset, you can ignore this email; your password has not been changed. Never share this link with anyone.`;
  const html = `<!doctype html>
<html lang="en">
  <body style="margin:0;padding:0;background-color:#f3f6f5;font-family:Arial,Helvetica,sans-serif;color:#172521;">
    <span style="display:none!important;visibility:hidden;opacity:0;color:transparent;height:0;width:0;overflow:hidden;">Use the secure link to reset your HyQual password.</span>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#f3f6f5;">
      <tr>
        <td align="center" style="padding:32px 16px;">
          <table role="presentation" width="560" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:560px;background-color:#ffffff;border:1px solid #e2e9e6;border-radius:12px;overflow:hidden;">
            <tr>
              <td style="padding:20px 28px;background-color:#0d5c46;color:#ffffff;font-size:22px;font-weight:bold;letter-spacing:0.2px;">HyQual</td>
            </tr>
            <tr>
              <td style="padding:30px 28px 32px;">
                <h1 style="margin:0 0 20px;font-size:22px;line-height:1.3;color:#172521;">Reset your password</h1>
                <p style="margin:0 0 14px;font-size:15px;line-height:1.6;">${greeting}</p>
                <p style="margin:0 0 24px;font-size:15px;line-height:1.6;color:#475750;">We received a request to reset the password for your HyQual account. Use the button below to choose a new password.</p>
                <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin:0 auto 24px;">
                  <tr>
                    <td align="center" bgcolor="#0d5c46" style="border-radius:8px;">
                      <a href="${safeUrl}" style="display:inline-block;padding:14px 28px;border:1px solid #0d5c46;border-radius:8px;color:#ffffff;font-size:15px;font-weight:bold;text-decoration:none;">Reset password</a>
                    </td>
                  </tr>
                </table>
                <p style="margin:0 0 8px;font-size:13px;line-height:1.6;color:#687771;">This secure link expires in <strong>one hour</strong> and can only be used once.</p>
                <p style="margin:0 0 18px;font-size:13px;line-height:1.6;color:#687771;">If the button does not work, copy and paste this link into your browser:</p>
                <p style="margin:0 0 22px;word-break:break-all;font-size:12px;line-height:1.6;"><a href="${safeUrl}" style="color:#0d5c46;">${safeUrl}</a></p>
                <p style="margin:0;padding-top:18px;border-top:1px solid #edf1ef;font-size:13px;line-height:1.6;color:#687771;">If you did not request a password reset, you can ignore this email. Your password has not been changed. Never share this link with anyone.</p>
              </td>
            </tr>
          </table>
          <p style="margin:18px 0 0;font-size:12px;line-height:1.5;color:#89958f;">This is an automated message from HyQual. Please do not reply.</p>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  return { text, html };
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export async function sendPasswordResetEmail(recipient, resetUrl, recipientName = "") {
  const {
    MAILJET_API_KEY,
    MAILJET_API_SECRET,
    MAILJET_FROM_EMAIL,
    BREVO_API_KEY,
    BREVO_FROM_EMAIL,
    RESEND_API_KEY,
    RESEND_FROM_EMAIL,
  } = process.env;
  const { text, html } = createPasswordResetEmailContent(resetUrl, recipientName);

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
