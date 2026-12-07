import assert from "node:assert/strict";
import test from "node:test";

process.env.MYSQL_URL = process.env.MYSQL_URL || "mysql://test:test@127.0.0.1:3306/test";
const { sendPasswordResetEmail } = await import("./mail.js");

function setEnv(values) {
  const previous = Object.fromEntries(
    Object.keys(values).map((key) => [key, process.env[key]])
  );
  Object.assign(process.env, values);
  return () => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
}

test("sends password resets through Brevo's API when configured", async () => {
  const restoreEnv = setEnv({
    BREVO_API_KEY: "test-brevo-key",
    BREVO_FROM_EMAIL: "no-reply@example.com",
    RESEND_API_KEY: "test-resend-key",
    RESEND_FROM_EMAIL: "resend@example.com",
  });
  const originalFetch = globalThis.fetch;
  const originalInfo = console.info;
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url, options };
    return { ok: true, json: async () => ({ messageId: "test-message" }) };
  };
  console.info = () => {};

  try {
    await sendPasswordResetEmail("user@example.com", "https://hyqual.example/reset?token=abc");
  } finally {
    globalThis.fetch = originalFetch;
    console.info = originalInfo;
    restoreEnv();
  }

  assert.equal(request.url, "https://api.brevo.com/v3/smtp/email");
  assert.equal(request.options.headers["api-key"], "test-brevo-key");
  assert.deepEqual(JSON.parse(request.options.body), {
    sender: { email: "no-reply@example.com" },
    to: [{ email: "user@example.com" }],
    subject: "HyQual password reset",
    textContent: "Use this link to reset your HyQual password:\n\nhttps://hyqual.example/reset?token=abc\n\nThis link expires in one hour.",
    htmlContent: "<p>Use this link to reset your HyQual password:</p><p><a href=\"https://hyqual.example/reset?token=abc\">Reset password</a></p><p>This link expires in one hour.</p>",
  });
});
