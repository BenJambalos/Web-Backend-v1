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

test("sends password resets through Mailjet's API when configured", async () => {
  const restoreEnv = setEnv({
    MAILJET_API_KEY: "test-mailjet-key",
    MAILJET_API_SECRET: "test-mailjet-secret",
    MAILJET_FROM_EMAIL: "no-reply@example.com",
    BREVO_API_KEY: "test-brevo-key",
    BREVO_FROM_EMAIL: "brevo@example.com",
  });
  const originalFetch = globalThis.fetch;
  const originalInfo = console.info;
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url, options };
    return {
      ok: true,
      json: async () => ({ Messages: [{ Status: "success" }] }),
    };
  };
  console.info = () => {};

  try {
    await sendPasswordResetEmail("user@example.com", "https://hyqual.example/reset?token=abc");
  } finally {
    globalThis.fetch = originalFetch;
    console.info = originalInfo;
    restoreEnv();
  }

  assert.equal(request.url, "https://api.mailjet.com/v3.1/send");
  assert.equal(
    request.options.headers.Authorization,
    `Basic ${Buffer.from("test-mailjet-key:test-mailjet-secret").toString("base64")}`
  );
  assert.deepEqual(JSON.parse(request.options.body), {
    Messages: [{
      From: { Email: "no-reply@example.com", Name: "HyQual" },
      To: [{ Email: "user@example.com" }],
      Subject: "HyQual password reset",
      TextPart: "Use this link to reset your HyQual password:\n\nhttps://hyqual.example/reset?token=abc\n\nThis link expires in one hour.",
      HTMLPart: "<p>Use this link to reset your HyQual password:</p><p><a href=\"https://hyqual.example/reset?token=abc\">Reset password</a></p><p>This link expires in one hour.</p>",
    }],
  });
});

test("reports Mailjet message-level API failures", async () => {
  const restoreEnv = setEnv({
    MAILJET_API_KEY: "test-mailjet-key",
    MAILJET_API_SECRET: "test-mailjet-secret",
    MAILJET_FROM_EMAIL: "no-reply@example.com",
  });
  const originalFetch = globalThis.fetch;
  const originalInfo = console.info;
  globalThis.fetch = async () => ({
    ok: true,
    json: async () => ({
      Messages: [{
        Status: "error",
        Errors: [{ ErrorMessage: "Sender address is not validated." }],
      }],
    }),
  });
  console.info = () => {};

  try {
    await assert.rejects(
      sendPasswordResetEmail("user@example.com", "https://hyqual.example/reset?token=abc"),
      { message: "Mailjet email request failed: Sender address is not validated.", status: 502 }
    );
  } finally {
    globalThis.fetch = originalFetch;
    console.info = originalInfo;
    restoreEnv();
  }
});
