import assert from "node:assert/strict";
import test from "node:test";

process.env.MYSQL_URL = process.env.MYSQL_URL || "mysql://test:test@127.0.0.1:3306/test";
const { createPasswordResetEmailContent, sendPasswordResetEmail } = await import("./mail.js");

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
  const content = createPasswordResetEmailContent("https://hyqual.example/reset?token=abc");
  assert.deepEqual(JSON.parse(request.options.body), {
    sender: { email: "no-reply@example.com" },
    to: [{ email: "user@example.com" }],
    subject: "HyQual password reset",
    textContent: content.text,
    htmlContent: content.html,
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
  const content = createPasswordResetEmailContent("https://hyqual.example/reset?token=abc");
  assert.deepEqual(JSON.parse(request.options.body), {
    Messages: [{
      From: { Email: "no-reply@example.com", Name: "HyQual" },
      To: [{ Email: "user@example.com" }],
      Subject: "HyQual password reset",
      TextPart: content.text,
      HTMLPart: content.html,
    }],
  });
});

test("formats reset messages with escaped account names and a plain-text fallback", () => {
  const { text, html } = createPasswordResetEmailContent(
    "https://hyqual.example/reset?token=abc&source=email",
    "<John & Jane>"
  );

  assert.match(html, /Hello &lt;John &amp; Jane&gt;,/);
  assert.match(html, /href="https:\/\/hyqual\.example\/reset\?token=abc&amp;source=email"/);
  assert.match(html, /Reset password/);
  assert.match(html, /expires in <strong>one hour<\/strong>/);
  assert.match(text, /Hello <John & Jane>,/);
  assert.match(text, /https:\/\/hyqual\.example\/reset\?token=abc&source=email/);
  assert.doesNotMatch(html, /<John & Jane>/);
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
