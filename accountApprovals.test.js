import assert from "node:assert/strict";
import test from "node:test";
import { approvePendingAccount, deleteRejectedAccount } from "./accountApprovals.js";

function createClient({ account = { account_id: 12, role: "farm_owner", status: "pending" }, activeAdmins = [] } = {}) {
  const queries = [];
  return {
    queries,
    async query(sql, values = []) {
      queries.push({ sql, values });
      if (sql.includes("role='super_admin'")) return { rows: [{ account_id: 7 }] };
      if (sql.startsWith("SELECT role FROM accounts")) return { rows: account ? [{ role: account.role }] : [] };
      if (sql.includes("role='admin' AND status='active'")) return { rows: activeAdmins };
      if (sql.startsWith("SELECT account_id,status FROM accounts")) {
        return { rows: account ? [{ account_id: account.account_id, status: account.status }] : [] };
      }
      if (sql.startsWith("SELECT account_id,role,status FROM accounts")) {
        return { rows: account ? [account] : [] };
      }
      return { rows: [] };
    },
  };
}

test("approves a pending account by activating it without deleting submitted credentials", async () => {
  const client = createClient();
  const audit = async (...args) => {
    assert.deepEqual(args.slice(0, 3), [7, "account_approved", "Approved account 12"]);
    assert.equal(args[3], client);
  };

  await approvePendingAccount(client, {
    actorAccountId: 7,
    targetAccountId: 12,
    audit,
  });

  assert.equal(
    client.queries.some(({ sql }) => sql === "UPDATE accounts SET status='active' WHERE account_id=? AND status='pending'"),
    true,
  );
  assert.equal(client.queries.some(({ sql }) => sql.startsWith("DELETE FROM accounts")), false);
});

test("does not approve accounts that are missing or no longer pending", async () => {
  for (const [account, expectedStatus] of [
    [null, 404],
    [{ account_id: 12, role: "farm_owner", status: "rejected" }, 409],
  ]) {
    const client = createClient({ account });

    await assert.rejects(
      approvePendingAccount(client, {
        actorAccountId: 7,
        targetAccountId: 12,
        audit: async () => assert.fail("A failed approval must not be audited as successful."),
      }),
      { status: expectedStatus },
    );
    assert.equal(client.queries.some(({ sql }) => sql.startsWith("UPDATE accounts")), false);
  }
});

test("rejects and deletes a pending account so its credentials are released", async () => {
  const client = createClient();
  const audit = async (...args) => {
    assert.deepEqual(args.slice(0, 3), [7, "account_rejected", "Rejected and deleted pending account 12"]);
    assert.equal(args[3], client);
  };

  await deleteRejectedAccount(client, {
    actorAccountId: 7,
    targetAccountId: 12,
    audit,
  });

  assert.equal(client.queries.some(({ sql }) => sql === "DELETE FROM accounts WHERE account_id=?"), true);
});

test("allows deleting a legacy rejected account but not an active account", async () => {
  const client = createClient({
    account: { account_id: 12, status: "rejected" },
  });
  const audit = async (_actorId, action) => assert.equal(action, "rejected_account_deleted");

  await deleteRejectedAccount(client, {
    actorAccountId: 7,
    targetAccountId: 12,
    audit,
  });

  const activeClient = createClient({
    account: { account_id: 12, status: "active" },
  });
  await assert.rejects(
    deleteRejectedAccount(activeClient, {
      actorAccountId: 7,
      targetAccountId: 12,
      audit: async () => assert.fail("An active account must not be deleted through approvals."),
    }),
    { status: 409 },
  );
  assert.equal(activeClient.queries.some(({ sql }) => sql.startsWith("DELETE FROM accounts")), false);
});
