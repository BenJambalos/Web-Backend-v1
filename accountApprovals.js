import { assertBfarAdminActivationAvailable } from "./adminAccounts.js";

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

export async function approvePendingAccount(client, { actorAccountId, targetAccountId, audit }) {
  await assertBfarAdminActivationAvailable(client, { actorAccountId, targetAccountId });

  const { rows } = await client.query(
    "SELECT account_id,role,status FROM accounts WHERE account_id=? FOR UPDATE",
    [targetAccountId],
  );
  const account = rows[0];
  if (!account) throw httpError(404, "Approval account not found.");
  if (account.status !== "pending") throw httpError(409, "Only pending accounts can be approved.");

  await client.query(
    "UPDATE accounts SET status='active' WHERE account_id=? AND status='pending'",
    [targetAccountId],
  );
  await audit(actorAccountId, "account_approved", `Approved account ${targetAccountId}`, client);
}

export async function deleteRejectedAccount(client, { actorAccountId, targetAccountId, audit }) {
  const { rows } = await client.query(
    "SELECT account_id,status FROM accounts WHERE account_id=? FOR UPDATE",
    [targetAccountId],
  );
  const account = rows[0];
  if (!account) throw httpError(404, "Approval account not found.");
  if (!["pending", "rejected"].includes(account.status)) {
    throw httpError(409, "Only pending or rejected accounts can be removed.");
  }

  const wasPending = account.status === "pending";
  await audit(
    actorAccountId,
    wasPending ? "account_rejected" : "rejected_account_deleted",
    `${wasPending ? "Rejected and deleted pending" : "Deleted previously rejected"} account ${targetAccountId}`,
    client,
  );
  await client.query("DELETE FROM accounts WHERE account_id=?", [targetAccountId]);
}
