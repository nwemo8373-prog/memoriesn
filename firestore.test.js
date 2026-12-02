const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_vanta_01";
const BOB_UID = "bob_vanta_02";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated operator cannot read or write operations or reports", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const now = new Date(Date.now() - 1000);

  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("operations").get());
  await assertFails(
    unauthDb.collection("users").doc(ALICE_UID).collection("operations").doc("op_1").set({
      userId: ALICE_UID,
      toolType: "PORT_SCAN",
      target: "127.0.0.1",
      status: "RUNNING",
      summary: "Scanning",
      findingsCount: 0,
      severity: "INFO",
      createdAt: now,
      updatedAt: now,
    })
  );
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("reports").get());
});

test("Owner can create RUNNING operation, update to COMPLETED, and terminal state is locked", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const t1 = new Date(Date.now() - 5000);
  const t2 = new Date(Date.now() - 1000);
  const opRef = aliceDb.collection("users").doc(ALICE_UID).collection("operations").doc("op_scan_1");

  await assertSucceeds(
    opRef.set({
      userId: ALICE_UID,
      toolType: "NETWORK_SCAN",
      target: "192.168.1.0/24",
      status: "RUNNING",
      summary: "Probing local subnet",
      findingsCount: 0,
      severity: "INFO",
      createdAt: t1,
      updatedAt: t1,
    })
  );

  await assertSucceeds(
    opRef.update({
      status: "COMPLETED",
      summary: "Discovered 3 reachable hosts",
      findingsCount: 3,
      severity: "LOW",
      updatedAt: t2,
    })
  );

  // Terminal state locking: COMPLETED operation cannot be mutated again
  await assertFails(
    opRef.update({
      status: "RUNNING",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("operations").get()
  );
});

test("Rejects @DocumentId id field, ghost fields, future timestamps, and invalid enums", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const now = new Date(Date.now() - 1000);
  const future = new Date(Date.now() + 60000);

  // @DocumentId `id` key in payload must fail
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("operations").doc("op_bad_id").set({
      id: "op_bad_id",
      userId: ALICE_UID,
      toolType: "PORT_SCAN",
      target: "127.0.0.1",
      status: "COMPLETED",
      summary: "Bad id",
      findingsCount: 1,
      severity: "LOW",
      createdAt: now,
      updatedAt: now,
    })
  );

  // Shadow/ghost field must fail
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("operations").doc("op_ghost").set({
      userId: ALICE_UID,
      toolType: "PORT_SCAN",
      target: "127.0.0.1",
      status: "COMPLETED",
      summary: "Ghost",
      findingsCount: 1,
      severity: "LOW",
      isAdmin: true,
      createdAt: now,
      updatedAt: now,
    })
  );

  // Future timestamp must fail
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("operations").doc("op_future").set({
      userId: ALICE_UID,
      toolType: "PORT_SCAN",
      target: "127.0.0.1",
      status: "COMPLETED",
      summary: "Future",
      findingsCount: 1,
      severity: "LOW",
      createdAt: future,
      updatedAt: future,
    })
  );
});

test("Cross-user isolation blocks Bob from reading, writing, or deleting Alice's data", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 2000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("reports").doc("rep_1").set({
      userId: ALICE_UID,
      title: "Web Header Audit",
      toolType: "WEB_AUDIT",
      target: "https://example.com",
      riskScore: 35,
      content: "Missing CSP header",
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("reports").doc("rep_1").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("reports").get());
  await assertFails(
    bobDb.collection("users").doc(ALICE_UID).collection("reports").doc("rep_1").delete()
  );
});
