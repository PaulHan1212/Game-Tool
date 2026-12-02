const { randomInt, randomUUID, createHash } = require("node:crypto");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { FieldValue, getFirestore } = require("firebase-admin/firestore");
const { HttpsError, onCall } = require("firebase-functions/v2/https");
const { setGlobalOptions } = require("firebase-functions/v2/options");

initializeApp();
setGlobalOptions({ region: "asia-east1", maxInstances: 10 });
const db = getFirestore();
const adminAuth = getAuth();
const BOOTSTRAP_ADMIN_UID = "vNKGsOqLhidkw3oPOw7GVkoWX8g2";
const PIN_LENGTH = 6;

function taipeiParts(date = new Date()) {
  return Object.fromEntries(new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Taipei", year: "numeric", month: "2-digit", day: "2-digit",
    weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23"
  }).formatToParts(date).filter(x => x.type !== "literal").map(x => [x.type, x.value]));
}

function taipeiWeekId(date = new Date()) {
  const p = taipeiParts(date);
  const day = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 }[p.weekday];
  const start = new Date(Date.UTC(Number(p.year), Number(p.month) - 1, Number(p.day)));
  start.setUTCDate(start.getUTCDate() - day - (day === 0 && Number(p.hour) < 12 ? 7 : 0));
  return start.toISOString().slice(0, 10);
}

function coordinateId(value) {
  return encodeURIComponent(String(value).replace(/\s+/g, "").replace(/[，]/g, ",")).replaceAll(".", "%2E");
}

function normalizeCoordinate(value) {
  return String(value || "").replace(/\s+/g, "").replace(/[，]/g, ",");
}

function assertMember(request) {
  const accountId = request.auth?.token?.accountId;
  if (!request.auth || typeof accountId !== "string" || !accountId) {
    throw new HttpsError("unauthenticated", "請先登入遊戲角色。");
  }
  return accountId;
}

async function assertAdmin(request) {
  const uid = request.auth?.uid;
  if (!uid) throw new HttpsError("unauthenticated", "請先登入管理員帳號。");
  if (uid === BOOTSTRAP_ADMIN_UID) return;
  const snap = await db.doc(`admins/${uid}`).get();
  if (!snap.exists || snap.data().active !== true) {
    throw new HttpsError("permission-denied", "只有啟用中的管理員可以執行這項操作。");
  }
}

function randomUniquePin(used) {
  let pin;
  do { pin = String(randomInt(0, 1_000_000)).padStart(PIN_LENGTH, "0"); }
  while (used.has(pin));
  used.add(pin);
  return pin;
}

function rateLimitKey(accountId, ip) {
  return createHash("sha256").update(`${accountId}|${ip}`).digest("hex");
}

async function reservePinAttempt(accountId, ip) {
  const pairRef = db.doc(`_pinAttempts/pair-${rateLimitKey(accountId, ip)}`);
  const ipHash = createHash("sha256").update(ip).digest("hex");
  const ipRef = db.doc(`_pinAttempts/ip-${ipHash}`);
  const now = Date.now();
  const retryAfter = await db.runTransaction(async tx => {
    const [pairSnap, ipSnap] = await Promise.all([tx.get(pairRef), tx.get(ipRef)]);
    const pair = pairSnap.exists ? pairSnap.data() : {};
    const ipData = ipSnap.exists ? ipSnap.data() : {};
    const blockedUntil = Math.max(Number(pair.blockedUntil || 0), Number(ipData.blockedUntil || 0));
    if (blockedUntil > now) return blockedUntil - now;
    const pairStart = Number(pair.windowStart || 0), ipStart = Number(ipData.windowStart || 0);
    const pairAttempts = now - pairStart > 5 * 60_000 ? 0 : Number(pair.attempts || 0);
    const ipAttempts = now - ipStart > 5 * 60_000 ? 0 : Number(ipData.attempts || 0);
    if (pairAttempts >= 3 || ipAttempts >= 60) {
      const until = now + 5 * 60_000;
      tx.set(pairRef, { windowStart: now, attempts: 0, blockedUntil: until, updatedAt: FieldValue.serverTimestamp() });
      tx.set(ipRef, { windowStart: now, attempts: 0, blockedUntil: until, updatedAt: FieldValue.serverTimestamp() });
      return until - now;
    }
    tx.set(pairRef, { windowStart: pairAttempts ? pairStart : now, attempts: pairAttempts + 1, blockedUntil: 0, updatedAt: FieldValue.serverTimestamp() });
    tx.set(ipRef, { windowStart: ipAttempts ? ipStart : now, attempts: ipAttempts + 1, blockedUntil: 0, updatedAt: FieldValue.serverTimestamp() });
    return 0;
  });
  if (retryAfter > 0) throw new HttpsError("resource-exhausted", "嘗試次數過多，請 5 分鐘後再試。");
  return pairRef;
}

exports.verifyMemberPin = onCall(async request => {
  const accountId = String(request.data?.accountId || "");
  const pin = String(request.data?.pin || "");
  if (!accountId || !/^\d{6}$/.test(pin)) throw new HttpsError("invalid-argument", "請選擇角色並輸入 6 位數 PIN。");
  const ip = String(request.rawRequest?.ip || "unknown");
  const attemptRef = await reservePinAttempt(accountId, ip);
  const [accountSnap, credentialSnap] = await Promise.all([
    db.doc(`accounts/${accountId}`).get(), db.doc(`memberCredentials/${accountId}`).get()
  ]);
  if (!accountSnap.exists || accountSnap.data().active === false || !credentialSnap.exists || String(credentialSnap.data().pin) !== pin) {
    throw new HttpsError("unauthenticated", "角色或 PIN 不正確，請確認後重試。");
  }
  const account = accountSnap.data();
  if (!account.memberUid) throw new HttpsError("failed-precondition", "此角色尚未完成 PIN 安全遷移，請聯絡管理員。");
  await attemptRef.delete().catch(() => {});
  const customToken = await adminAuth.createCustomToken(account.memberUid, { accountId });
  return { customToken, accountId, accountName: account.name };
});

exports.migrateAllPinsToSixDigits = onCall(async request => {
  await assertAdmin(request);
  const markerRef = db.doc("settings/pinMigrationV6");
  const marker = await markerRef.get();
  if (marker.exists && marker.data().status === "complete") {
    const [accounts, credentials] = await Promise.all([
      db.collection("accounts").get(), db.collection("memberCredentials").get()
    ]);
    const names = new Map(accounts.docs.map(d => [d.id, String(d.data().name || d.id)]));
    const pins = credentials.docs
      .filter(d => names.has(d.id) && /^\d{6}$/.test(String(d.data().pin || "")))
      .map(d => ({ accountId: d.id, name: names.get(d.id), pin: String(d.data().pin) }));
    return { count: pins.length, pins, alreadyMigrated: true };
  }
  if (marker.exists && marker.data().status === "running" && Date.now() - Number(marker.data().startedAtMs || 0) < 10 * 60_000) {
    throw new HttpsError("aborted", "PIN 遷移正在進行，請稍後再查看結果。");
  }
  await markerRef.set({ status: "running", startedAtMs: Date.now(), startedBy: request.auth.uid, updatedAt: FieldValue.serverTimestamp() }, { merge: true });

  const [accountSnap, credentialSnap] = await Promise.all([
    db.collection("accounts").get(), db.collection("memberCredentials").get()
  ]);
  const credentialById = new Map(credentialSnap.docs.map(d => [d.id, d.data()]));
  const used = new Set(credentialSnap.docs.map(d => String(d.data().pin || "")).filter(x => /^\d{6}$/.test(x)));
  const migrated = [];
  const writes = [];
  for (const accountDoc of accountSnap.docs) {
    const account = accountDoc.data();
    const oldCredential = credentialById.get(accountDoc.id);
    const pin = oldCredential && /^\d{6}$/.test(String(oldCredential.pin))
      ? String(oldCredential.pin)
      : randomUniquePin(used);
    used.add(pin);
    const memberUid = account.memberUid || randomUUID();
    writes.push({ accountDoc, pin, memberUid, accountName: String(account.name || accountDoc.id) });
  }
  try {
    for (let offset = 0; offset < writes.length; offset += 200) {
      const batch = db.batch();
      for (const item of writes.slice(offset, offset + 200)) {
        batch.set(db.doc(`memberCredentials/${item.accountDoc.id}`), {
          accountId: item.accountDoc.id, pin: item.pin,
          updatedAt: FieldValue.serverTimestamp(), createdByMigration: true
        }, { merge: true });
        batch.update(item.accountDoc.ref, {
          memberUid: item.memberUid,
          pin: FieldValue.delete(),
          updatedAt: FieldValue.serverTimestamp()
        });
        migrated.push({ accountId: item.accountDoc.id, name: item.accountName, pin: item.pin });
      }
      await batch.commit();
    }
    await markerRef.set({ status: "complete", completedAt: FieldValue.serverTimestamp(), completedBy: request.auth.uid, accountCount: writes.length }, { merge: true });
    return { count: migrated.length, pins: migrated };
  } catch (error) {
    await markerRef.set({ status: "needs-resume", lastError: String(error.message || error), updatedAt: FieldValue.serverTimestamp() }, { merge: true });
    throw new HttpsError("internal", "PIN 遷移未完整完成；請保留畫面訊息並聯絡管理員，不要重新匯入 CSV。 ");
  }
});

exports.resetMemberPin = onCall(async request => {
  await assertAdmin(request);
  const accountId = String(request.data?.accountId || "");
  if (!accountId) throw new HttpsError("invalid-argument", "缺少角色編號。");
  const accountRef = db.doc(`accounts/${accountId}`);
  const credentialRef = db.doc(`memberCredentials/${accountId}`);
  const [accountSnap, credentialSnap, allCredentials] = await Promise.all([
    accountRef.get(), credentialRef.get(), db.collection("memberCredentials").get()
  ]);
  if (!accountSnap.exists) throw new HttpsError("not-found", "找不到角色資料。");
  const used = new Set(allCredentials.docs.map(d => String(d.data().pin || "")).filter(Boolean));
  if (credentialSnap.exists) used.delete(String(credentialSnap.data().pin || ""));
  const pin = randomUniquePin(used);
  const oldUid = accountSnap.data().memberUid;
  const newUid = randomUUID();
  const batch = db.batch();
  batch.set(credentialRef, { accountId, pin, updatedAt: FieldValue.serverTimestamp() }, { merge: true });
  batch.update(accountRef, { memberUid: newUid, updatedAt: FieldValue.serverTimestamp() });
  await batch.commit();
  if (oldUid) await adminAuth.deleteUser(oldUid).catch(() => {});
  return { pin };
});

exports.redeemMemberCoordinate = onCall(async request => {
  const accountId = assertMember(request);
  const level = Number(request.data?.level);
  const coordinate = normalizeCoordinate(request.data?.coordinate);
  if (![9, 10].includes(level) || !/^\d+[,]\d+$/.test(coordinate)) {
    throw new HttpsError("invalid-argument", "請選擇 9／10 級獎勵，並輸入含逗號的坐標。");
  }
  const p = taipeiParts();
  if ((p.weekday === "Sun" && Number(p.hour) >= 12)
      || (p.weekday === "Mon" && Number(p.hour) < 8)) {
    throw new HttpsError("failed-precondition", "本週兌換已截止或尚未開放。");
  }
  const accountRef = db.doc(`accounts/${accountId}`);
  const lockRef = db.doc(`coordinateLocks/${coordinateId(coordinate)}`);
  const seasonPointerRef = db.doc("settings/currentSeason");
  const redemptionRef = db.collection("redemptions").doc();
  const weekId = taipeiWeekId();

  await db.runTransaction(async tx => {
    const [accountSnap, lockSnap, pointerSnap] = await Promise.all([
      tx.get(accountRef), tx.get(lockRef), tx.get(seasonPointerRef)
    ]);
    if (!accountSnap.exists) throw new HttpsError("not-found", "找不到角色資料。");
    if (lockSnap.exists) throw new HttpsError("already-exists", "此坐標已被登記或保留。");
    if (!pointerSnap.exists || !pointerSnap.data().seasonId) throw new HttpsError("failed-precondition", "尚未設定本季兌換規則。");
    const account = accountSnap.data();
    if (account.memberUid !== request.auth.uid) throw new HttpsError("permission-denied", "登入角色與帳號資料不符。");
    if (account.active === false) throw new HttpsError("permission-denied", "此角色目前已停用。");
    if (account.violationBlocked === true && (!account.violationSeasonId || account.violationSeasonId === pointerSnap.data().seasonId)) throw new HttpsError("permission-denied", "此帳號本賽季因違規被限制兌換。");
    if (Number(account.fineOutstanding || 0) > 0) throw new HttpsError("failed-precondition", "尚有未繳罰款，暫不可兌換。");
    const seasonRef = db.doc(`seasons/${pointerSnap.data().seasonId}`);
    const seasonSnap = await tx.get(seasonRef);
    if (!seasonSnap.exists) throw new HttpsError("failed-precondition", "找不到本季兌換規則。");
    const rules = seasonSnap.data();
    const enabled = rules.enabledRewardLevels || [9, 10];
    if (!enabled.includes(level)) throw new HttpsError("failed-precondition", "此獎勵等級目前未開放。");
    const cap = Number(rules.weeklyTileLimit || 2);
    const quota = account.weekId === weekId ? Number(account.weeklyQuotaRemaining ?? cap) : cap;
    const used = account.weekId === weekId ? Number(account.weeklyBattleScoreUsed || 0) : 0;
    const required = level === 9 ? Number(rules.level9BattleScorePerTile || 100000) : Number(rules.level10BattleScorePerTile || 200000);
    if (quota <= 0) throw new HttpsError("failed-precondition", "本週兌換額度已用完。");
    if (used + required > Number(account.battleScore || 0)) throw new HttpsError("failed-precondition", "本週戰功不足。");
    tx.create(lockRef, {
      coordinate, accountId, accountName: account.name, level, status: "active",
      redemptionId: redemptionRef.id, createdAt: FieldValue.serverTimestamp()
    });
    tx.create(redemptionRef, {
      accountId, accountName: account.name, level, coordinate, weekId,
      status: "active", redemptionType: "standard", battleScoreCost: required,
      createdAt: FieldValue.serverTimestamp()
    });
    tx.update(accountRef, {
      weekId, weeklyQuotaRemaining: quota - 1,
      weeklyBattleScoreUsed: used + required, updatedAt: FieldValue.serverTimestamp()
    });
  });
  return { success: true, redemptionId: redemptionRef.id, coordinate, level };
});

exports.requestMemberCancellation = onCall(async request => {
  const accountId = assertMember(request);
  const redemptionId = String(request.data?.redemptionId || "");
  const reason = String(request.data?.reason || "").trim();
  if (!redemptionId || !reason || reason.length > 300) throw new HttpsError("invalid-argument", "請選擇兌換紀錄並填寫取消原因。");
  const redemptionRef = db.doc(`redemptions/${redemptionId}`);
  const requestRef = db.collection("cancellationRequests").doc();
  await db.runTransaction(async tx => {
    const redemption = await tx.get(redemptionRef);
    if (!redemption.exists || redemption.data().accountId !== accountId || redemption.data().status !== "active") {
      throw new HttpsError("permission-denied", "這筆兌換不屬於目前角色，或已經處理。");
    }
    tx.create(requestRef, {
      redemptionId, accountId, accountName: redemption.data().accountName,
      coordinate: redemption.data().coordinate, level: redemption.data().level,
      reason, status: "pending", createdAt: FieldValue.serverTimestamp()
    });
  });
  return { success: true, requestId: requestRef.id };
});
