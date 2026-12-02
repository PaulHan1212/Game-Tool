// Firebase browser configuration for GameTool3.
// This config identifies the Firebase project; it is not an admin secret.
import { initializeApp } from "https://www.gstatic.com/firebasejs/13.4.0/firebase-app.js";
import { getAuth } from "https://www.gstatic.com/firebasejs/13.4.0/firebase-auth.js";
import { getFirestore } from "https://www.gstatic.com/firebasejs/13.4.0/firebase-firestore.js";
import { getFunctions } from "https://www.gstatic.com/firebasejs/13.4.0/firebase-functions.js";

export const firebaseConfig = {
  apiKey: "AIzaSyDLY-TloDqe9ig5ffK3mNvWCWTtrmi7R3U",
  authDomain: "gametool3.firebaseapp.com",
  projectId: "gametool3",
  storageBucket: "gametool3.firebasestorage.app",
  messagingSenderId: "796801418375",
  appId: "1:796801418375:web:d0d05e451c0901be202422",
  measurementId: "G-783XW907PD"
};

// Used by the initial Firestore rules to recognize the first administrator.
// Add later administrators through the admins collection and matching rules.
export const BOOTSTRAP_ADMIN_UID = "vNKGsOqLhidkw3oPOw7GVkoWX8g2";

export const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app);
// Keep member sessions separate from the administrator session in this browser.
export const memberApp = initializeApp(firebaseConfig, "alliance-members");
export const memberAuth = getAuth(memberApp);
export const functions = getFunctions(app, "asia-east1");

export const paths = Object.freeze({
  roster: "roster",
  accounts: "accounts",
  seasons: "seasons",
  settings: "settings",
  redemptions: "redemptions",
  coordinateLocks: "coordinateLocks",
  mapCoordinates: "mapCoordinates",
  cancellationRequests: "cancellationRequests",
  auditLogs: "auditLogs",
  fines: "fines",
  admins: "admins",
  memberCredentials: "memberCredentials"
});