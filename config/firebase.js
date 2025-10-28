// config/firebase.js
const admin = require("firebase-admin");
const serviceAccount = require("./auth-backend-tu-nombre-firebase-adminsdk-fbsvc-915b8d53ce.json");

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
  projectId: serviceAccount.project_id,
});

module.exports = admin;