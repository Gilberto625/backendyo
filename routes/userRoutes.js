// routes/userRoutes.js
const express = require("express");
const router = express.Router();
const {
  registerUser,
  verificarRegistro2FA,
  reenviarRegistro2FA,
  loginUser,
  verificarLogin2FA,
  googleLogin, // ✅ Importado
} = require("../controllers/userController");

router.post("/register", registerUser);
router.post("/register/2fa/verificar", verificarRegistro2FA);
router.post("/register/2fa/reenviar", reenviarRegistro2FA);

router.post("/login", loginUser);
router.post("/login/2fa/verificar", verificarLogin2FA);
router.post("/login/google", googleLogin); // ✅ Usado como handler
router.post("/auth/google", googleLogin);
module.exports = router;