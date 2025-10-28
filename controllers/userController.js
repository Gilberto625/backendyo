// controllers/userController.js
const Usuario = require("../models/Usuario");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { v4: uuidv4 } = require("uuid");
const nodemailer = require("nodemailer");
const admin = require("../config/firebase"); // Importamos Firebase Admin

// === NUEVO: store OTP temporal en memoria (en prod: Redis/DB) ===
const otpStore = new Map(); // tempToken -> { email, codigo, expira, intentos }

// === NUEVO: helpers 2FA ===
const genCodigo = () => String(Math.floor(100000 + Math.random() * 900000));
const maskEmail = (correo = "") => correo.replace(/(.{2}).+(@.+)/, "$1***$2");

// Lee SMTP desde variables de entorno (.env)
async function getTransporter() {
  const {
    EMAIL_HOST,
    EMAIL_PORT,
    EMAIL_SECURE,
    EMAIL_USER,
    EMAIL_PASS,
  } = process.env;

  const transporter = nodemailer.createTransport({
    host: EMAIL_HOST,
    port: Number(EMAIL_PORT || 465),
    secure: (EMAIL_SECURE === "true"),
    auth: { user: EMAIL_USER, pass: EMAIL_PASS },
  });

  return transporter;
}

async function enviarCodigoEmail({ to, codigo }) {
  const t = await getTransporter();
  await t.sendMail({
    from: `"Registro" <${process.env.EMAIL_USER}>`,
    to,
    subject: "Código de verificación",
    text: `Tu código es: ${codigo}. Expira en 5 minutos.`,
    html: `
      <div style="font-family:system-ui;padding:16px">
        <h2>Verificación de cuenta</h2>
        <p>Tu código:</p>
        <div style="font-size:22px;font-weight:700;letter-spacing:3px">${codigo}</div>
        <p style="color:#666">Válido por 5 minutos.</p>
      </div>
    `,
  });
}

// ====================
// Registrar un nuevo usuario (tu función original + 2FA)
// ====================
const registerUser = async (req, res) => {
  try {
    const {
      nombre,
      apellidopaterno,
      apellidomaterno,
      username,
      correo,
      contrasena,
      telefono,
      preguntasecreta,
      respuestasecreta,
    } = req.body;

    const existingUsername = await Usuario.findOne({ username });
    if (existingUsername) {
      return res.status(400).json({ error: "El nombre de usuario ya está en uso" });
    }

    const existingEmail = await Usuario.findOne({ email: correo });
    if (existingEmail) {
      return res.status(400).json({ error: "El correo electrónico ya está registrado" });
    }

    const existingTelefono = await Usuario.findOne({ telefono });
    if (existingTelefono) {
      return res.status(400).json({ error: "El número de teléfono ya está registrado" });
    }

    const hashedPassword = await bcrypt.hash(contrasena, 10);
    const hashedRespuesta = await bcrypt.hash(respuestasecreta, 10);

    const nuevoUsuario = new Usuario({
      nombre: nombre,
      ap: apellidopaterno,
      am: apellidomaterno,
      username: username,
      email: correo,
      password: hashedPassword,
      telefono: telefono,
      preguntaSecreta: preguntasecreta,
      respuestaSecreta: hashedRespuesta,
      verificado: false,
    });

    await nuevoUsuario.save();

    // === NUEVO: 2FA por correo ===
    const tempToken = uuidv4();
    const codigo = genCodigo();
    otpStore.set(tempToken, {
      email: correo,
      codigo,
      expira: Date.now() + 5 * 60 * 1000,
      intentos: 0,
    });

    await enviarCodigoEmail({ to: correo, codigo });

    return res.status(201).json({
      mensaje: "Usuario registrado con éxito",
      usuario: nuevoUsuario,
      requires2fa: true,
      canal: "email",
      destino: maskEmail(correo),
      tempToken,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Error al registrar usuario", detalle: error.message });
  }
};

// ====================
// NUEVO: Verificar código 2FA (para registro)
// ====================
const verificarRegistro2FA = async (req, res) => {
  try {
    const { tempToken, codigo } = req.body || {};
    const data = otpStore.get(tempToken);
    if (!data) {
      return res.status(400).json({ error: "Sesión 2FA inválida" });
    }

    if (Date.now() > data.expira) {
      otpStore.delete(tempToken);
      return res.status(400).json({ error: "Código expirado" });
    }

    if (String(codigo) !== String(data.codigo)) {
      data.intentos = (data.intentos || 0) + 1;
      if (data.intentos >= 5) {
        otpStore.delete(tempToken);
        return res.status(429).json({ error: "Demasiados intentos" });
      }
      return res.status(400).json({ error: "Código incorrecto" });
    }

    // Marcar usuario como verificado
    await Usuario.updateOne({ email: data.email }, { $set: { verificado: true } });

    otpStore.delete(tempToken);
    return res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error al verificar código" });
  }
};

// ====================
// NUEVO: Reenviar código 2FA (para registro)
// ====================
const reenviarRegistro2FA = async (req, res) => {
  try {
    const { tempToken } = req.body || {};
    const data = otpStore.get(tempToken);
    if (!data) {
      return res.status(400).json({ error: "Sesión 2FA inválida" });
    }

    const nuevo = genCodigo();
    otpStore.set(tempToken, {
      email: data.email,
      codigo: nuevo,
      expira: Date.now() + 5 * 60 * 1000,
      intentos: 0,
    });

    await enviarCodigoEmail({ to: data.email, codigo: nuevo });

    return res.json({
      ok: true,
      canal: "email",
      destino: maskEmail(data.email),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error al reenviar código" });
  }
};

// ====================
// NUEVO: Login con email y contraseña
// ====================
const loginUser = async (req, res) => {
  try {
    const { email, password } = req.body;

    const usuario = await Usuario.findOne({ email });
    if (!usuario) {
      return res.status(400).json({ error: "Credenciales inválidas" });
    }

    const isMatch = await bcrypt.compare(password, usuario.password);
    if (!isMatch) {
      return res.status(400).json({ error: "Credenciales inválidas" });
    }

    // Si el usuario está verificado, requiere 2FA
    if (usuario.verificado) {
      const tempToken = uuidv4();
      const codigo = genCodigo();
      otpStore.set(tempToken, {
        email: usuario.email,
        codigo,
        expira: Date.now() + 5 * 60 * 1000,
        intentos: 0,
      });

      await enviarCodigoEmail({ to: usuario.email, codigo });

      return res.json({
        requires2fa: true,
        tempToken,
        canal: "email",
        destino: maskEmail(usuario.email),
      });
    }

    // Si no está verificado, genera JWT directamente
    const token = jwt.sign(
      { id: usuario._id, email: usuario.email, rol: usuario.rol },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.json({ token, usuario });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Error al iniciar sesión" });
  }
};

// ====================
// NUEVO: Verificar código 2FA (para login)
// ====================
const verificarLogin2FA = async (req, res) => {
  try {
    const { tempToken, codigo } = req.body || {};
    const data = otpStore.get(tempToken);
    if (!data) {
      return res.status(400).json({ error: "Sesión 2FA inválida" });
    }

    if (Date.now() > data.expira) {
      otpStore.delete(tempToken);
      return res.status(400).json({ error: "Código expirado" });
    }

    if (String(codigo) !== String(data.codigo)) {
      data.intentos = (data.intentos || 0) + 1;
      if (data.intentos >= 5) {
        otpStore.delete(tempToken);
        return res.status(429).json({ error: "Demasiados intentos" });
      }
      return res.status(400).json({ error: "Código incorrecto" });
    }

    // Generar JWT
    const usuario = await Usuario.findOne({ email: data.email });
    const token = jwt.sign(
      { id: usuario._id, email: usuario.email, rol: usuario.rol },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    otpStore.delete(tempToken);
    res.json({ token, usuario });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error al verificar código" });
  }
};

// ====================
// NUEVO: Login con Google (Firebase ID Token)
// ====================
const googleLogin = async (req, res) => {
  try {
    console.log("=== INICIO LOGIN CON GOOGLE ==="); // 👈 Log inicial
    const { idToken } = req.body;
    console.log("ID Token recibido:", idToken); // 👈 Log del token

    const decodedToken = await admin.auth().verifyIdToken(idToken);
    console.log("Token decodificado:", decodedToken); // 👈 Log del token decodificado

    const { email, uid, name, picture } = decodedToken;

    let usuario = await Usuario.findOne({ email });
    if (!usuario) {
      console.log("Usuario no existe. Creando nuevo usuario..."); // 👈 Log de creación
      usuario = new Usuario({
        nombre: name.split(' ')[0] || 'Usuario',
        ap: name.split(' ')[1] || '',
        am: '',
        username: email.split('@')[0],
        email: email,
        password: '', 
        telefono: '',
        preguntaSecreta: '',
        respuestaSecreta: '',
        rol: 'usuario',
        verificado: true,
      });
      await usuario.save();
      console.log("Usuario creado:", usuario); // 👈 Log de usuario creado
    }

    const token = jwt.sign(
      { id: usuario._id, email: usuario.email, rol: usuario.rol },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    console.log("JWT generado:", token); // 👈 Log del JWT
    res.json({ token, usuario });

  } catch (error) {
    console.error("❌ Error en login con Google:", error); // 👈 Este log es clave
    res.status(401).json({ error: "Token de Google inválido" });
  }
};

// Exporta todas las funciones
module.exports = {
  registerUser,
  verificarRegistro2FA,
  reenviarRegistro2FA,
  loginUser,
  verificarLogin2FA,
  googleLogin,
};