// server.js
const express = require("express");
const cors = require("cors");
const conectarDB = require("./config/db");
require("dotenv").config();

// Inicializar Firebase Admin (para login con Google)
const admin = require("./config/firebase");
console.log("✅ Firebase Admin inicializado. Proyecto:", admin.app().options.projectId);

// Importar las rutas
const userRoutes = require("./routes/userRoutes");

const app = express();
const port = process.env.PORT || 4000;

// Configurar origen permitido desde .env
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "http://localhost:3000";

// Middleware para parsear JSON y habilitar CORS
app.use(express.json());
app.use(
  cors({
    origin: FRONTEND_ORIGIN,
    credentials: true,
  })
);

// Conectar a la base de datos
conectarDB();

// Ruta de salud/diagnóstico
app.get("/", (_req, res) => {
  res.send("API OK - Backend de autenticación con 2FA y Google");
});
// nuevo sss
app.use((req, _res, next) => {
  console.log(`${req.method} ${req.path}`);
  next();
});
// Rutas API
app.use("/api/usuarios", userRoutes);

// Manejo de rutas no encontradas
app.use((req, res) => {
  res.status(404).json({ error: "Ruta no encontrada" });
});

// Iniciar servidor
app.listen(port, () => {
  console.log(`🚀 Servidor corriendo en http://localhost:${port}`);
});