'use strict';

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const { validarCredenciales, validarRegistro } = require('../validacion');
const { EMISOR } = require('../middleware/auth');

const COSTO_BCRYPT = 12;
// Hash de relleno: si el correo no existe se compara igual contra este hash,
// para que el tiempo de respuesta no revele qué correos están registrados.
const HASH_DE_RELLENO = bcrypt.hashSync('clave-de-relleno-no-valida', COSTO_BCRYPT);

module.exports = function rutasAuth({ db, jwtSecret, jwtExpira, limiteLogin }) {
  const router = express.Router();

  // Máximo de intentos de inicio de sesión por IP cada 15 minutos (fuerza bruta)
  const limitadorLogin = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: limiteLogin,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'Demasiados intentos. Espere unos minutos e intente de nuevo.' },
  });

  router.post('/registro', async (req, res, next) => {
    try {
      const { nombre, correo, clave, errores } = validarRegistro(req.body);
      if (errores.length) return res.status(400).json({ errores });

      // Consultas parametrizadas (?) para evitar inyección SQL
      const [existentes] = await db.execute('SELECT id FROM usuarios WHERE correo = ?', [correo]);
      if (existentes.length) {
        return res.status(409).json({ error: 'El correo ya está registrado' });
      }

      const claveHash = await bcrypt.hash(clave, COSTO_BCRYPT);
      // El rol nunca se toma del cliente: todo registro nuevo es "usuario"
      await db.execute(
        'INSERT INTO usuarios (nombre, correo, clave_hash, rol) VALUES (?, ?, ?, ?)',
        [nombre, correo, claveHash, 'usuario']
      );

      return res.status(201).json({ mensaje: 'Usuario registrado correctamente' });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/login', limitadorLogin, async (req, res, next) => {
    try {
      const { correo, clave, errores } = validarCredenciales(req.body);
      if (errores.length) return res.status(400).json({ errores });

      const [filas] = await db.execute(
        'SELECT id, nombre, clave_hash, rol FROM usuarios WHERE correo = ?',
        [correo]
      );
      const usuario = filas[0];
      const claveCorrecta = await bcrypt.compare(clave, usuario ? usuario.clave_hash : HASH_DE_RELLENO);

      if (!usuario || !claveCorrecta) {
        // Mismo mensaje en ambos casos para no revelar si el correo existe
        return res.status(401).json({ error: 'Correo o clave incorrectos' });
      }

      // El token solo lleva lo necesario: id (sub) y rol. Nada sensible,
      // porque el contenido de un JWT se puede leer (va en Base64, no cifrado).
      const token = jwt.sign({ rol: usuario.rol }, jwtSecret, {
        algorithm: 'HS256',
        expiresIn: jwtExpira,
        subject: String(usuario.id),
        issuer: EMISOR,
      });

      return res.json({ token, tipo: 'Bearer', expiraEn: jwtExpira, nombre: usuario.nombre });
    } catch (err) {
      return next(err);
    }
  });

  return router;
};
