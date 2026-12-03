'use strict';

const path = require('path');
const express = require('express');
const rutasAuth = require('./routes/auth');
const rutasPrivadas = require('./routes/privado');

const LONGITUD_MINIMA_SECRETO = 32;

/**
 * Crea la aplicación Express.
 * Recibe la base de datos y la configuración por parámetro para poder
 * probarla sin depender de un servidor MySQL real.
 */
function crearApp({ db, jwtSecret, jwtExpira = '15m', limiteLogin = 5 }) {
  if (!jwtSecret || jwtSecret.length < LONGITUD_MINIMA_SECRETO) {
    throw new Error(
      `JWT_SECRET no está definido o tiene menos de ${LONGITUD_MINIMA_SECRETO} caracteres. ` +
        'Revise el archivo .env (puede partir de .env.example).'
    );
  }

  const config = { db, jwtSecret, jwtExpira, limiteLogin };
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '10kb' }));

  // Cabeceras de seguridad básicas
  app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    next();
  });

  // Solo se sirve index.html. No se publica la carpeta del proyecto completa,
  // porque expondría archivos como .env o package.json.
  app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'index.html'));
  });

  app.use('/api', rutasAuth(config));
  app.use('/api', rutasPrivadas(config));

  app.use((req, res) => {
    res.status(404).json({ error: 'Recurso no encontrado' });
  });

  // Manejo centralizado de errores: no se devuelven detalles internos al cliente
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'El cuerpo de la petición no es un JSON válido' });
    }
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'La petición es demasiado grande' });
    }
    console.error(err);
    return res.status(500).json({ error: 'Error interno del servidor' });
  });

  return app;
}

module.exports = { crearApp };
