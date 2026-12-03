'use strict';

require('dotenv').config({ quiet: true });
const mysql = require('mysql2/promise');
const { crearApp } = require('./app');

// Todas las credenciales vienen de variables de entorno (.env), nunca del código
const pool = mysql.createPool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT) || 3306,
  user: process.env.DB_USUARIO,
  password: process.env.DB_CLAVE,
  database: process.env.DB_NOMBRE || 'bd_seguridad',
  waitForConnections: true,
  connectionLimit: 10,
});

const app = crearApp({
  db: pool,
  jwtSecret: process.env.JWT_SECRET,
  jwtExpira: process.env.JWT_EXPIRA || '15m',
});

const puerto = Number(process.env.PUERTO) || 3000;

// En desarrollo el servidor solo escucha en el propio equipo
app.listen(puerto, '127.0.0.1', () => {
  console.log(`Servidor listo en http://localhost:${puerto}`);
});
