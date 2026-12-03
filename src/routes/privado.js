'use strict';

const express = require('express');
const { verificarToken, exigirRol } = require('../middleware/auth');

module.exports = function rutasPrivadas({ db, jwtSecret }) {
  const router = express.Router();
  const autenticado = verificarToken(jwtSecret);

  // Cualquier usuario autenticado puede ver su propio perfil
  router.get('/perfil', autenticado, async (req, res, next) => {
    try {
      const [filas] = await db.execute(
        'SELECT id, nombre, correo, rol, creado_en FROM usuarios WHERE id = ?',
        [Number(req.usuario.sub)]
      );
      if (!filas.length) return res.status(404).json({ error: 'Usuario no encontrado' });
      return res.json({ usuario: filas[0] });
    } catch (err) {
      return next(err);
    }
  });

  // Solo el rol "admin" puede listar usuarios (autorización por rol)
  router.get('/admin/usuarios', autenticado, exigirRol('admin'), async (req, res, next) => {
    try {
      const [filas] = await db.execute(
        'SELECT id, nombre, correo, rol, creado_en FROM usuarios ORDER BY id',
        []
      );
      return res.json({ usuarios: filas });
    } catch (err) {
      return next(err);
    }
  });

  return router;
};
