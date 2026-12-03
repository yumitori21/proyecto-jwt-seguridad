'use strict';

const jwt = require('jsonwebtoken');

const EMISOR = 'proyecto-jwt-uniminuto';
const ALGORITMOS_PERMITIDOS = ['HS256'];

/**
 * Autenticación: exige un token válido en la cabecera
 * Authorization: Bearer <token>
 */
function verificarToken(jwtSecret) {
  return (req, res, next) => {
    const [tipo, token] = (req.get('Authorization') || '').split(' ');

    if (tipo !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'Debe iniciar sesión (token requerido)' });
    }

    try {
      // Se declara el algoritmo permitido para que no se acepten tokens
      // firmados con otro algoritmo ni tokens sin firma ("none").
      req.usuario = jwt.verify(token, jwtSecret, {
        algorithms: ALGORITMOS_PERMITIDOS,
        issuer: EMISOR,
      });
      return next();
    } catch {
      return res.status(401).json({ error: 'Token inválido o expirado' });
    }
  };
}

/** Autorización: deja pasar solo a los roles indicados. */
function exigirRol(...roles) {
  return (req, res, next) => {
    if (!req.usuario || !roles.includes(req.usuario.rol)) {
      return res.status(403).json({ error: 'No tiene permisos para este recurso' });
    }
    return next();
  };
}

module.exports = { verificarToken, exigirRol, EMISOR, ALGORITMOS_PERMITIDOS };
