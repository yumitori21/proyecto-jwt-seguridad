'use strict';

// Validación de entradas en el servidor. Nunca se confía en lo que envía el navegador.

const PATRON_CORREO = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/;
const PATRON_NOMBRE = /^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ' -]{2,80}$/;

function texto(valor) {
  return typeof valor === 'string' ? valor : '';
}

function validarCorreo(valor) {
  const correo = texto(valor).trim().toLowerCase();
  const valido = correo.length <= 254 && PATRON_CORREO.test(correo);
  return { correo, valido };
}

/** Valida los datos del formulario de inicio de sesión. */
function validarCredenciales(cuerpo = {}) {
  const errores = [];
  const { correo, valido } = validarCorreo(cuerpo.correo);
  const clave = texto(cuerpo.clave);

  if (!valido) errores.push('El correo no tiene un formato válido');
  // bcrypt solo procesa los primeros 72 bytes de la clave
  if (clave.length < 8 || Buffer.byteLength(clave) > 72) {
    errores.push('La clave debe tener entre 8 y 72 caracteres');
  }

  return { correo, clave, errores };
}

/** Valida los datos del formulario de registro (más estricto con la clave). */
function validarRegistro(cuerpo = {}) {
  const { correo, clave, errores } = validarCredenciales(cuerpo);
  const nombre = texto(cuerpo.nombre).trim().replace(/\s+/g, ' ');

  if (!PATRON_NOMBRE.test(nombre)) {
    errores.push('El nombre debe tener entre 2 y 80 letras');
  }
  if (clave.length >= 8 && !(/[A-Za-z]/.test(clave) && /\d/.test(clave))) {
    errores.push('La clave debe combinar letras y números');
  }

  return { nombre, correo, clave, errores };
}

module.exports = { validarCredenciales, validarRegistro };
