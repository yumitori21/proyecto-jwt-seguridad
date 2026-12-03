'use strict';

// Pruebas automáticas de autenticación, autorización y validación de entradas.
// Usan una base de datos simulada en memoria, así que no necesitan MySQL.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { crearApp } = require('../src/app');
const { EMISOR } = require('../src/middleware/auth');

const SECRETO = 'clave-solo-para-pruebas-0123456789abcdef';

/** Base de datos falsa que entiende las consultas que usa la aplicación. */
function crearBdFalsa() {
  const usuarios = [];
  return {
    usuarios,
    async execute(sql, params) {
      if (sql.startsWith('SELECT id FROM usuarios WHERE correo')) {
        return [usuarios.filter((u) => u.correo === params[0]).map(({ id }) => ({ id }))];
      }
      if (sql.startsWith('INSERT INTO usuarios')) {
        const [nombre, correo, clave_hash, rol] = params;
        usuarios.push({ id: usuarios.length + 1, nombre, correo, clave_hash, rol, creado_en: new Date() });
        return [{ insertId: usuarios.length }];
      }
      if (sql.startsWith('SELECT id, nombre, clave_hash, rol FROM usuarios WHERE correo')) {
        return [usuarios.filter((u) => u.correo === params[0])];
      }
      if (sql.startsWith('SELECT id, nombre, correo, rol, creado_en FROM usuarios WHERE id')) {
        return [usuarios.filter((u) => u.id === params[0]).map(sinHash)];
      }
      if (sql.startsWith('SELECT id, nombre, correo, rol, creado_en FROM usuarios ORDER BY')) {
        return [usuarios.map(sinHash)];
      }
      throw new Error('Consulta no simulada: ' + sql);
    },
  };
}

function sinHash({ clave_hash, ...resto }) {
  return resto;
}

let servidor;
let base;
let bd;

before(async () => {
  bd = crearBdFalsa();
  const app = crearApp({ db: bd, jwtSecret: SECRETO, jwtExpira: '15m', limiteLogin: 20 });
  await new Promise((resolve) => {
    servidor = app.listen(0, '127.0.0.1', resolve);
  });
  base = `http://127.0.0.1:${servidor.address().port}`;
});

after(() => servidor.close());

async function peticion(ruta, { metodo = 'GET', cuerpo, token } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(base + ruta, {
    method: metodo,
    headers,
    body: cuerpo === undefined ? undefined : JSON.stringify(cuerpo),
  });
  return { estado: r.status, datos: await r.json().catch(() => null), headers: r.headers };
}

async function login(correo, clave) {
  return peticion('/api/login', { metodo: 'POST', cuerpo: { correo, clave } });
}

test('la aplicación no arranca sin una clave JWT segura', () => {
  assert.throws(() => crearApp({ db: bd, jwtSecret: '' }), /JWT_SECRET/);
  assert.throws(() => crearApp({ db: bd, jwtSecret: 'corta' }), /JWT_SECRET/);
});

test('registro válido crea el usuario con la clave cifrada y rol "usuario"', async () => {
  const r = await peticion('/api/registro', {
    metodo: 'POST',
    cuerpo: { nombre: 'Ana Pérez', correo: 'Ana@Correo.com', clave: 'Segura2026', rol: 'admin' },
  });
  assert.equal(r.estado, 201);
  const guardado = bd.usuarios.find((u) => u.correo === 'ana@correo.com');
  assert.ok(guardado, 'el correo se guarda normalizado en minúsculas');
  assert.equal(guardado.rol, 'usuario', 'el rol enviado por el cliente se ignora');
  assert.notEqual(guardado.clave_hash, 'Segura2026');
  assert.match(guardado.clave_hash, /^\$2[aby]\$12\$/);
});

test('registro rechaza entradas inválidas y correos repetidos', async () => {
  const invalido = await peticion('/api/registro', {
    metodo: 'POST',
    cuerpo: { nombre: '<script>', correo: "x' OR '1'='1", clave: 'corta' },
  });
  assert.equal(invalido.estado, 400);
  assert.equal(invalido.datos.errores.length, 3);

  const repetido = await peticion('/api/registro', {
    metodo: 'POST',
    cuerpo: { nombre: 'Ana Pérez', correo: 'ana@correo.com', clave: 'OtraClave99' },
  });
  assert.equal(repetido.estado, 409);
});

test('login correcto entrega un JWT HS256 con expiración y sin datos sensibles', async () => {
  const r = await login('ana@correo.com', 'Segura2026');
  assert.equal(r.estado, 200);
  const decodificado = jwt.decode(r.datos.token, { complete: true });
  assert.equal(decodificado.header.alg, 'HS256');
  assert.equal(decodificado.payload.rol, 'usuario');
  assert.equal(decodificado.payload.iss, EMISOR);
  assert.ok(decodificado.payload.exp - decodificado.payload.iat <= 15 * 60);
  assert.equal(decodificado.payload.clave_hash, undefined);
  assert.equal(decodificado.payload.correo, undefined);
});

test('login con clave incorrecta o correo inexistente responde igual (401)', async () => {
  const claveMala = await login('ana@correo.com', 'Incorrecta1');
  const noExiste = await login('nadie@correo.com', 'Incorrecta1');
  assert.equal(claveMala.estado, 401);
  assert.equal(noExiste.estado, 401);
  assert.deepEqual(claveMala.datos, noExiste.datos);
});

test('las rutas protegidas exigen token', async () => {
  const r = await peticion('/api/perfil');
  assert.equal(r.estado, 401);
});

test('con token válido se ve el perfil propio sin el hash de la clave', async () => {
  const { datos } = await login('ana@correo.com', 'Segura2026');
  const r = await peticion('/api/perfil', { token: datos.token });
  assert.equal(r.estado, 200);
  assert.equal(r.datos.usuario.correo, 'ana@correo.com');
  assert.equal(r.datos.usuario.clave_hash, undefined);
});

test('se rechazan tokens sin firma (alg "none"), alterados, de otro emisor o vencidos', async () => {
  const sinFirma = jwt.sign({ rol: 'admin' }, null, { algorithm: 'none', subject: '1', issuer: EMISOR });
  const otraClave = jwt.sign({ rol: 'admin' }, 'otra-clave-distinta-0123456789abcdef', { subject: '1', issuer: EMISOR });
  const otroEmisor = jwt.sign({ rol: 'admin' }, SECRETO, { subject: '1', issuer: 'atacante' });
  const vencido = jwt.sign({ rol: 'usuario', exp: Math.floor(Date.now() / 1000) - 60 }, SECRETO, { subject: '1', issuer: EMISOR });

  for (const token of [sinFirma, otraClave, otroEmisor, vencido]) {
    const r = await peticion('/api/perfil', { token });
    assert.equal(r.estado, 401);
  }
});

test('autorización por rol: un usuario normal no entra a /admin, un admin sí', async () => {
  const usuario = await login('ana@correo.com', 'Segura2026');
  const denegado = await peticion('/api/admin/usuarios', { token: usuario.datos.token });
  assert.equal(denegado.estado, 403);

  await peticion('/api/registro', {
    metodo: 'POST',
    cuerpo: { nombre: 'Admin Curso', correo: 'admin@correo.com', clave: 'AdminSeguro2026' },
  });
  // Equivale a: UPDATE usuarios SET rol = 'admin' WHERE correo = 'admin@correo.com';
  bd.usuarios.find((u) => u.correo === 'admin@correo.com').rol = 'admin';

  const admin = await login('admin@correo.com', 'AdminSeguro2026');
  const permitido = await peticion('/api/admin/usuarios', { token: admin.datos.token });
  assert.equal(permitido.estado, 200);
  assert.equal(permitido.datos.usuarios.length, 2);
  assert.ok(permitido.datos.usuarios.every((u) => u.clave_hash === undefined));
});

test('solo se publica index.html: archivos como .env o package.json no son accesibles', async () => {
  const inicio = await fetch(base + '/');
  assert.equal(inicio.status, 200);
  assert.match(await inicio.text(), /Acceso seguro con JSON Web Token/);
  assert.equal(inicio.headers.get('x-powered-by'), null);
  assert.equal(inicio.headers.get('x-content-type-options'), 'nosniff');

  for (const ruta of ['/.env', '/package.json', '/src/app.js']) {
    const r = await fetch(base + ruta);
    assert.equal(r.status, 404, ruta);
  }
});

test('un JSON mal formado responde 400 sin exponer detalles internos', async () => {
  const r = await fetch(base + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"correo": ',
  });
  assert.equal(r.status, 400);
  const datos = await r.json();
  assert.equal(Object.keys(datos).join(), 'error');
});

test('el inicio de sesión se bloquea tras demasiados intentos (fuerza bruta)', async () => {
  const app = crearApp({ db: crearBdFalsa(), jwtSecret: SECRETO, limiteLogin: 3 });
  const srv = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const url = `http://127.0.0.1:${srv.address().port}/api/login`;
  const estados = [];
  for (let i = 0; i < 4; i += 1) {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ correo: 'x@correo.com', clave: 'Intento123' }),
    });
    estados.push(r.status);
  }
  srv.close();
  assert.deepEqual(estados, [401, 401, 401, 429]);
});
