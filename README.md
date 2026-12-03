# Proyecto JWT: autenticación y autorización segura

Aplicación web del curso **Seguridad en el desarrollo de software** (UNIMINUTO).
Permite registrarse, iniciar sesión y consultar recursos protegidos con **JSON Web Token (JWT)**.
Incluye control de acceso por rol (`usuario` y `admin`).

Autor: Miguel Alejandro Moreno Mancilla

## Estructura

```
proyecto-jwt-seguridad/
├── index.html               Interfaz: registro, inicio de sesión y recursos protegidos
├── database/
│   └── bd_seguridad.sql     Base de datos MySQL (tabla usuarios)
├── src/
│   ├── server.js            Arranque del servidor y conexión a MySQL
│   ├── app.js               Configuración de Express y cabeceras de seguridad
│   ├── validacion.js        Validación de entradas
│   ├── middleware/auth.js   Verificación del JWT y control por rol
│   └── routes/
│       ├── auth.js          POST /api/registro y POST /api/login
│       └── privado.js       GET /api/perfil y GET /api/admin/usuarios
├── test/app.test.js         Pruebas automáticas (12)
├── .github/
│   ├── workflows/ci.yml     Integración continua con GitHub Actions
│   └── dependabot.yml       Alertas de dependencias vulnerables
├── .env.example             Plantilla de variables de entorno (sin secretos)
└── .gitignore               Excluye .env y node_modules del repositorio
```

## Requisitos

- Node.js 20 o superior
- MySQL o MariaDB (por ejemplo, con XAMPP y phpMyAdmin)

## Instalación

1. Importe `database/bd_seguridad.sql` en phpMyAdmin.
2. Instale las dependencias exactas:
   ```bash
   npm ci
   ```
3. Cree el archivo `.env` a partir de la plantilla y complete los datos:
   ```bash
   cp .env.example .env
   ```
   Para generar `JWT_SECRET`:
   ```bash
   node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
   ```
4. Inicie el servidor y abra http://localhost:3000
   ```bash
   npm start
   ```
5. Para tener un administrador, regístrese y ejecute en phpMyAdmin:
   ```sql
   UPDATE usuarios SET rol = 'admin' WHERE correo = 'su_correo@ejemplo.com';
   ```

## Pruebas

```bash
npm test
```

Las pruebas usan una base de datos simulada, así que no necesitan MySQL.

## API

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| POST | `/api/registro` | Público | Crea un usuario con rol `usuario` |
| POST | `/api/login` | Público (máx. 5 intentos cada 15 min) | Devuelve un JWT válido por 15 minutos |
| GET | `/api/perfil` | Token válido | Datos del usuario autenticado |
| GET | `/api/admin/usuarios` | Token válido + rol `admin` | Lista de usuarios |

## Medidas de seguridad aplicadas

- **Secretos fuera del código:** la clave JWT y los datos de MySQL están en `.env`, que no se sube al repositorio.
- **Contraseñas con bcrypt** (costo 12). Nunca se guardan ni se devuelven en texto plano.
- **JWT con algoritmo fijo (HS256)**, emisor verificado y expiración corta. El payload solo lleva el id y el rol.
- **Autorización por rol en el servidor.** El rol nunca se toma de lo que envía el cliente.
- **Validación de entradas** y **consultas parametrizadas** contra la inyección SQL.
- **Mensajes de error genéricos**, para no revelar si un correo existe ni detalles internos.
- **Límite de intentos de inicio de sesión** contra la fuerza bruta.
- Solo se publica `index.html`: archivos como `.env` o el código fuente no son accesibles desde el navegador.
- **CI con GitHub Actions** (`npm ci`, `npm audit`, `npm test`) y **Dependabot** para las dependencias.
