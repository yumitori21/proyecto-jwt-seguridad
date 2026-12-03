-- Base de datos del proyecto (semana 6): usuarios con clave cifrada y rol
-- Se puede importar en phpMyAdmin (pestaña Importar) o ejecutar en la consola de MySQL.

CREATE DATABASE IF NOT EXISTS bd_seguridad
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE bd_seguridad;

CREATE TABLE IF NOT EXISTS usuarios (
  id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
  nombre     VARCHAR(80)  NOT NULL,
  correo     VARCHAR(254) NOT NULL,
  clave_hash CHAR(60)     NOT NULL COMMENT 'Hash bcrypt; la clave nunca se guarda en texto plano',
  rol        ENUM('usuario', 'admin') NOT NULL DEFAULT 'usuario',
  creado_en  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_usuarios_correo (correo)
) ENGINE = InnoDB;

-- Para tener un administrador: regístrese desde index.html y luego ejecute
-- (cambiando el correo por el suyo):
-- UPDATE usuarios SET rol = 'admin' WHERE correo = 'su_correo@ejemplo.com';

-- Opcional (mínimo privilegio): un usuario de MySQL solo para la aplicación,
-- con permisos de lectura y escritura sobre la tabla y nada más.
-- Defina la clave al ejecutarlo y guárdela solo en su archivo .env.
-- CREATE USER 'app_jwt'@'localhost' IDENTIFIED BY '<clave_segura>';
-- GRANT SELECT, INSERT, UPDATE ON bd_seguridad.usuarios TO 'app_jwt'@'localhost';
