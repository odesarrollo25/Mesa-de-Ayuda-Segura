# 🛡️ Mesa de Ayuda Interna (Internal Help Desk)

Aplicación web para la gestión de tickets internos de soporte TI, construida en **React** bajo principios de **Seguridad por Diseño (Security by Design)** y lista para integrarse con servicios administrados en **AWS** (Amplify, Cognito y DynamoDB).

## ✨ Características principales

- **Autenticación y gestión de sesiones:** Registro con política de contraseñas seguras, hash criptográfico (SHA-256 mediante Web Crypto API), bloqueo temporal ante intentos fallidos (protección contra fuerza bruta) y cierre automático por inactividad.
- **Control de Acceso Basado en Roles (RBAC):**
  - **Usuario estándar:** Crea solicitudes con prioridad y categoría, consulta únicamente sus propios tickets y agrega comentarios de seguimiento.
  - **Administrador TI:** Acceso global a todos los tickets, gestión de estados y prioridades, publicación de **notas internas** (ocultas para el solicitante) y visualización de registros de auditoría.
- **Aislamiento de datos (Prevención IDOR):** Validación estricta de propiedad (`ownerId`) antes de permitir lectura o escritura sobre cada recurso.
- **Sanitización de entradas (Mitigación XSS):** Limpieza de caracteres peligrosos en formularios y comentarios antes de su persistencia.
- **Bitácora de Auditoría:** Registro en tiempo real de eventos de seguridad y operación (inicios de sesión, fallos de autenticación, creación/modificación de tickets y accesos denegados).

## 🏗️ Arquitectura propuesta en AWS

| Capa | Implementación actual (Demo) | Equivalente en Producción (AWS) |
| :--- | :--- | :--- |
| **Frontend / Hosting** | React + Tailwind CSS | AWS Amplify Hosting (CI/CD con Git) |
| **Identidad y Acceso** | Auth local + SHA-256 + Session Timeout | Amazon Cognito (User Pools, MFA, JWT) |
| **API y Lógica** | Capa de validación en cliente | AWS AppSync (GraphQL) / API Gateway + Lambda |
| **Base de Datos** | `localStorage` aislado | Amazon DynamoDB con reglas `@auth` por propietario y grupo |
| **Auditoría** | Log en memoria/almacenamiento local | Amazon CloudWatch Logs / AWS CloudTrail |

## 🚀 Ejecución local

1. Clona este repositorio:
   ```bash
   git clone [https://github.com/tu-usuario/mesa-ayuda-interna.git](https://github.com/tu-usuario/mesa-ayuda-interna.git)
   cd mesa-ayuda-interna
