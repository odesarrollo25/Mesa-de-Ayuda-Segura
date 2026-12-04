# 🛡️ Mesa de Ayuda Interna (Internal Help Desk)

Aplicación web para la gestión de tickets internos de soporte TI, construida en **React + Vite + Tailwind CSS** bajo principios de **Seguridad por Diseño (Security by Design)** y preparada para despliegue en **AWS** (Amplify, Cognito y DynamoDB).

🔗 **Repositorio:** [github.com/odesarrollo25/Mesa-de-Ayuda-Segura](https://github.com/odesarrollo25/mesa-ayuda-interna)

---

## ✨ Características principales

- **Autenticación y gestión de sesiones:** Registro con validación de política de contraseñas seguras (5 criterios), hash criptográfico mediante Web Crypto API (`SHA-256`), bloqueo temporal ante intentos fallidos (protección contra fuerza bruta) y cierre automático de sesión por inactividad (15 minutos).
- **Control de Acceso Basado en Roles (RBAC):**
  - **Usuario estándar:** Crea solicitudes con prioridad y categoría, consulta únicamente sus propios tickets y agrega comentarios de seguimiento.
  - **Administrador TI:** Acceso global a todos los tickets, gestión de estados (`Abierto`, `En Progreso`, `Resuelto`, `Cerrado`) y prioridades, publicación de **notas internas** (ocultas para el solicitante) y visualización de registros de auditoría.
- **Aislamiento de datos (Prevención IDOR):** Validación estricta de propiedad (`ownerId`) antes de permitir lectura o escritura sobre cada ticket.
- **Sanitización de entradas (Mitigación XSS):** Limpieza de caracteres peligrosos en títulos, descripciones y comentarios antes de su persistencia.
- **Bitácora de Auditoría en tiempo real:** Registro de eventos críticos de seguridad y operación (inicios de sesión, fallos de autenticación, creación/modificación de tickets y accesos denegados).

---

## 🏗️ Arquitectura de la Aplicación

La aplicación está diseñada bajo una arquitectura desacoplada orientada a la nube, permitiendo ejecutar una simulación funcional completa en el navegador (entorno local) y migrar directamente a servicios administrados en AWS:

| Capa | Implementación Local (Actual) | Equivalente en Producción (AWS) |
| :--- | :--- | :--- |
| **Frontend & Build** | React 18 + Vite 6 + Tailwind CSS v4 | AWS Amplify Hosting (CI/CD conectado a GitHub) |
| **Identidad y Acceso** | Autenticación local + SHA-256 + Session Timeout | Amazon Cognito (User Pools, MFA, tokens JWT) |
| **Autorización y API** | Capa de validación RBAC y Anti-IDOR en cliente | AWS AppSync (GraphQL) / API Gateway + AWS Lambda |
| **Persistencia de Datos** | `localStorage` aislado por entidad | Amazon DynamoDB con directivas `@auth` por propietario y grupo |
| **Auditoría y Monitoreo** | Bitácora de eventos en tiempo real en UI | Amazon CloudWatch Logs & AWS CloudTrail |

---

## 📂 Estructura del Proyecto

```text
mesa-ayuda-interna/
├── index.html              # Punto de entrada HTML principal
├── package.json            # Dependencias y scripts del proyecto (React, Vite, Lucide, Tailwind)
├── vite.config.js          # Configuración de Vite y plugin de Tailwind CSS
├── README.md               # Documentación del proyecto
└── src/
    ├── App.jsx             # Lógica principal, controles de seguridad, RBAC y vistas
    ├── index.css           # Importación de estilos de Tailwind CSS
    └── main.jsx            # Montaje de la aplicación React en el DOM
