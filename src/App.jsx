import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Lock,
  Unlock,
  User,
  Users,
  Plus,
  Search,
  Filter,
  Clock,
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  MessageSquare,
  Send,
  LogOut,
  FileText,
  Activity,
  RotateCcw,
  Eye,
  EyeOff,
  Server,
  KeyRound,
  ChevronRight,
  X,
  Check,
  Info,
  Terminal,
  Layers
} from 'lucide-react';

// ============================================================================
// ARQUITECTURA DE SEGURIDAD Y UTILIDADES CRIPTOGRÁFICAS / SANITIZACIÓN
// ============================================================================

/**
 * Sanitiza cadenas de entrada para prevenir ataques XSS (Cross-Site Scripting)
 * y eliminar caracteres de control peligrosos antes de almacenar o procesar.
 */
const sanitizeInput = (input) => {
  if (typeof input !== 'string') return '';
  return input
    .replace(/[<>]/g, (tag) => (tag === '<' ? '&lt;' : '&gt;'))
    .replace(/javascript:/gi, '')
    .replace(/on\w+=/gi, '')
    .trim();
};

/**
 * Decodifica entidades seguras para visualización controlada en React
 * (React ya escapa el DOM por defecto, pero mantenemos almacenamiento limpio).
 */
const safeDisplay = (str) => {
  if (typeof str !== 'string') return '';
  return str.replace(/&lt;/g, '<').replace(/&gt;/g, '>');
};

/**
 * Simulación de hash SHA-256 mediante Web Crypto API o fallback determinístico
 * para nunca almacenar contraseñas en texto plano en el estado o almacenamiento.
 */
async function hashPassword(password, salt = 'AWS_HELPDESK_SALT_2026') {
  const text = `${salt}:${password}`;
  if (window.crypto && window.crypto.subtle) {
    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  // Fallback determinístico si no hay contexto seguro
  let hash = 0;
  for (let i = 0; i < text.length; i++) {
    const char = text.charCodeAt(i);
    hash = (hash << 5) - hash + char;
    hash |= 0;
  }
  return `fallback_sha256_${Math.abs(hash).toString(16)}`;
}

/**
 * Valida la política de contraseñas empresariales:
 * Mínimo 8 caracteres, al menos 1 mayúscula, 1 minúscula, 1 número y 1 símbolo.
 */
const evaluatePasswordPolicy = (password) => {
  const checks = {
    length: password.length >= 8,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[^A-Za-z0-9]/.test(password),
  };
  const score = Object.values(checks).filter(Boolean).length;
  return {
    checks,
    score,
    isValid: score === 5,
  };
};

// ============================================================================
// CONSTANTES DE DOMINIO Y CONFIGURACIÓN
// ============================================================================

const STORAGE_KEYS = {
  USERS: 'sec_helpdesk_users_v1',
  TICKETS: 'sec_helpdesk_tickets_v1',
  AUDIT: 'sec_helpdesk_audit_v1',
  SESSION: 'sec_helpdesk_session_v1',
  LOCKOUT: 'sec_helpdesk_lockout_v1',
};

const SESSION_TIMEOUT_SECONDS = 900; // 15 minutos de inactividad
const MAX_LOGIN_ATTEMPTS = 4;
const LOCKOUT_DURATION_MS = 30000; // 30 segundos de bloqueo por fuerza bruta

const CATEGORIES = [
  'Infraestructura / Red',
  'Accesos y Cuentas',
  'Seguridad / Incidentes',
  'Hardware / Equipos',
  'Software / Aplicaciones',
];

const PRIORITIES = ['Baja', 'Media', 'Alta', 'Crítica'];
const STATUSES = ['Abierto', 'En Progreso', 'En Espera', 'Resuelto', 'Cerrado'];

// Datos iniciales semilla (Hashes precalculados para 'Admin123!' y 'User123!')
const INITIAL_USERS = [
  {
    id: 'usr-admin-01',
    name: 'Carlos Mendoza (Admin TI)',
    email: 'admin@empresa.com',
    role: 'ADMIN',
    department: 'Seguridad e Infraestructura',
    passwordHash: 'PRECOMPUTED_ADMIN', // Se inicializa dinámicamente al arrancar
  },
  {
    id: 'usr-emp-01',
    name: 'Laura Gómez',
    email: 'laura.gomez@empresa.com',
    role: 'USER',
    department: 'Operaciones',
    passwordHash: 'PRECOMPUTED_USER',
  },
  {
    id: 'usr-emp-02',
    name: 'Andrés Salazar',
    email: 'andres.salazar@empresa.com',
    role: 'USER',
    department: 'Finanzas',
    passwordHash: 'PRECOMPUTED_USER',
  },
];

const INITIAL_TICKETS = [
  {
    id: 'TCK-1001',
    title: 'Bloqueo de cuenta tras rotación de credenciales VPN',
    category: 'Accesos y Cuentas',
    priority: 'Alta',
    status: 'En Progreso',
    description:
      'Al intentar conectar al cliente VPN corporativo con la nueva contraseña configurada esta mañana, el portal arroja error de autenticación MFA.',
    ownerId: 'usr-emp-01',
    ownerName: 'Laura Gómez',
    ownerDepartment: 'Operaciones',
    createdAt: new Date(Date.now() - 1000 * 60 * 145).toISOString(),
    updatedAt: new Date(Date.now() - 1000 * 60 * 40).toISOString(),
    comments: [
      {
        id: 'cmt-1',
        authorId: 'usr-admin-01',
        authorName: 'Carlos Mendoza (Admin TI)',
        authorRole: 'ADMIN',
        text: 'Hemos verificado el directorio activo. El token MFA anterior quedó vinculado a tu dispositivo previo. Estamos reiniciando el enlace.',
        isInternal: false,
        createdAt: new Date(Date.now() - 1000 * 60 * 50).toISOString(),
      },
      {
        id: 'cmt-2',
        authorId: 'usr-admin-01',
        authorName: 'Carlos Mendoza (Admin TI)',
        authorRole: 'ADMIN',
        text: '[NOTA INTERNA] Validar en logs de CloudTrail / IAM que no existan intentos anómalos desde IPs externas antes de reactivar.',
        isInternal: true,
        createdAt: new Date(Date.now() - 1000 * 60 * 40).toISOString(),
      },
    ],
  },
  {
    id: 'TCK-1002',
    title: 'Posible correo de phishing suplantando dominio de facturación',
    category: 'Seguridad / Incidentes',
    priority: 'Crítica',
    status: 'Abierto',
    description:
      'Recibí un correo con un archivo adjunto .zip solicitando aprobación urgente de una transferencia bancaria. No abrí el archivo ni hice clic en los enlaces.',
    ownerId: 'usr-emp-02',
    ownerName: 'Andrés Salazar',
    ownerDepartment: 'Finanzas',
    createdAt: new Date(Date.now() - 1000 * 60 * 55).toISOString(),
    updatedAt: new Date(Date.now() - 1000 * 60 * 55).toISOString(),
    comments: [],
  },
  {
    id: 'TCK-1003',
    title: 'Solicitud de licencia para herramienta de análisis BI',
    category: 'Software / Aplicaciones',
    priority: 'Media',
    status: 'Resuelto',
    description:
      'Requiero activación del módulo de reportes avanzados para el cierre trimestral del área de Operaciones.',
    ownerId: 'usr-emp-01',
    ownerName: 'Laura Gómez',
    ownerDepartment: 'Operaciones',
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 26).toISOString(),
    updatedAt: new Date(Date.now() - 1000 * 60 * 60 * 5).toISOString(),
    comments: [
      {
        id: 'cmt-3',
        authorId: 'usr-admin-01',
        authorName: 'Carlos Mendoza (Admin TI)',
        authorRole: 'ADMIN',
        text: 'Licencia asignada mediante grupo de permisos SSO. Cierra e inicia sesión nuevamente para reflejar los cambios.',
        isInternal: false,
        createdAt: new Date(Date.now() - 1000 * 60 * 60 * 5).toISOString(),
      },
    ],
  },
];

const INITIAL_AUDIT_LOGS = [
  {
    id: 'aud-001',
    timestamp: new Date(Date.now() - 1000 * 60 * 180).toISOString(),
    actorEmail: 'sistema@aws-helpdesk.local',
    actorRole: 'SYSTEM',
    action: 'INIT_SECURITY_CONTROLS',
    severity: 'INFO',
    details: 'Políticas RBAC, aislamiento anti-IDOR y sanitización XSS inicializadas correctamente.',
  },
  {
    id: 'aud-002',
    timestamp: new Date(Date.now() - 1000 * 60 * 60).toISOString(),
    actorEmail: 'andres.salazar@empresa.com',
    actorRole: 'USER',
    action: 'TICKET_CREATED',
    severity: 'WARN',
    details: 'Ticket TCK-1002 creado con prioridad Crítica (Seguridad / Incidentes).',
  },
];

// ============================================================================
// COMPONENTES VISUALES AUXILIARES (BADGES Y FORMATO)
// ============================================================================

const PriorityBadge = ({ priority }) => {
  const styles = {
    Baja: 'bg-slate-800 text-slate-300 border-slate-700',
    Media: 'bg-sky-950/80 text-sky-300 border-sky-800/80',
    Alta: 'bg-amber-950/80 text-amber-300 border-amber-700/80',
    Crítica: 'bg-rose-950/90 text-rose-300 border-rose-700 animate-pulse',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        styles[priority] || styles.Media
      }`}
    >
      <span
        className={`w-1.5 h-1.5 rounded-full ${
          priority === 'Crítica'
            ? 'bg-rose-400'
            : priority === 'Alta'
            ? 'bg-amber-400'
            : priority === 'Media'
            ? 'bg-sky-400'
            : 'bg-slate-400'
        }`}
      />
      {priority}
    </span>
  );
};

const StatusBadge = ({ status }) => {
  const styles = {
    Abierto: 'bg-emerald-950/80 text-emerald-300 border-emerald-800',
    'En Progreso': 'bg-indigo-950/80 text-indigo-300 border-indigo-800',
    'En Espera': 'bg-amber-950/70 text-amber-300 border-amber-800',
    Resuelto: 'bg-teal-950/80 text-teal-300 border-teal-800',
    Cerrado: 'bg-slate-800/90 text-slate-400 border-slate-700',
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs font-semibold border ${
        styles[status] || styles.Abierto
      }`}
    >
      {status}
    </span>
  );
};

const formatDateTime = (isoString) => {
  try {
    const date = new Date(isoString);
    return new Intl.DateTimeFormat('es-CO', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  } catch {
    return isoString;
  }
};

// ============================================================================
// COMPONENTE PRINCIPAL DE LA APLICACIÓN
// ============================================================================

export default function App() {
  // Estados principales persistidos
  const [users, setUsers] = useState([]);
  const [tickets, setTickets] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [currentUser, setCurrentUser] = useState(null);
  const [isInitialized, setIsInitialized] = useState(false);

  // Estados de control de sesión y fuerza bruta
  const [sessionTimeLeft, setSessionTimeLeft] = useState(SESSION_TIMEOUT_SECONDS);
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [lockoutUntil, setLockoutUntil] = useState(null);
  const [lockoutRemaining, setLockoutRemaining] = useState(0);

  // Estados de navegación y UI
  const [authMode, setAuthMode] = useState('login'); // 'login' | 'register'
  const [activeTab, setActiveTab] = useState('tickets'); // 'tickets' | 'audit' | 'architecture'
  const [selectedTicketId, setSelectedTicketId] = useState(null);
  const [isNewTicketModalOpen, setIsNewTicketModalOpen] = useState(false);
  const [notification, setNotification] = useState(null);

  // Filtros de búsqueda
  const [searchQuery, setSearchQuery] = useState('');
  const [filterStatus, setFilterStatus] = useState('TODOS');
  const [filterPriority, setFilterPriority] = useState('TODAS');
  const [filterCategory, setFilterCategory] = useState('TODAS');

  // Formulario de autenticación
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authName, setAuthName] = useState('');
  const [authDepartment, setAuthDepartment] = useState('Operaciones');
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState('');

  // Formulario nuevo ticket
  const [newTitle, setNewTitle] = useState('');
  const [newCategory, setNewCategory] = useState(CATEGORIES[0]);
  const [newPriority, setNewPriority] = useState('Media');
  const [newDescription, setNewDescription] = useState('');
  const [ticketFormError, setTicketFormError] = useState('');

  // Comentarios en detalle de ticket
  const [commentText, setCommentText] = useState('');
  const [isInternalNote, setIsInternalNote] = useState(false);

  const notificationTimeoutRef = useRef(null);

  // Helper de notificaciones toast no intrusivas
  const showToast = useCallback((type, message) => {
    setNotification({ type, message });
    if (notificationTimeoutRef.current) clearTimeout(notificationTimeoutRef.current);
    notificationTimeoutRef.current = setTimeout(() => {
      setNotification(null);
    }, 4500);
  }, []);

  // Registro centralizado en la bitácora de auditoría (Audit Log)
  const recordAudit = useCallback((actorEmail, actorRole, action, severity, details) => {
    const newEntry = {
      id: `aud-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`,
      timestamp: new Date().toISOString(),
      actorEmail,
      actorRole,
      action,
      severity, // 'INFO' | 'WARN' | 'CRITICAL'
      details,
    };
    setAuditLogs((prev) => {
      const updated = [newEntry, ...prev].slice(0, 150);
      localStorage.setItem(STORAGE_KEYS.AUDIT, JSON.stringify(updated));
      return updated;
    });
  }, []);

  // Inicialización de base de datos local y hashes criptográficos
  useEffect(() => {
    const bootstrap = async () => {
      try {
        const storedUsers = localStorage.getItem(STORAGE_KEYS.USERS);
        const storedTickets = localStorage.getItem(STORAGE_KEYS.TICKETS);
        const storedAudit = localStorage.getItem(STORAGE_KEYS.AUDIT);
        const storedSession = localStorage.getItem(STORAGE_KEYS.SESSION);

        if (storedUsers) {
          setUsers(JSON.parse(storedUsers));
        } else {
          const adminHash = await hashPassword('Admin123!');
          const userHash = await hashPassword('User123!');
          const seededUsers = INITIAL_USERS.map((u) => ({
            ...u,
            passwordHash: u.role === 'ADMIN' ? adminHash : userHash,
          }));
          setUsers(seededUsers);
          localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(seededUsers));
        }

        if (storedTickets) {
          setTickets(JSON.parse(storedTickets));
        } else {
          setTickets(INITIAL_TICKETS);
          localStorage.setItem(STORAGE_KEYS.TICKETS, JSON.stringify(INITIAL_TICKETS));
        }

        if (storedAudit) {
          setAuditLogs(JSON.parse(storedAudit));
        } else {
          setAuditLogs(INITIAL_AUDIT_LOGS);
          localStorage.setItem(STORAGE_KEYS.AUDIT, JSON.stringify(INITIAL_AUDIT_LOGS));
        }

        if (storedSession) {
          const parsedSession = JSON.parse(storedSession);
          if (parsedSession && parsedSession.expiresAt > Date.now()) {
            setCurrentUser(parsedSession.user);
          } else {
            localStorage.removeItem(STORAGE_KEYS.SESSION);
          }
        }
      } catch (err) {
        console.error('Error inicializando almacenamiento seguro:', err);
      } finally {
        setIsInitialized(true);
      }
    };

    bootstrap();
  }, []);

  // Sincronización de tickets en localStorage
  const saveTickets = useCallback((updatedTickets) => {
    setTickets(updatedTickets);
    localStorage.setItem(STORAGE_KEYS.TICKETS, JSON.stringify(updatedTickets));
  }, []);

  // Control de bloqueo temporal por fuerza bruta
  useEffect(() => {
    if (!lockoutUntil) {
      setLockoutRemaining(0);
      return;
    }
    const interval = setInterval(() => {
      const diff = Math.ceil((lockoutUntil - Date.now()) / 1000);
      if (diff <= 0) {
        setLockoutUntil(null);
        setFailedAttempts(0);
        setLockoutRemaining(0);
      } else {
        setLockoutRemaining(diff);
      }
    }, 500);
    return () => clearInterval(interval);
  }, [lockoutUntil]);

  // Cierre de sesión seguro
  const handleLogout = useCallback(
    (reason = 'Cierre de sesión manual por el usuario') => {
      if (currentUser) {
        recordAudit(
          currentUser.email,
          currentUser.role,
          'AUTH_LOGOUT',
          'INFO',
          reason
        );
      }
      setCurrentUser(null);
      setSelectedTicketId(null);
      setActiveTab('tickets');
      localStorage.removeItem(STORAGE_KEYS.SESSION);
      showToast('info', 'Sesión cerrada de forma segura.');
    },
    [currentUser, recordAudit, showToast]
  );

  // Temporizador de expiración de sesión por inactividad
  useEffect(() => {
    if (!currentUser) return;

    const resetTimer = () => {
      setSessionTimeLeft(SESSION_TIMEOUT_SECONDS);
    };

    const events = ['mousedown', 'keydown', 'scroll', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer));

    const countdown = setInterval(() => {
      setSessionTimeLeft((prev) => {
        if (prev <= 1) {
          clearInterval(countdown);
          handleLogout('Expiración automática de sesión por inactividad (15 min)');
          return 0;
        }
        return prev - 1;
      });
    }, 1000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
      clearInterval(countdown);
    };
  }, [currentUser, handleLogout]);

  // ============================================================================
  // MANEJADORES DE AUTENTICACIÓN (LOGIN / REGISTRO / DEMO 1-CLIC)
  // ============================================================================

  const startSession = (userObj) => {
    const safeUser = {
      id: userObj.id,
      name: userObj.name,
      email: userObj.email,
      role: userObj.role,
      department: userObj.department,
    };
    setCurrentUser(safeUser);
    setSessionTimeLeft(SESSION_TIMEOUT_SECONDS);
    localStorage.setItem(
      STORAGE_KEYS.SESSION,
      JSON.stringify({
        user: safeUser,
        expiresAt: Date.now() + SESSION_TIMEOUT_SECONDS * 1000,
      })
    );
  };

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');

    if (lockoutUntil && Date.now() < lockoutUntil) {
      setAuthError(`Cuenta bloqueada temporalmente por seguridad. Intenta en ${lockoutRemaining}s.`);
      return;
    }

    const cleanEmail = sanitizeInput(authEmail).toLowerCase();
    if (!cleanEmail || !authPassword) {
      setAuthError('Por favor ingresa correo corporativo y contraseña.');
      return;
    }

    const candidate = users.find((u) => u.email.toLowerCase() === cleanEmail);
    const inputHash = await hashPassword(authPassword);

    if (!candidate || candidate.passwordHash !== inputHash) {
      const nextAttempts = failedAttempts + 1;
      setFailedAttempts(nextAttempts);

      if (nextAttempts >= MAX_LOGIN_ATTEMPTS) {
        const until = Date.now() + LOCKOUT_DURATION_MS;
        setLockoutUntil(until);
        setLockoutRemaining(Math.ceil(LOCKOUT_DURATION_MS / 1000));
        recordAudit(
          cleanEmail || 'desconocido',
          'ANONYMOUS',
          'BRUTE_FORCE_LOCKOUT',
          'CRITICAL',
          `Bloqueo activado tras ${nextAttempts} intentos fallidos consecutivos.`
        );
        setAuthError(
          `Demasiados intentos fallidos. Acceso bloqueado por ${LOCKOUT_DURATION_MS / 1000} segundos.`
        );
      } else {
        recordAudit(
          cleanEmail || 'desconocido',
          'ANONYMOUS',
          'AUTH_LOGIN_FAILED',
          'WARN',
          `Intento de inicio de sesión fallido (${nextAttempts}/${MAX_LOGIN_ATTEMPTS}).`
        );
        setAuthError(
          `Credenciales inválidas. Intentos restantes antes de bloqueo: ${
            MAX_LOGIN_ATTEMPTS - nextAttempts
          }.`
        );
      }
      return;
    }

    // Login exitoso
    setFailedAttempts(0);
    setLockoutUntil(null);
    startSession(candidate);
    recordAudit(
      candidate.email,
      candidate.role,
      'AUTH_LOGIN_SUCCESS',
      'INFO',
      `Inicio de sesión verificado con rol ${candidate.role}.`
    );
    showToast('success', `Bienvenido, ${candidate.name}`);
    setAuthPassword('');
  };

  const handleRegisterSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');

    const cleanName = sanitizeInput(authName);
    const cleanEmail = sanitizeInput(authEmail).toLowerCase();
    const cleanDept = sanitizeInput(authDepartment);

    if (cleanName.length < 3) {
      setAuthError('El nombre completo debe tener al menos 3 caracteres.');
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      setAuthError('Ingresa un correo electrónico válido.');
      return;
    }
    if (users.some((u) => u.email.toLowerCase() === cleanEmail)) {
      setAuthError('Este correo ya está registrado en el sistema.');
      return;
    }

    const policy = evaluatePasswordPolicy(authPassword);
    if (!policy.isValid) {
      setAuthError('La contraseña no cumple con todos los requisitos de seguridad obligatorios.');
      return;
    }

    const passwordHash = await hashPassword(authPassword);
    const newUser = {
      id: `usr-${Date.now()}`,
      name: cleanName,
      email: cleanEmail,
      role: 'USER', // Principio de menor privilegio: todo registro inicia como USER estándar
      department: cleanDept || 'General',
      passwordHash,
    };

    const updatedUsers = [...users, newUser];
    setUsers(updatedUsers);
    localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(updatedUsers));

    recordAudit(
      newUser.email,
      'USER',
      'USER_REGISTERED',
      'INFO',
      `Nuevo usuario registrado bajo principio de menor privilegio (Rol: USER, Área: ${newUser.department}).`
    );

    startSession(newUser);
    showToast('success', 'Cuenta creada y sesión iniciada con rol Solicitante.');
    setAuthPassword('');
  };

  const handleQuickDemoLogin = (role) => {
    const target = users.find((u) => u.role === role);
    if (!target) return;
    setFailedAttempts(0);
    setLockoutUntil(null);
    startSession(target);
    recordAudit(
      target.email,
      target.role,
      'DEMO_QUICK_ACCESS',
      'INFO',
      `Acceso rápido de demostración iniciado como ${target.role}.`
    );
    showToast('success', `Sesión demo iniciada: ${target.name}`);
  };

  // ============================================================================
  // CONTROL DE ACCESO (RBAC + ANTI-IDOR) Y OPERACIONES DE TICKETS
  // ============================================================================

  // Aislamiento de datos: ADMIN ve todos; USER solo ve los tickets donde es ownerId
  const authorizedTickets = useMemo(() => {
    if (!currentUser) return [];
    if (currentUser.role === 'ADMIN') return tickets;
    return tickets.filter((t) => t.ownerId === currentUser.id);
  }, [tickets, currentUser]);

  // Filtrado sobre los tickets ya autorizados
  const filteredTickets = useMemo(() => {
    return authorizedTickets.filter((t) => {
      const matchesSearch =
        t.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.ownerName.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.description.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesStatus = filterStatus === 'TODOS' || t.status === filterStatus;
      const matchesPriority = filterPriority === 'TODAS' || t.priority === filterPriority;
      const matchesCategory = filterCategory === 'TODAS' || t.category === filterCategory;
      return matchesSearch && matchesStatus && matchesPriority && matchesCategory;
    });
  }, [authorizedTickets, searchQuery, filterStatus, filterPriority, filterCategory]);

  // Métricas del panel superior
  const metrics = useMemo(() => {
    return {
      total: authorizedTickets.length,
      open: authorizedTickets.filter((t) => t.status === 'Abierto').length,
      inProgress: authorizedTickets.filter(
        (t) => t.status === 'En Progreso' || t.status === 'En Espera'
      ).length,
      critical: authorizedTickets.filter(
        (t) => t.priority === 'Crítica' && t.status !== 'Resuelto' && t.status !== 'Cerrado'
      ).length,
      resolved: authorizedTickets.filter(
        (t) => t.status === 'Resuelto' || t.status === 'Cerrado'
      ).length,
    };
  }, [authorizedTickets]);

  // Selección segura de ticket con verificación Anti-IDOR explícita
  const handleSelectTicket = (ticketId) => {
    const target = tickets.find((t) => t.id === ticketId);
    if (!target || !currentUser) return;

    if (currentUser.role !== 'ADMIN' && target.ownerId !== currentUser.id) {
      recordAudit(
        currentUser.email,
        currentUser.role,
        'IDOR_BLOCKED_ATTEMPT',
        'CRITICAL',
        `Intento bloqueado de lectura sobre el ticket ajeno ${ticketId}.`
      );
      showToast('error', 'Acceso denegado: No tienes permisos para ver este ticket.');
      return;
    }
    setSelectedTicketId(ticketId);
    setCommentText('');
    setIsInternalNote(false);
  };

  const selectedTicket = useMemo(() => {
    if (!selectedTicketId || !currentUser) return null;
    const found = tickets.find((t) => t.id === selectedTicketId);
    if (!found) return null;
    if (currentUser.role !== 'ADMIN' && found.ownerId !== currentUser.id) return null;
    return found;
  }, [tickets, selectedTicketId, currentUser]);

  // Crear nuevo ticket con sanitización XSS
  const handleCreateTicket = (e) => {
    e.preventDefault();
    setTicketFormError('');

    const cleanTitle = sanitizeInput(newTitle);
    const cleanDesc = sanitizeInput(newDescription);

    if (cleanTitle.length < 6) {
      setTicketFormError('El asunto debe tener al menos 6 caracteres descriptivos.');
      return;
    }
    if (cleanDesc.length < 15) {
      setTicketFormError('Describe el problema con al menos 15 caracteres para agilizar el soporte.');
      return;
    }

    const nextNum = 1001 + tickets.length;
    const newTicket = {
      id: `TCK-${nextNum}`,
      title: cleanTitle,
      category: CATEGORIES.includes(newCategory) ? newCategory : CATEGORIES[0],
      priority: PRIORITIES.includes(newPriority) ? newPriority : 'Media',
      status: 'Abierto',
      description: cleanDesc,
      ownerId: currentUser.id,
      ownerName: currentUser.name,
      ownerDepartment: currentUser.department,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      comments: [],
    };

    const updated = [newTicket, ...tickets];
    saveTickets(updated);

    recordAudit(
      currentUser.email,
      currentUser.role,
      'TICKET_CREATED',
      newTicket.priority === 'Crítica' ? 'WARN' : 'INFO',
      `Ticket ${newTicket.id} creado (${newTicket.category} | Prioridad: ${newTicket.priority}).`
    );

    setNewTitle('');
    setNewDescription('');
    setNewCategory(CATEGORIES[0]);
    setNewPriority('Media');
    setIsNewTicketModalOpen(false);
    setSelectedTicketId(newTicket.id);
    showToast('success', `Solicitud ${newTicket.id} creada correctamente.`);
  };

  // Cambio de estado (Exclusivo para ADMIN - Verificación RBAC estricta)
  const handleUpdateTicketStatus = (ticketId, nextStatus) => {
    if (!currentUser || currentUser.role !== 'ADMIN') {
      recordAudit(
        currentUser?.email || 'desconocido',
        currentUser?.role || 'UNKNOWN',
        'RBAC_UNAUTHORIZED_MUTATION',
        'CRITICAL',
        `Intento no autorizado de cambiar estado del ticket ${ticketId} a ${nextStatus}.`
      );
      showToast('error', 'Acción bloqueada: Solo los Administradores TI pueden cambiar estados.');
      return;
    }

    if (!STATUSES.includes(nextStatus)) return;

    const updated = tickets.map((t) => {
      if (t.id !== ticketId) return t;
      const systemComment = {
        id: `cmt-${Date.now()}`,
        authorId: currentUser.id,
        authorName: currentUser.name,
        authorRole: 'ADMIN',
        text: `Estado actualizado de "${t.status}" a "${nextStatus}".`,
        isInternal: false,
        isSystemEvent: true,
        createdAt: new Date().toISOString(),
      };
      return {
        ...t,
        status: nextStatus,
        updatedAt: new Date().toISOString(),
        comments: [...t.comments, systemComment],
      };
    });

    saveTickets(updated);
    recordAudit(
      currentUser.email,
      currentUser.role,
      'TICKET_STATUS_CHANGED',
      'INFO',
      `Estado del ticket ${ticketId} modificado a "${nextStatus}".`
    );
    showToast('success', `Estado actualizado a ${nextStatus}`);
  };

  // Cambio de prioridad (Exclusivo para ADMIN - Verificación RBAC estricta)
  const handleUpdateTicketPriority = (ticketId, nextPriority) => {
    if (!currentUser || currentUser.role !== 'ADMIN') {
      recordAudit(
        currentUser?.email || 'desconocido',
        currentUser?.role || 'UNKNOWN',
        'RBAC_UNAUTHORIZED_MUTATION',
        'CRITICAL',
        `Intento no autorizado de cambiar prioridad del ticket ${ticketId}.`
      );
      showToast('error', 'Acción bloqueada: Privilegios insuficientes.');
      return;
    }

    if (!PRIORITIES.includes(nextPriority)) return;

    const updated = tickets.map((t) => {
      if (t.id !== ticketId) return t;
      return {
        ...t,
        priority: nextPriority,
        updatedAt: new Date().toISOString(),
      };
    });

    saveTickets(updated);
    recordAudit(
      currentUser.email,
      currentUser.role,
      'TICKET_PRIORITY_CHANGED',
      nextPriority === 'Crítica' ? 'WARN' : 'INFO',
      `Prioridad del ticket ${ticketId} reasignada a "${nextPriority}".`
    );
    showToast('info', `Prioridad actualizada a ${nextPriority}`);
  };

  // Agregar comentario o nota interna
  const handleAddComment = (e) => {
    e.preventDefault();
    if (!selectedTicket || !currentUser) return;

    // Verificación Anti-IDOR
    if (currentUser.role !== 'ADMIN' && selectedTicket.ownerId !== currentUser.id) {
      recordAudit(
        currentUser.email,
        currentUser.role,
        'IDOR_COMMENT_BLOCKED',
        'CRITICAL',
        `Intento bloqueado de comentar en ticket ajeno ${selectedTicket.id}.`
      );
      return;
    }

    const cleanComment = sanitizeInput(commentText);
    if (!cleanComment) return;

    // Solo ADMIN puede crear notas internas
    const finalInternalFlag = currentUser.role === 'ADMIN' ? isInternalNote : false;

    const newCommentObj = {
      id: `cmt-${Date.now()}`,
      authorId: currentUser.id,
      authorName: currentUser.name,
      authorRole: currentUser.role,
      text: cleanComment,
      isInternal: finalInternalFlag,
      createdAt: new Date().toISOString(),
    };

    const updated = tickets.map((t) => {
      if (t.id !== selectedTicket.id) return t;
      return {
        ...t,
        updatedAt: new Date().toISOString(),
        comments: [...t.comments, newCommentObj],
      };
    });

    saveTickets(updated);
    recordAudit(
      currentUser.email,
      currentUser.role,
      finalInternalFlag ? 'INTERNAL_NOTE_ADDED' : 'COMMENT_ADDED',
      'INFO',
      `${finalInternalFlag ? 'Nota interna' : 'Comentario'} añadido en ${selectedTicket.id}.`
    );

    setCommentText('');
    setIsInternalNote(false);
    showToast('success', finalInternalFlag ? 'Nota interna guardada' : 'Respuesta enviada');
  };

  // Restaurar datos de demostración
  const handleResetDemoData = async () => {
    const adminHash = await hashPassword('Admin123!');
    const userHash = await hashPassword('User123!');
    const seededUsers = INITIAL_USERS.map((u) => ({
      ...u,
      passwordHash: u.role === 'ADMIN' ? adminHash : userHash,
    }));
    setUsers(seededUsers);
    localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(seededUsers));

    saveTickets(INITIAL_TICKETS);
    setSelectedTicketId(null);

    const resetLog = {
      id: `aud-${Date.now()}`,
      timestamp: new Date().toISOString(),
      actorEmail: currentUser?.email || 'sistema',
      actorRole: currentUser?.role || 'ADMIN',
      action: 'SYSTEM_FACTORY_RESET',
      severity: 'WARN',
      details: 'Base de datos local restaurada a los valores iniciales de fábrica.',
    };
    setAuditLogs([resetLog]);
    localStorage.setItem(STORAGE_KEYS.AUDIT, JSON.stringify([resetLog]));
    showToast('info', 'Datos de demostración restaurados correctamente.');
  };

  // Formateo del reloj de sesión
  const formattedSessionClock = useMemo(() => {
    const mins = Math.floor(sessionTimeLeft / 60);
    const secs = sessionTimeLeft % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }, [sessionTimeLeft]);

  const passwordPolicyStatus = useMemo(
    () => evaluatePasswordPolicy(authPassword),
    [authPassword]
  );

  if (!isInitialized) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-200 flex items-center justify-center">
        <div className="flex items-center gap-3 text-indigo-400">
          <Shield className="w-7 h-7 animate-pulse" />
          <span className="font-medium tracking-wide">Inicializando entorno seguro...</span>
        </div>
      </div>
    );
  }

  // ============================================================================
  // VISTA 1: PANTALLA DE AUTENTICACIÓN SEGURA (LOGIN / REGISTRO)
  // ============================================================================
  if (!currentUser) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col justify-between p-4 sm:p-6 relative overflow-hidden">
        {/* Fondo decorativo sutil */}
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_right,_rgba(79,70,229,0.14),_transparent_50%)] pointer-events-none" />
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_bottom_left,_rgba(16,185,129,0.08),_transparent_50%)] pointer-events-none" />

        {/* Toast Notification */}
        {notification && (
          <div className="fixed top-4 right-4 z-50 max-w-sm bg-slate-900 border border-slate-700 shadow-2xl rounded-xl p-4 flex items-start gap-3">
            <Info className="w-5 h-5 text-indigo-400 shrink-0 mt-0.5" />
            <p className="text-sm text-slate-200">{notification.message}</p>
          </div>
        )}

        {/* Header superior */}
        <header className="max-w-6xl w-full mx-auto flex flex-wrap items-center justify-between gap-4 py-2 z-10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center text-indigo-400">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="font-bold text-lg tracking-tight text-white">
                SecDesk <span className="text-indigo-400">Enterprise</span>
              </h1>
              <p className="text-xs text-slate-400">Mesa de Ayuda & Gestión de Incidentes TI</p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs text-emerald-400 bg-emerald-950/50 border border-emerald-800/60 px-3 py-1.5 rounded-full">
            <Lock className="w-3.5 h-3.5" />
            <span>RBAC + Anti-IDOR + SHA-256 Activos</span>
          </div>
        </header>

        {/* Contenedor central */}
        <main className="max-w-5xl w-full mx-auto my-auto py-6 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center z-10">
          {/* Columna izquierda: Arquitectura y Acceso Rápido Demo */}
          <div className="lg:col-span-6 space-y-6">
            <div className="space-y-3">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-indigo-400 bg-indigo-950/70 border border-indigo-800/60 px-3 py-1 rounded-full">
                <Server className="w-3.5 h-3.5" /> Listo para AWS Amplify / Cognito + DynamoDB
              </span>
              <h2 className="text-3xl sm:text-4xl font-extrabold text-white leading-tight">
                Soporte interno con control de acceso estricto.
              </h2>
              <p className="text-slate-400 text-sm sm:text-base leading-relaxed">
                Gestiona solicitudes operativas e incidentes de seguridad con aislamiento por rol,
                sanitización contra XSS y trazabilidad completa en bitácora de auditoría.
              </p>
            </div>

            {/* Tarjetas de acceso rápido 1-clic para pruebas */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Acceso Rápido de Demostración (1-Clic)
                </span>
                <span className="text-xs text-slate-500">Sin escribir contraseña</span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => handleQuickDemoLogin('USER')}
                  className="flex items-start gap-3 p-3.5 rounded-xl bg-slate-800/70 hover:bg-slate-800 border border-slate-700/80 hover:border-sky-500/50 transition text-left group"
                >
                  <div className="p-2 rounded-lg bg-sky-500/10 text-sky-400 group-hover:scale-105 transition">
                    <User className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="text-sm font-semibold text-white">Usuario Estándar</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      Crea tickets y ve solo sus propias solicitudes.
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => handleQuickDemoLogin('ADMIN')}
                  className="flex items-start gap-3 p-3.5 rounded-xl bg-slate-800/70 hover:bg-slate-800 border border-slate-700/80 hover:border-indigo-500/50 transition text-left group"
                >
                  <div className="p-2 rounded-lg bg-indigo-500/10 text-indigo-400 group-hover:scale-105 transition">
                    <Shield className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="text-sm font-semibold text-white">Administrador TI</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      Vista global, estados, notas internas y auditoría.
                    </div>
                  </div>
                </button>
              </div>
            </div>

            {/* Indicadores de controles de seguridad */}
            <div className="grid grid-cols-2 gap-3 text-xs text-slate-400">
              <div className="flex items-center gap-2 bg-slate-900/50 border border-slate-800/80 p-3 rounded-xl">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Prevención IDOR en consultas</span>
              </div>
              <div className="flex items-center gap-2 bg-slate-900/50 border border-slate-800/80 p-3 rounded-xl">
                <KeyRound className="w-4 h-4 text-amber-400 shrink-0" />
                <span>Bloqueo anti fuerza bruta</span>
              </div>
            </div>
          </div>

          {/* Columna derecha: Formulario de Login / Registro */}
          <div className="lg:col-span-6">
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl">
              {/* Tabs Login / Registro */}
              <div className="grid grid-cols-2 gap-2 p-1 bg-slate-950 rounded-xl border border-slate-800 mb-6">
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode('login');
                    setAuthError('');
                  }}
                  className={`py-2 text-sm font-semibold rounded-lg transition ${
                    authMode === 'login'
                      ? 'bg-indigo-600 text-white shadow'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Iniciar Sesión
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode('register');
                    setAuthError('');
                  }}
                  className={`py-2 text-sm font-semibold rounded-lg transition ${
                    authMode === 'register'
                      ? 'bg-indigo-600 text-white shadow'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Registrar Cuenta
                </button>
              </div>

              {authError && (
                <div className="mb-5 p-3.5 rounded-xl bg-rose-950/70 border border-rose-800 text-rose-200 text-xs flex items-start gap-2.5">
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  <span>{authError}</span>
                </div>
              )}

              {authMode === 'login' ? (
                <form onSubmit={handleLoginSubmit} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">
                      Correo Corporativo
                    </label>
                    <input
                      type="email"
                      value={authEmail}
                      onChange={(e) => setAuthEmail(e.target.value)}
                      placeholder="admin@empresa.com o laura.gomez@empresa.com"
                      className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                      required
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">
                      Contraseña
                    </label>
                    <div className="relative">
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={authPassword}
                        onChange={(e) => setAuthPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500 pr-10"
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-500 mt-1.5">
                      Credenciales demo: <code className="text-slate-300">Admin123!</code> (Admin) o{' '}
                      <code className="text-slate-300">User123!</code> (Usuario)
                    </p>
                  </div>

                  <button
                    type="submit"
                    disabled={Boolean(lockoutUntil)}
                    className="w-full py-2.5 px-4 bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-800 disabled:text-slate-500 text-white font-semibold rounded-xl text-sm transition shadow-lg shadow-indigo-950/50 flex items-center justify-center gap-2"
                  >
                    {lockoutUntil ? (
                      <>
                        <Lock className="w-4 h-4" /> Bloqueado ({lockoutRemaining}s)
                      </>
                    ) : (
                      <>
                        <Unlock className="w-4 h-4" /> Ingresar de Forma Segura
                      </>
                    )}
                  </button>
                </form>
              ) : (
                <form onSubmit={handleRegisterSubmit} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">
                      Nombre Completo
                    </label>
                    <input
                      type="text"
                      value={authName}
                      onChange={(e) => setAuthName(e.target.value)}
                      placeholder="Ej. María Fernanda Ríos"
                      className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                      required
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1.5">
                        Correo Corporativo
                      </label>
                      <input
                        type="email"
                        value={authEmail}
                        onChange={(e) => setAuthEmail(e.target.value)}
                        placeholder="nombre@empresa.com"
                        className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                        required
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1.5">
                        Área / Departamento
                      </label>
                      <select
                        value={authDepartment}
                        onChange={(e) => setAuthDepartment(e.target.value)}
                        className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                      >
                        <option value="Operaciones">Operaciones</option>
                        <option value="Finanzas">Finanzas</option>
                        <option value="Talento Humano">Talento Humano</option>
                        <option value="Comercial">Comercial</option>
                        <option value="Desarrollo">Desarrollo</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">
                      Contraseña Segura
                    </label>
                    <div className="relative">
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={authPassword}
                        onChange={(e) => setAuthPassword(e.target.value)}
                        placeholder="Mínimo 8 caracteres complejos"
                        className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500 pr-10"
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>

                    {/* Medidor de fortaleza de contraseña */}
                    <div className="mt-2.5 space-y-2 bg-slate-950/90 p-3 rounded-xl border border-slate-800/80">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-slate-400">Política de Seguridad:</span>
                        <span
                          className={`font-semibold ${
                            passwordPolicyStatus.isValid
                              ? 'text-emerald-400'
                              : passwordPolicyStatus.score >= 3
                              ? 'text-amber-400'
                              : 'text-rose-400'
                          }`}
                        >
                          {passwordPolicyStatus.score}/5 requisitos
                        </span>
                      </div>
                      <div className="grid grid-cols-5 gap-1">
                        {[1, 2, 3, 4, 5].map((level) => (
                          <div
                            key={level}
                            className={`h-1.5 rounded-full transition-all ${
                              passwordPolicyStatus.score >= level
                                ? passwordPolicyStatus.isValid
                                  ? 'bg-emerald-500'
                                  : 'bg-amber-500'
                                : 'bg-slate-800'
                            }`}
                          />
                        ))}
                      </div>
                      <ul className="grid grid-cols-2 gap-1 text-[11px] text-slate-400 pt-1">
                        <li className={passwordPolicyStatus.checks.length ? 'text-emerald-400' : ''}>
                          • Mínimo 8 caracteres
                        </li>
                        <li className={passwordPolicyStatus.checks.upper ? 'text-emerald-400' : ''}>
                          • Una letra mayúscula
                        </li>
                        <li className={passwordPolicyStatus.checks.lower ? 'text-emerald-400' : ''}>
                          • Una letra minúscula
                        </li>
                        <li className={passwordPolicyStatus.checks.number ? 'text-emerald-400' : ''}>
                          • Al menos un número
                        </li>
                        <li
                          className={`col-span-2 ${
                            passwordPolicyStatus.checks.special ? 'text-emerald-400' : ''
                          }`}
                        >
                          • Un carácter especial (!@#$%^&*)
                        </li>
                      </ul>
                    </div>
                  </div>

                  <button
                    type="submit"
                    className="w-full py-2.5 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl text-sm transition shadow-lg shadow-emerald-950/50"
                  >
                    Crear Cuenta (Rol Solicitante)
                  </button>
                </form>
              )}
            </div>
          </div>
        </main>

        <footer className="max-w-6xl w-full mx-auto text-center text-xs text-slate-500 py-2 z-10">
          Arquitectura Zero-Trust Frontend • Validación de entradas y aislamiento RBAC integrado
        </footer>
      </div>
    );
  }

  // ============================================================================
  // VISTA 2: PANEL PRINCIPAL DE MESA DE AYUDA (AUTENTICADO)
  // ============================================================================
  const isAdmin = currentUser.role === 'ADMIN';

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Notificación flotante (Toast) */}
      {notification && (
        <div
          className={`fixed bottom-5 right-5 z-50 max-w-sm rounded-xl p-4 shadow-2xl border flex items-start gap-3 transition-all ${
            notification.type === 'error'
              ? 'bg-rose-950/95 border-rose-700 text-rose-100'
              : notification.type === 'success'
              ? 'bg-emerald-950/95 border-emerald-700 text-emerald-100'
              : 'bg-slate-900/95 border-slate-700 text-slate-100'
          }`}
        >
          {notification.type === 'error' ? (
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          ) : notification.type === 'success' ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <Info className="w-5 h-5 text-indigo-400 shrink-0 mt-0.5" />
          )}
          <div className="text-sm font-medium">{notification.message}</div>
        </div>
      )}

      {/* Barra de Navegación Superior */}
      <header className="sticky top-0 z-30 bg-slate-900/90 backdrop-blur-md border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          {/* Logo y Rol */}
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-indigo-600 flex items-center justify-center text-white shadow-md shadow-indigo-950">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-white tracking-tight">SecDesk</span>
                <span
                  className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded-full border ${
                    isAdmin
                      ? 'bg-indigo-950 text-indigo-300 border-indigo-700'
                      : 'bg-sky-950 text-sky-300 border-sky-800'
                  }`}
                >
                  {isAdmin ? 'Admin / Soporte TI' : 'Usuario Estándar'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 hidden sm:block">
                {isAdmin
                  ? 'Acceso global y auditoría de seguridad'
                  : 'Vista aislada de solicitudes propias'}
              </p>
            </div>
          </div>

          {/* Pestañas de navegación */}
          <nav className="flex items-center gap-1 sm:gap-2">
            <button
              type="button"
              onClick={() => setActiveTab('tickets')}
              className={`px-3 py-1.5 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-2 transition ${
                activeTab === 'tickets'
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileText className="w-4 h-4" />
              <span>Tickets</span>
            </button>

            {isAdmin && (
              <button
                type="button"
                onClick={() => setActiveTab('audit')}
                className={`px-3 py-1.5 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-2 transition ${
                  activeTab === 'audit'
                    ? 'bg-slate-800 text-white border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Activity className="w-4 h-4 text-amber-400" />
                <span>Auditoría</span>
                <span className="hidden md:inline-block text-[10px] bg-slate-950 text-slate-300 px-1.5 py-0.5 rounded-full border border-slate-800">
                  {auditLogs.length}
                </span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setActiveTab('architecture')}
              className={`px-3 py-1.5 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-2 transition ${
                activeTab === 'architecture'
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-4 h-4 text-emerald-400" />
              <span className="hidden sm:inline">Arquitectura AWS</span>
            </button>
          </nav>

          {/* Controles de Sesión y Usuario */}
          <div className="flex items-center gap-3">
            {/* Reloj de expiración de sesión */}
            <div
              title="Expiración automática por inactividad"
              className="hidden md:flex items-center gap-1.5 text-xs text-slate-400 bg-slate-950 border border-slate-800 px-2.5 py-1.5 rounded-lg"
            >
              <Clock className="w-3.5 h-3.5 text-emerald-400" />
              <span className="font-mono">{formattedSessionClock}</span>
            </div>

            <div className="hidden sm:block text-right">
              <div className="text-xs font-semibold text-slate-200">{currentUser.name}</div>
              <div className="text-[11px] text-slate-500">{currentUser.department}</div>
            </div>

            <button
              type="button"
              onClick={() => handleLogout()}
              title="Cerrar sesión de forma segura"
              className="p-2 rounded-xl bg-slate-800/80 hover:bg-rose-950/70 text-slate-300 hover:text-rose-300 border border-slate-700 hover:border-rose-800 transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {/* Contenido Principal */}
      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 flex-1">
        {/* ====================================================================
            PESTAÑA 1: GESTIÓN DE TICKETS
           ==================================================================== */}
        {activeTab === 'tickets' && (
          <div className="space-y-6">
            {/* Encabezado de sección y botón Nuevo Ticket */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h2 className="text-xl sm:text-2xl font-bold text-white">
                  {isAdmin ? 'Bandeja Global de Soporte TI' : 'Mis Solicitudes de Soporte'}
                </h2>
                <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
                  {isAdmin
                    ? 'Administración centralizada de incidentes, prioridades y respuestas.'
                    : 'Aislamiento activo: solo puedes visualizar y gestionar tus propios tickets.'}
                </p>
              </div>

              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleResetDemoData}
                  title="Restaurar datos iniciales de fábrica"
                  className="px-3 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 text-xs font-medium flex items-center gap-1.5 transition"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">Restaurar Demo</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setTicketFormError('');
                    setIsNewTicketModalOpen(true);
                  }}
                  className="px-4 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold shadow-lg shadow-indigo-950/60 flex items-center gap-2 transition"
                >
                  <Plus className="w-4 h-4" />
                  <span>Nuevo Ticket</span>
                </button>
              </div>
            </div>

            {/* Tarjetas de Métricas */}
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 sm:gap-4">
              <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4">
                <div className="text-xs text-slate-400">Total Visibles</div>
                <div className="text-2xl font-bold text-white mt-1">{metrics.total}</div>
              </div>
              <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4">
                <div className="text-xs text-emerald-400">Abiertos</div>
                <div className="text-2xl font-bold text-white mt-1">{metrics.open}</div>
              </div>
              <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4">
                <div className="text-xs text-indigo-400">En Gestión</div>
                <div className="text-2xl font-bold text-white mt-1">{metrics.inProgress}</div>
              </div>
              <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4">
                <div className="text-xs text-rose-400">Críticos Activos</div>
                <div className="text-2xl font-bold text-white mt-1">{metrics.critical}</div>
              </div>
              <div className="col-span-2 sm:col-span-1 bg-slate-900/90 border border-slate-800 rounded-2xl p-4">
                <div className="text-xs text-teal-400">Resueltos</div>
                <div className="text-2xl font-bold text-white mt-1">{metrics.resolved}</div>
              </div>
            </div>

            {/* Barra de Búsqueda y Filtros */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 grid grid-cols-1 sm:grid-cols-12 gap-3">
              <div className="sm:col-span-5 relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Buscar por ID, asunto, usuario..."
                  className="w-full pl-10 pr-3.5 py-2 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div className="sm:col-span-2">
                <select
                  value={filterStatus}
                  onChange={(e) => setFilterStatus(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-xs sm:text-sm text-slate-200 focus:outline-none focus:border-indigo-500"
                >
                  <option value="TODOS">Estado: Todos</option>
                  {STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sm:col-span-2">
                <select
                  value={filterPriority}
                  onChange={(e) => setFilterPriority(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-xs sm:text-sm text-slate-200 focus:outline-none focus:border-indigo-500"
                >
                  <option value="TODAS">Prioridad: Todas</option>
                  {PRIORITIES.map((pr) => (
                    <option key={pr} value={pr}>
                      {pr}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sm:col-span-3">
                <select
                  value={filterCategory}
                  onChange={(e) => setFilterCategory(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-xs sm:text-sm text-slate-200 focus:outline-none focus:border-indigo-500"
                >
                  <option value="TODAS">Categoría: Todas</option>
                  {CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Layout Maestro-Detalle: Lista de Tickets + Panel de Detalle */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              {/* Lista de Tickets */}
              <div
                className={`${
                  selectedTicket ? 'lg:col-span-5' : 'lg:col-span-12'
                } space-y-3`}
              >
                {filteredTickets.length === 0 ? (
                  <div className="bg-slate-900 border border-slate-800 rounded-2xl p-10 text-center space-y-2">
                    <Filter className="w-8 h-8 text-slate-600 mx-auto" />
                    <h3 className="text-sm font-semibold text-slate-300">
                      No se encontraron tickets con estos filtros
                    </h3>
                    <p className="text-xs text-slate-500">
                      Ajusta los criterios de búsqueda o crea una nueva solicitud.
                    </p>
                  </div>
                ) : (
                  filteredTickets.map((ticket) => {
                    const isSelected = selectedTicket?.id === ticket.id;
                    return (
                      <div
                        key={ticket.id}
                        onClick={() => handleSelectTicket(ticket.id)}
                        className={`p-4 rounded-2xl border transition cursor-pointer ${
                          isSelected
                            ? 'bg-indigo-950/30 border-indigo-500/70 shadow-lg'
                            : 'bg-slate-900/90 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-bold text-indigo-400">
                              {ticket.id}
                            </span>
                            <span className="text-xs text-slate-500">•</span>
                            <span className="text-xs text-slate-400">{ticket.category}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <PriorityBadge priority={ticket.priority} />
                            <StatusBadge status={ticket.status} />
                          </div>
                        </div>

                        <h3 className="text-sm sm:text-base font-semibold text-white mb-1.5">
                          {safeDisplay(ticket.title)}
                        </h3>

                        <p className="text-xs text-slate-400 line-clamp-2 mb-3">
                          {safeDisplay(ticket.description)}
                        </p>

                        <div className="flex items-center justify-between text-[11px] text-slate-500 pt-2 border-t border-slate-800/80">
                          <div className="flex items-center gap-2">
                            <span className="text-slate-300 font-medium">{ticket.ownerName}</span>
                            <span>({ticket.ownerDepartment})</span>
                          </div>
                          <div className="flex items-center gap-3">
                            <span className="flex items-center gap-1">
                              <MessageSquare className="w-3.5 h-3.5" />
                              {
                                ticket.comments.filter((c) => isAdmin || !c.isInternal).length
                              }
                            </span>
                            <span>{formatDateTime(ticket.createdAt)}</span>
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Panel de Detalle del Ticket Seleccionado */}
              {selectedTicket && (
                <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-2xl p-5 sm:p-6 space-y-5 sticky top-20">
                  {/* Cabecera del Detalle */}
                  <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800">
                          {selectedTicket.id}
                        </span>
                        <span className="text-xs text-slate-400">{selectedTicket.category}</span>
                        <span className="text-xs text-slate-600">•</span>
                        <span className="text-xs text-slate-400">
                          Creado: {formatDateTime(selectedTicket.createdAt)}
                        </span>
                      </div>
                      <h3 className="text-lg font-bold text-white">
                        {safeDisplay(selectedTicket.title)}
                      </h3>
                      <p className="text-xs text-slate-400">
                        Solicitante:{' '}
                        <span className="text-slate-200 font-medium">
                          {selectedTicket.ownerName}
                        </span>{' '}
                        ({selectedTicket.ownerDepartment})
                      </p>
                    </div>

                    <button
                      type="button"
                      onClick={() => setSelectedTicketId(null)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                    >
                      <X className="w-5 h-5" />
                    </button>
                  </div>

                  {/* Controles de Gestión RBAC (Solo visibles/editables para ADMIN) */}
                  <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4">
                    {isAdmin ? (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        <div>
                          <label className="block text-[11px] font-semibold uppercase tracking-wider text-indigo-400 mb-1.5">
                            Estado del Ticket (Control Admin)
                          </label>
                          <select
                            value={selectedTicket.status}
                            onChange={(e) =>
                              handleUpdateTicketStatus(selectedTicket.id, e.target.value)
                            }
                            className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-white focus:outline-none focus:border-indigo-500"
                          >
                            {STATUSES.map((st) => (
                              <option key={st} value={st}>
                                {st}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div>
                          <label className="block text-[11px] font-semibold uppercase tracking-wider text-indigo-400 mb-1.5">
                            Prioridad Asignada (Control Admin)
                          </label>
                          <select
                            value={selectedTicket.priority}
                            onChange={(e) =>
                              handleUpdateTicketPriority(selectedTicket.id, e.target.value)
                            }
                            className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-white focus:outline-none focus:border-indigo-500"
                          >
                            {PRIORITIES.map((pr) => (
                              <option key={pr} value={pr}>
                                {pr}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-center gap-3">
                          <StatusBadge status={selectedTicket.status} />
                          <PriorityBadge priority={selectedTicket.priority} />
                        </div>
                        <span className="text-[11px] text-slate-500 flex items-center gap-1">
                          <Lock className="w-3 h-3" /> Estado gestionado por Soporte TI
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Descripción original */}
                  <div className="space-y-1.5">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Descripción del Incidente / Solicitud
                    </h4>
                    <div className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80 text-sm text-slate-200 leading-relaxed whitespace-pre-wrap">
                      {safeDisplay(selectedTicket.description)}
                    </div>
                  </div>

                  {/* Hilo Cronológico de Comentarios */}
                  <div className="space-y-3">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center justify-between">
                      <span>Historial y Comunicación</span>
                      <span className="text-[11px] font-normal text-slate-500">
                        {
                          selectedTicket.comments.filter((c) => isAdmin || !c.isInternal).length
                        }{' '}
                        mensajes
                      </span>
                    </h4>

                    <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                      {selectedTicket.comments.filter((c) => isAdmin || !c.isInternal).length ===
                      0 ? (
                        <p className="text-xs text-slate-500 italic py-3 text-center">
                          Aún no hay respuestas en este ticket.
                        </p>
                      ) : (
                        selectedTicket.comments
                          .filter((c) => isAdmin || !c.isInternal)
                          .map((cmt) => (
                            <div
                              key={cmt.id}
                              className={`p-3 rounded-xl border text-xs space-y-1 ${
                                cmt.isInternal
                                  ? 'bg-amber-950/30 border-amber-800/70 text-amber-100'
                                  : cmt.isSystemEvent
                                  ? 'bg-slate-950/50 border-slate-800/70 text-slate-400 italic'
                                  : cmt.authorRole === 'ADMIN'
                                  ? 'bg-indigo-950/30 border-indigo-800/60 text-slate-200'
                                  : 'bg-slate-800/60 border-slate-700/70 text-slate-200'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-2">
                                  <span className="font-semibold text-white">
                                    {cmt.authorName}
                                  </span>
                                  <span
                                    className={`text-[10px] px-1.5 py-0.2 rounded font-medium ${
                                      cmt.authorRole === 'ADMIN'
                                        ? 'bg-indigo-900/80 text-indigo-300'
                                        : 'bg-slate-700 text-slate-300'
                                    }`}
                                  >
                                    {cmt.authorRole === 'ADMIN' ? 'Soporte TI' : 'Solicitante'}
                                  </span>
                                  {cmt.isInternal && (
                                    <span className="text-[10px] px-1.5 py-0.2 rounded bg-amber-900/90 text-amber-300 font-semibold">
                                      Solo Admins
                                    </span>
                                  )}
                                </div>
                                <span className="text-[10px] text-slate-500">
                                  {formatDateTime(cmt.createdAt)}
                                </span>
                              </div>
                              <p className="leading-relaxed whitespace-pre-wrap pt-0.5">
                                {safeDisplay(cmt.text)}
                              </p>
                            </div>
                          ))
                      )}
                    </div>

                    {/* Formulario de Respuesta */}
                    <form onSubmit={handleAddComment} className="pt-2 space-y-2.5">
                      <textarea
                        rows={2}
                        value={commentText}
                        onChange={(e) => setCommentText(e.target.value)}
                        placeholder={
                          isAdmin
                            ? 'Escribe una respuesta al usuario o una nota interna de diagnóstico...'
                            : 'Añade información adicional o responde al equipo de soporte...'
                        }
                        className="w-full p-3 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                      />

                      <div className="flex flex-wrap items-center justify-between gap-3">
                        {isAdmin ? (
                          <label className="inline-flex items-center gap-2 text-xs text-amber-300 cursor-pointer select-none">
                            <input
                              type="checkbox"
                              checked={isInternalNote}
                              onChange={(e) => setIsInternalNote(e.target.checked)}
                              className="rounded border-slate-700 bg-slate-900 text-amber-500 focus:ring-0"
                            />
                            <span>Marcar como Nota Interna (oculta para el solicitante)</span>
                          </label>
                        ) : (
                          <span className="text-[11px] text-slate-500">
                            Entrada sanitizada automáticamente contra XSS
                          </span>
                        )}

                        <button
                          type="submit"
                          disabled={!commentText.trim()}
                          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-semibold flex items-center gap-1.5 transition"
                        >
                          <Send className="w-3.5 h-3.5" />
                          <span>{isInternalNote ? 'Guardar Nota Interna' : 'Enviar Respuesta'}</span>
                        </button>
                      </div>
                    </form>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ====================================================================
            PESTAÑA 2: BITÁCORA DE AUDITORÍA DE SEGURIDAD (SOLO ADMIN)
           ==================================================================== */}
        {activeTab === 'audit' && isAdmin && (
          <div className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-xl font-bold text-white flex items-center gap-2">
                  <Activity className="w-5 h-5 text-amber-400" />
                  Registro de Auditoría y Eventos de Seguridad
                </h2>
                <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
                  Trazabilidad inmutable de autenticaciones, mutaciones RBAC e intentos bloqueados.
                </p>
              </div>
              <span className="text-xs bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-xl text-slate-300">
                Total eventos registrados: <strong>{auditLogs.length}</strong>
              </span>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="bg-slate-950 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                      <th className="py-3 px-4">Fecha / Hora</th>
                      <th className="py-3 px-4">Severidad</th>
                      <th className="py-3 px-4">Evento</th>
                      <th className="py-3 px-4">Actor (Rol)</th>
                      <th className="py-3 px-4">Detalle Técnico</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 text-xs">
                    {auditLogs.map((log) => (
                      <tr key={log.id} className="hover:bg-slate-800/40 transition">
                        <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                          {formatDateTime(log.timestamp)}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                              log.severity === 'CRITICAL'
                                ? 'bg-rose-950 text-rose-300 border-rose-700'
                                : log.severity === 'WARN'
                                ? 'bg-amber-950 text-amber-300 border-amber-700'
                                : 'bg-sky-950 text-sky-300 border-sky-800'
                            }`}
                          >
                            {log.severity}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono font-semibold text-slate-200 whitespace-nowrap">
                          {log.action}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="text-slate-200">{log.actorEmail}</div>
                          <div className="text-[10px] text-slate-500">{log.actorRole}</div>
                        </td>
                        <td className="py-3 px-4 text-slate-300">{log.details}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* ====================================================================
            PESTAÑA 3: ARQUITECTURA DE SEGURIDAD Y DESPLIEGUE AWS
           ==================================================================== */}
        {activeTab === 'architecture' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-xl font-bold text-white">
                Arquitectura Técnica y Parámetros de Seguridad Implementados
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
                Diseño de referencia para producción sobre AWS Amplify / Next.js + Cognito + DynamoDB.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-2.5">
                <div className="flex items-center gap-2.5 text-indigo-400 font-semibold text-sm">
                  <KeyRound className="w-5 h-5" />
                  <span>1. Autenticación Robusta y Control de Sesión</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Política estricta de contraseñas (mín. 8 caracteres, mayúscula, minúscula, número y
                  símbolo), almacenamiento mediante hash SHA-256 (sin texto plano), bloqueo temporal
                  contra ataques de fuerza bruta tras 4 intentos fallidos y expiración automática de
                  sesión tras 15 minutos de inactividad.
                </p>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-2.5">
                <div className="flex items-center gap-2.5 text-emerald-400 font-semibold text-sm">
                  <ShieldCheck className="w-5 h-5" />
                  <span>2. Control de Acceso RBAC y Prevención IDOR</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Separación estricta entre rol <code>USER</code> (principio de menor privilegio:
                  solo consulta y comenta sus propios tickets mediante verificación de{' '}
                  <code>ownerId</code>) y rol <code>ADMIN</code> (gestión global de estados,
                  prioridades y notas internas privadas).
                </p>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-2.5">
                <div className="flex items-center gap-2.5 text-amber-400 font-semibold text-sm">
                  <Terminal className="w-5 h-5" />
                  <span>3. Sanitización XSS y Validación de Esquemas</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Todas las entradas de usuario (asuntos, descripciones, comentarios, registros)
                  pasan por funciones de sanitización antes de persistirse, neutralizando etiquetas
                  HTML y vectores <code>javascript:</code> o manejadores de eventos inline.
                </p>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-2.5">
                <div className="flex items-center gap-2.5 text-sky-400 font-semibold text-sm">
                  <Server className="w-5 h-5" />
                  <span>4. Mapeo Directo a Servicios Administrados AWS</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  En el despliegue de AWS Amplify Gen 2: la autenticación mapea a{' '}
                  <strong>Amazon Cognito</strong> (User Pools + Grupos <code>Admin</code> /{' '}
                  <code>Users</code>), la persistencia a <strong>Amazon DynamoDB</strong> con
                  reglas de autorización por propietario (<code>allow.owner()</code>) y la auditoría
                  a <strong>Amazon CloudWatch Logs</strong>.
                </p>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* ======================================================================
          MODAL: CREAR NUEVO TICKET
         ====================================================================== */}
      {isNewTicketModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-lg w-full p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Plus className="w-5 h-5 text-indigo-400" />
                <h3 className="text-base font-bold text-white">Crear Nueva Solicitud / Ticket</h3>
              </div>
              <button
                type="button"
                onClick={() => setIsNewTicketModalOpen(false)}
                className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {ticketFormError && (
              <div className="p-3 rounded-xl bg-rose-950/80 border border-rose-800 text-rose-200 text-xs flex items-center gap-2">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
                <span>{ticketFormError}</span>
              </div>
            )}

            <form onSubmit={handleCreateTicket} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Asunto de la Solicitud *
                </label>
                <input
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="Ej. Error de permisos al acceder al servidor de archivos"
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                  required
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Categoría *
                  </label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value)}
                    className="w-full px-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                  >
                    {CATEGORIES.map((cat) => (
                      <option key={cat} value={cat}>
                        {cat}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Prioridad *
                  </label>
                  <select
                    value={newPriority}
                    onChange={(e) => setNewPriority(e.target.value)}
                    className="w-full px-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                  >
                    {PRIORITIES.map((pr) => (
                      <option key={pr} value={pr}>
                        {pr}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Descripción Detallada *
                </label>
                <textarea
                  rows={4}
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  placeholder="Describe qué ocurre, desde cuándo se presenta y qué impacto tiene en tu operación..."
                  className="w-full p-3.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                  required
                />
              </div>

              <div className="flex items-center justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setIsNewTicketModalOpen(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  className="px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shadow-lg shadow-indigo-950/50 transition"
                >
                  Registrar Ticket
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}