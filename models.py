# ======================================================================================
# models.py — Modelo de usuario personalizado con flags de seguridad para contraseñas
# ======================================================================================

from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin  # ← Clases base para modelo de usuario
from django.db import models                                                                 # ← Campos de modelo
from django.utils import timezone                                                            # ← Para timestamps seguros (aware)

# --------------------------------------------------------------------------------------
# UsuarioManager — gestor para crear usuarios y superusuarios con email como username
# --------------------------------------------------------------------------------------
class UsuarioManager(BaseUserManager):
    def create_user(self, email, nombre, password=None, rol='student', **extra_fields):
        """
        Crea un usuario normal.
        - Normaliza email.
        - Setea contraseña con hashing.
        - Por defecto el rol es 'student'.
        """
        if not email:                                                                       # ← Validación: email requerido
            raise ValueError('El usuario debe tener un correo electrónico')                 # ← Error claro si falta email
        email = self.normalize_email(email)                                                 # ← Normaliza (lowercase, etc.)
        user = self.model(email=email, nombre=nombre, rol=rol, **extra_fields)             # ← Instancia sin guardar
        user.set_password(password)                                                         # ← Hashea la contraseña
        user.save(using=self._db)                                                           # ← Guarda en la BD
        return user                                                                         # ← Retorna el usuario creado

    def create_superuser(self, email, nombre, password, **extra_fields):
        """
        Crea un superusuario (admin completo).
        - Fuerza is_staff e is_superuser a True.
        - Asigna rol 'admin' por consistencia.
        """
        extra_fields.setdefault('is_staff', True)                                           # ← Flag para acceder al admin
        extra_fields.setdefault('is_superuser', True)                                       # ← Todos los permisos
        return self.create_user(email, nombre, password, rol='admin', **extra_fields)       # ← Reutiliza create_user


# --------------------------------------------------------------------------------------
# UsuarioPersonalizado —  modelo de usuario principal
# --------------------------------------------------------------------------------------
class UsuarioPersonalizado(AbstractBaseUser, PermissionsMixin):
    """
    Modelo de usuario que usa 'email' como identificador (USERNAME_FIELD).
    Incluye:
      - nombre y rol
      - flags estándar (is_active, is_staff)
      - flags de seguridad para contraseñas:
          * must_change_password: obliga a cambiar la contraseña al iniciar sesión
          * password_changed_at: fecha/hora del último cambio de contraseña
    """

    # ------------------------------
    # Definición de roles permitidos
    # ------------------------------
    ROLES = [
        ('admin', 'Administrador'),                                                         # ← Admin (gestiona sistema)
        ('student', 'Estudiante'),                                                          # ← Estudiante (acceso limitado)
        ('researcher', 'Investigador'),                                                     # ← Investigador (acceso medio)
    ]

    # ------------------------------
    # Campos base del usuario
    # ------------------------------
    email = models.EmailField(unique=True)                                                  # ← Identificador único (login)
    nombre = models.CharField(max_length=100)                                               # ← Nombre legible
    rol = models.CharField(max_length=20, choices=ROLES, default='student')                 # ← Rol con choices

    # ------------------------------
    # Flags estándar de Django
    # ------------------------------
    is_active = models.BooleanField(default=True)                                           # ← Usuario activo/inactivo
    is_staff = models.BooleanField(default=False)                                           # ← Acceso al admin de Django

    # ------------------------------
    # Flags de seguridad de contraseñas
    # ------------------------------
    must_change_password = models.BooleanField(                                             # ← Forzar cambio de contraseña
        default=False,                                                                      #    por defecto desactivado;
        help_text=(                                                                         #    el admin puede activarlo
            'Si está activo, el usuario deberá cambiar su contraseña la próxima vez que inicie sesión.'
        )
    )
    password_changed_at = models.DateTimeField(                                             # ← Último cambio de contraseña
        null=True,                                                                          #    puede ser nulo al inicio
        blank=True,                                                                         #    permite formulario vacío
        help_text='Fecha y hora del último cambio de contraseña.'
    )

    # ------------------------------
    # Configuración para Django auth
    # ------------------------------
    USERNAME_FIELD = 'email'                                                                # ← Usamos email como username
    REQUIRED_FIELDS = ['nombre']                                                            # ← Campos extra requeridos (al crear via createsuperuser)

    # ------------------------------
    # Manager custom
    # ------------------------------
    objects = UsuarioManager()                                                              # ← Conecta nuestro manager

    # ------------------------------
    # Métodos útiles
    # ------------------------------
    def __str__(self):
        """
        Representación legible del usuario (para admin, logs, etc.).
        """
        return f"{self.nombre} ({self.email})"                                              # ← Ej: "Paula (paula@uvg.edu.gt)"

    def mark_password_changed(self):
        """
        Marca el timestamp de cambio de contraseña a 'ahora' (timezone-aware).
        Este helper es llamado desde los serializers/views de cambio/reset.
        """
        self.password_changed_at = timezone.now()                                           # ← Guarda fecha/hora actual


# ---------------------------------------------------------------------
# Registro de Logins (para estadísticas)
# ---------------------------------------------------------------------
class LoginRecord(models.Model):
    usuario = models.ForeignKey(UsuarioPersonalizado, on_delete=models.CASCADE)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.usuario.email} - {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}"

# ---------------------------------------------------------------------
# Tiempo total de uso del sistema
# ---------------------------------------------------------------------
class UserStatistic(models.Model):
    usuario = models.OneToOneField(UsuarioPersonalizado, on_delete=models.CASCADE)
    total_time = models.FloatField(default=0.0)  # minutos acumulados

    def __str__(self):
        return f"{self.usuario.email}: {self.total_time:.1f} min"
    

# ---------------------------------------------------------------------
# Sesiones de usuario (para medir duración real)
# ---------------------------------------------------------------------
class UserSession(models.Model):
    usuario = models.ForeignKey(UsuarioPersonalizado, on_delete=models.CASCADE)
    start_time = models.DateTimeField(auto_now_add=True)    # inicio de sesión
    end_time = models.DateTimeField(null=True, blank=True)  # cierre (logout)
    duration = models.FloatField(default=0.0)               # duración en minutos

    def close(self):
        """Cierra la sesión y calcula duración."""
        from django.utils import timezone
        if not self.end_time:
            self.end_time = timezone.now()
            delta = self.end_time - self.start_time
            self.duration = delta.total_seconds() / 60.0
            self.save()
        return self.duration

    def __str__(self):
        return f"{self.usuario.email} - {self.duration:.1f} min"

