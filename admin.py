# ======================================================================================
# admin.py — Registro del usuario personalizado en el admin con campos de seguridad
# ======================================================================================

from django.contrib import admin                               # ← Utilidades del admin de Django
from django.contrib.auth.admin import UserAdmin                # ← Admin base para modelos de usuario
from .models import UsuarioPersonalizado                       # ← Nuestro modelo de usuario

@admin.register(UsuarioPersonalizado)                          # ← Registra el modelo en el admin
class UsuarioAdmin(UserAdmin):                                 # ← Extiende UserAdmin para personalizar pantallas
    model = UsuarioPersonalizado                               # ← Admin apuntando a nuestro modelo

    # ----------------------------------------------------------------------------------
    # Listado de usuarios (tabla principal)
    # ----------------------------------------------------------------------------------
    list_display = (                                           # Columnas visibles
        'email',                                               #    Identificador
        'nombre',                                              #    Nombre
        'rol',                                                 #    Rol de plataforma
        'is_active',                                           #    Estado activo/inactivo
        'is_staff',                                            #    Acceso a admin Django
        'must_change_password',                                #    requiere cambio de contraseña
        'password_changed_at',                                 #    última actualización de contraseña
    )
    list_filter = (                                            # Filtros laterales
        'rol',
        'is_active',
        'is_staff',
        'is_superuser',
        'groups',
        'must_change_password',                                # ← Filtrar por usuarios obligados a cambiar
    )
    ordering = ('email',)                                      # ← Orden por email
    search_fields = ('email', 'nombre')                        # ← Búsqueda

    # ----------------------------------------------------------------------------------
    # Edición de un usuario existente (formulario de detalle)
    # ----------------------------------------------------------------------------------
    fieldsets = (                                              # ← Secciones del formulario de edición
        (None, { 'fields': ('email', 'password') }),           #    Credenciales
        ('Información personal', { 'fields': ('nombre', 'rol') }),
        ('Permisos', {
            'fields': ('is_active', 'is_staff', 'is_superuser', 'groups', 'user_permissions')
        }),
        ('Seguridad', {                                        #    (NUEVA) Sección de seguridad
            'fields': ('must_change_password', 'password_changed_at')
        }),
        ('Fechas importantes', { 'fields': ('last_login',) }),
    )

    # ----------------------------------------------------------------------------------
    # Creación de un usuario nuevo (formulario de "Add")
    # ----------------------------------------------------------------------------------
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': (
                'email',
                'nombre',
                'rol',
                'password1', 'password2',
                'is_active', 'is_staff',
                'must_change_password',                       # ← Permite forzar cambio desde la creación
            ),
        }),
    )

    # ----------------------------------------------------------------------------------
    # Campos de solo lectura y widgets
    # ----------------------------------------------------------------------------------
    readonly_fields = ('last_login', 'password_changed_at')    # ← No editable manualmente
    filter_horizontal = ('groups', 'user_permissions',)        # ← Mejor UI para grupos/permisos
