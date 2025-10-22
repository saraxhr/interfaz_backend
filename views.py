# ======================================================================================
# views.py — Vistas de autenticación/usuarios y cambio de contraseña
# ======================================================================================

# === Librerías base de Django ===
from django.contrib.auth import authenticate
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json

# === Django REST Framework ===
from rest_framework import viewsets, permissions
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework.views import APIView

# === Modelos y serializadores ===
from .models import UsuarioPersonalizado, LoginRecord, UserStatistic
from .serializers import (
    UsuarioSerializer,
    PasswordChangeSerializer,          # ← Cambio con JWT
    PasswordDirectChangeSerializer,    # ← Cambio directo con credenciales
    LoginRecordSerializer,             # ← Serializador de logins
    UserStatisticSerializer,           # ← Serializador de estadísticas
)
from .serializers_jwt import CustomTokenObtainPairSerializer

# === JWT Login View ===
from rest_framework_simplejwt.views import TokenObtainPairView

# === Utilidades ===
from datetime import datetime
from django.utils import timezone  #para obtener fecha local del servidor
from .models import UserSession, UserStatistic
from copy import deepcopy

# ---------------------------------------------------------------------
# LOGIN SIMPLE (correo + contraseña sin token, útil para pruebas)
# ---------------------------------------------------------------------
@csrf_exempt
def login_view(request):
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            email = data.get('email', '').strip().lower()
            password = data.get('password', '').strip()

            if not email or not password:
                return JsonResponse({'error': 'Correo y contraseña son obligatorios.'}, status=400)

            user = authenticate(request, email=email, password=password)

            if user is None:
                return JsonResponse({'error': 'Credenciales inválidas.'}, status=401)

            if not user.is_active:
                return JsonResponse({'error': 'Usuario inactivo.'}, status=403)

            # --- Registrar login manual ---
            LoginRecord.objects.create(usuario=user)
            UserStatistic.objects.get_or_create(usuario=user)

            return JsonResponse({
                'mensaje': 'Inicio de sesión exitoso',
                'nombre': user.nombre,
                'email': user.email,
                'role': getattr(user, 'rol', None),  # Cambiado a "role"
            })

        except json.JSONDecodeError:
            return JsonResponse({'error': 'Formato de datos inválido.'}, status=400)

    return JsonResponse({'error': 'Método no permitido.'}, status=405)


# ---------------------------------------------------------------------
#   LOGIN CON JWT PERSONALIZADO
#   Registra automáticamente el login y crea UserStatistic si no existe.
# ---------------------------------------------------------------------
class CustomLoginView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer

    def post(self, request, *args, **kwargs):
        """
        Sobrescribir POST para registrar el login después de un JWT válido.
        """
        response = super().post(request, *args, **kwargs)

        # Si el login fue exitoso, registramos el evento
        if response.status_code == 200:
            email = request.data.get('email')
            try:
                user = UsuarioPersonalizado.objects.get(email=email)
                # --- Cerrar sesiones abiertas previas ---
                UserSession.objects.filter(usuario=user, end_time__isnull=True).update(end_time=timezone.now())

                # --- Calcular duración de las cerradas y actualizar estadísticas ---
                for session in UserSession.objects.filter(usuario=user, end_time__isnull=False, duration=0):
                    delta = session.end_time - session.start_time
                    duration = delta.total_seconds() / 60.0
                    session.duration = duration
                    session.save()

                    stat, _ = UserStatistic.objects.get_or_create(usuario=user)
                    stat.total_time += duration
                    stat.save()
               

                # --- Registrar nuevo login ---
                LoginRecord.objects.create(usuario=user)
                # --- Crear nueva sesión activa ---
                UserSession.objects.create(usuario=user)









           


                # Enriquecer la respuesta para que incluya "role"
                if isinstance(response.data, dict):
                    response.data['role'] = getattr(user, 'rol', '')

            except UsuarioPersonalizado.DoesNotExist:
                pass

        return response


# ---------------------------------------------------------------------
# API: CRUD COMPLETO DE USUARIOS (solo admin)
# ---------------------------------------------------------------------
class IsAdmin(permissions.BasePermission):
    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False
        rol = str(getattr(user, 'rol', '') or '').strip().lower()
        return (
            getattr(user, 'is_staff', False)
            or getattr(user, 'is_superuser', False)
            or rol == 'admin'
            or rol == 'administrador'
        )


class UsuarioViewSet(viewsets.ModelViewSet):
    queryset = UsuarioPersonalizado.objects.all().order_by("id")
    serializer_class = UsuarioSerializer
    permission_classes = [IsAuthenticated, IsAdmin]


# ---------------------------------------------------------------------
# API: OBTENER EL USUARIO AUTENTICADO
# ---------------------------------------------------------------------
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def mi_perfil(request):
    usuario = request.user
    return Response({
        'id': usuario.id,
        'nombre': getattr(usuario, 'nombre', ''),
        'email': getattr(usuario, 'email', ''),
        'role': getattr(usuario, 'rol', ''),  # ✅ Cambiado a "role"
        'activo': usuario.is_active,
        'ultimo_acceso': usuario.last_login,
        'must_change_password': getattr(usuario, 'must_change_password', False),
        'password_changed_at': getattr(usuario, 'password_changed_at', None),
    })


# ---------------------------------------------------------------------
# API: CAMBIO DE CONTRASEÑA (USUARIO AUTENTICADO, requiere JWT)
# ---------------------------------------------------------------------
class ChangePasswordView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = PasswordChangeSerializer(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({
            'detail': 'Tu contraseña fue actualizada correctamente.'
        }, status=200)


# ---------------------------------------------------------------------
#  API: CAMBIO DIRECTO CON CREDENCIALES (SIN JWT)
# ---------------------------------------------------------------------
class ChangePasswordWithCredentialsView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = PasswordDirectChangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({
            'detail': 'Tu contraseña fue actualizada correctamente. Ya puedes iniciar sesión con tu nueva contraseña.'
        }, status=200)


# ---------------------------------------------------------------------
# API: LISTADO DE LOGINS (para Dashboard)
# ---------------------------------------------------------------------
class LoginRecordListView(APIView):
    permission_classes = [IsAuthenticated, IsAdmin]

    def get(self, request):
        today = timezone.localdate()  #  obtiene la fecha “hoy” en TZ configurada (America/Guatemala)
        registros = LoginRecord.objects.filter(timestamp__date=today).order_by('-timestamp')  # solo los de hoy (fecha local)
        serializer = LoginRecordSerializer(registros, many=True)
        return Response(serializer.data)


# ---------------------------------------------------------------------
#  API: LISTADO DE ESTADÍSTICAS DE USO (para Dashboard)
# ---------------------------------------------------------------------
class UserStatisticListView(APIView):
    permission_classes = [IsAuthenticated, IsAdmin]

    def get(self, request):
        updated_stats = []
        for stat in UserStatistic.objects.all():
            active_sessions = UserSession.objects.filter(usuario=stat.usuario, end_time__isnull=True)
            total_extra = sum((timezone.now() - s.start_time).total_seconds() / 60.0 for s in active_sessions)
            clone = deepcopy(stat)
            clone.total_time = stat.total_time + total_extra
            updated_stats.append(clone)
        serializer = UserStatisticSerializer(updated_stats, many=True)
        return Response(serializer.data)


# ---------------------------------------------------------------------
# API: LOGOUT (cierra sesión y actualiza tiempo de uso)
# ---------------------------------------------------------------------
class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        
       

        # Buscar la última sesión abierta del usuario
        session = UserSession.objects.filter(usuario=user, end_time__isnull=True).order_by('-start_time').first()

        if session:
            duration = session.close()
            # Sumar al total acumulado
            stat, _ = UserStatistic.objects.get_or_create(usuario=user)
            stat.total_time += duration
            stat.save()
        else:
            duration = 0.0

        return Response({
            'detail': f'Sesión cerrada. Duración: {duration:.1f} minutos.'
        }, status=200)
