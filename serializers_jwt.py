# ======================================================================================
# serializers_jwt.py — Serializer personalizado para autenticación JWT
# ======================================================================================

from rest_framework_simplejwt.serializers import TokenObtainPairSerializer


class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    """
    Serializer personalizado para login con JWT usando email como campo de autenticación.
    Añade datos adicionales al token y a la respuesta JSON que recibe el frontend.
    """

    # Indicamos explícitamente que el campo de login es 'email' (no 'username')
    username_field = 'email'

    # ---------------------------------------------------------------------
    # Personalización de los CLAIMS dentro del token
    # ---------------------------------------------------------------------
    @classmethod
    def get_token(cls, user):
        """
        Permite agregar información adicional (claims) dentro del token JWT.
        """
        token = super().get_token(user)  # Token base de SimpleJWT

        # --- Claims personalizados ---
        token['email'] = user.email
        token['nombre'] = getattr(user, 'nombre', '')
        token['role'] = getattr(user, 'rol', '')  # ✅ mantenemos "role" consistente con frontend

        return token

    # ---------------------------------------------------------------------
    # Validación y estructura de la respuesta al iniciar sesión
    # ---------------------------------------------------------------------
    def validate(self, attrs):
        """
        Valida credenciales y construye la respuesta del login (tokens + datos extra).
        """
        # Permitir compatibilidad si el frontend envía 'username' accidentalmente
        if 'username' in attrs and 'email' not in attrs:
            attrs['email'] = attrs['username']

        # Llamamos a la validación base (autenticación con email + password)
        data = super().validate(attrs)

        # Si la autenticación fue correcta:
        # - self.user contiene el usuario autenticado
        # - data incluye 'refresh' y 'access'
        user = self.user

        # --- Añadimos datos extra al JSON que recibe el frontend ---
        data['email'] = user.email
        data['nombre'] = getattr(user, 'nombre', '')
        data['role'] = getattr(user, 'rol', '')  

        return data
