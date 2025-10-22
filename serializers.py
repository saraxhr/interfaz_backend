# ======================================================================================
# serializers.py — Serializadores para Usuario y manejo de contraseñas
# ======================================================================================

from rest_framework import serializers                                      # ← Base de serializers DRF
from django.contrib.auth import password_validation                         # ← Validadores de contraseñas de Django
from django.utils.translation import gettext_lazy as _                      # ← Traducciones (mensajes)
from .models import UsuarioPersonalizado                                    # ← Modelo de usuario

# --------------------------------------------------------------------------------------
# Serializador de Usuario (CRUD admin)
# --------------------------------------------------------------------------------------
class UsuarioSerializer(serializers.ModelSerializer):
    # Password solo para escritura (no se devuelve)
    password = serializers.CharField(write_only=True, required=False, min_length=8)

    class Meta:
        model = UsuarioPersonalizado
        # Exponemos flags de seguridad para que el admin pueda ver el estado
        fields = [
            'id', 'nombre', 'email', 'rol', 'is_active', 'last_login', 'password',
            'must_change_password', 'password_changed_at'
        ]
        read_only_fields = ['id', 'last_login', 'password_changed_at']

    # Crear usuario (admin)
    def create(self, validated_data):
        password = validated_data.pop('password', None)                     # ← Extraemos password si viene
        if not password:
            raise serializers.ValidationError({'password': 'Password is required.'})
        user = UsuarioPersonalizado(**validated_data)                       # ← Instanciamos
        user.set_password(password)                                         # ← Hasheamos
        user.save()                                                         # ← Guardamos
        return user

    # Actualizar usuario (admin)
    def update(self, instance, validated_data):
        password = validated_data.pop('password', None)                     # ← Sacamos password
        for attr, value in validated_data.items():                          # ← Actualizamos campos
            setattr(instance, attr, value)
        if password:                                                        # ← Si vino password
            instance.set_password(password)                                 # ← Re-hasheamos
        instance.save()                                                     # ← Guardamos
        return instance

# --------------------------------------------------------------------------------------
# Serializador de Cambio de Contraseña (usuario autenticado con JWT)
#   Endpoint: /api/auth/password/change/  (requiere Authorization: Bearer <token>)
#   Body: { "old_password": "...", "new_password": "..." }
# --------------------------------------------------------------------------------------
class PasswordChangeSerializer(serializers.Serializer):
    old_password = serializers.CharField(write_only=True)                   # ← Contraseña actual
    new_password = serializers.CharField(write_only=True)                   # ← Nueva contraseña

    def validate_old_password(self, value):
        user = self.context['request'].user                                 # ← Usuario autenticado
        if not user.check_password(value):                                  # ← Verificamos actual
            raise serializers.ValidationError(_('La contraseña actual no es correcta.'))
        return value

    def validate(self, attrs):
        user = self.context['request'].user                                 # ← Usuario para validadores
        new_password = attrs.get('new_password')
        if new_password == attrs.get('old_password'):                       # ← Evitar igualdad
            raise serializers.ValidationError({'new_password': _('La nueva contraseña debe ser diferente a la actual.')})
        password_validation.validate_password(password=new_password, user=user)  # ← Validadores Django
        return attrs

    def save(self, **kwargs):
        user = self.context['request'].user                                 # ← Usuario autenticado
        new_password = self.validated_data['new_password']                  # ← Nueva pass
        user.set_password(new_password)                                     # ← Set + hash
        user.must_change_password = False                                   # ← Limpiamos flag
        user.mark_password_changed()                                        # ← Timestamp de cambio
        user.save()                                                         # ← Persistimos
        return user

# --------------------------------------------------------------------------------------
# Serializador de Cambio DIRECTO con credenciales (SIN login/JWT)
#   Endpoint: /api/auth/password/change-direct/
#   Body: { "email": "...", "old_password": "...", "new_password": "..." }
#   Lógica: identifica al usuario por email, verifica old_password y cambia a new_password.
# --------------------------------------------------------------------------------------
class PasswordDirectChangeSerializer(serializers.Serializer):
    email = serializers.EmailField()                                        # ← Email del usuario
    old_password = serializers.CharField(write_only=True)                   # ← Contraseña actual
    new_password = serializers.CharField(write_only=True)                   # ← Nueva contraseña

    def validate(self, attrs):
        email = (attrs.get('email') or '').strip().lower()                 # ← Normalizamos email
        old_password = attrs.get('old_password')                            # ← Actual
        new_password = attrs.get('new_password')                            # ← Nueva

        try:
            user = UsuarioPersonalizado.objects.get(email__iexact=email)    # ← Buscamos (case-insensitive)
        except UsuarioPersonalizado.DoesNotExist:
            # Mensaje genérico para no revelar si existe o no
            raise serializers.ValidationError(_('Credenciales inválidas.'))

        if not user.is_active:                                              # ← Usuario debe estar activo
            raise serializers.ValidationError(_('Usuario inactivo.'))

        if not user.check_password(old_password):                           # ← Verificamos actual
            raise serializers.ValidationError({'old_password': _('La contraseña actual no es correcta.')})

        if old_password == new_password:                                    # ← Evitar igualdad
            raise serializers.ValidationError({'new_password': _('La nueva contraseña debe ser diferente a la actual.')})

        password_validation.validate_password(password=new_password, user=user)  # ← Validadores Django

        attrs['user'] = user                                                # ← Inyectamos user para save()
        return attrs

    def save(self, **kwargs):
        user = self.validated_data['user']                                  # ← Usuario ya validado
        new_password = self.validated_data['new_password']                  # ← Nueva pass
        user.set_password(new_password)                                     # ← Set + hash
        user.must_change_password = False                                   # ← Limpiamos flag
        user.mark_password_changed()                                        # ← Timestamp de cambio
        user.save()                                                         # ← Guardamos
        return user
    
# --------------------------------------------------------------------------------------
# Serializador para registros de login
# --------------------------------------------------------------------------------------
from .models import LoginRecord, UserStatistic

class LoginRecordSerializer(serializers.ModelSerializer):
    usuario = serializers.StringRelatedField()

    class Meta:
        model = LoginRecord
        fields = ['usuario', 'timestamp']

# --------------------------------------------------------------------------------------
# Serializador para estadísticas de uso
# --------------------------------------------------------------------------------------
class UserStatisticSerializer(serializers.ModelSerializer):
    usuario = serializers.StringRelatedField()

    class Meta:
        model = UserStatistic
        fields = ['usuario', 'total_time']
