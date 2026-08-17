from typing import NotRequired, TypedDict

from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.request import Request
from rest_framework.response import Response

from sentry.api.api_owners import ApiOwner
from sentry.api.api_publish_status import ApiPublishStatus
from sentry.api.base import Endpoint, control_silo_endpoint
from sentry.api.helpers.auth import get_auth_success_payload
from sentry.api.serializers.models.auth import (
    AuthMfaChallengeSerializer,
    AuthMfaRequiredSerializer,
    AuthSuccessSerializer,
    serialize_activation,
    serialize_auth_mfa_required,
)
from sentry.auth.authenticators.base import (
    ActivationChallengeResult,
    ActivationMessageResult,
    ActivationRateLimited,
    AuthenticatorInterface,
)
from sentry.users.models.authenticator import Authenticator
from sentry.users.models.user import User
from sentry.utils import auth
from sentry.web.frontend.twofactor import is_rate_limited


class AuthWebAuthnResponse(TypedDict):
    keyHandle: str
    clientData: str
    authenticatorData: str
    signatureData: str


class AuthTwoFactorRequest(TypedDict):
    method: str
    otp: NotRequired[str]
    response: NotRequired[AuthWebAuthnResponse]


class AuthWebAuthnResponseSerializer(serializers.Serializer[AuthWebAuthnResponse]):
    keyHandle = serializers.CharField()
    clientData = serializers.CharField()
    authenticatorData = serializers.CharField()
    signatureData = serializers.CharField()


class AuthTwoFactorRequestSerializer(serializers.Serializer[AuthTwoFactorRequest]):
    method = serializers.CharField(max_length=20)
    otp = serializers.CharField(max_length=20, required=False, trim_whitespace=False)
    response = AuthWebAuthnResponseSerializer(required=False)

    def validate(self, attrs: AuthTwoFactorRequest) -> AuthTwoFactorRequest:
        has_otp = "otp" in attrs
        has_response = "response" in attrs
        if has_otp == has_response:
            raise serializers.ValidationError("Provide either an OTP or a challenge response.")
        return attrs


class AuthTwoFactorChallengeRequest(TypedDict):
    method: str


class AuthTwoFactorChallengeRequestSerializer(
    serializers.Serializer[AuthTwoFactorChallengeRequest]
):
    method = serializers.CharField(max_length=20)


def get_pending_interface(
    request: Request, method: str
) -> tuple[User | None, AuthenticatorInterface | None]:
    user = auth.get_pending_2fa_user(request)
    if user is None:
        return None, None

    interfaces = Authenticator.objects.all_interfaces_for_user(user)
    interface = next(
        (interface for interface in interfaces if interface.interface_id == method), None
    )
    return user, interface


@extend_schema(tags=["Users"])
@control_silo_endpoint
class AuthTwoFactorEndpoint(Endpoint):
    publish_status = {
        "GET": ApiPublishStatus.PRIVATE,
        "POST": ApiPublishStatus.PRIVATE,
    }
    owner = ApiOwner.FOUNDATIONS
    permission_classes = ()

    @extend_schema(
        operation_id="Get available methods for a pending two-factor authentication login",
        responses={200: AuthMfaRequiredSerializer},
    )
    def get(self, request: Request) -> Response:
        user = auth.get_pending_2fa_user(request)
        if user is None:
            return Response(
                {"detail": "No two-factor authentication request is active"}, status=404
            )

        interfaces = Authenticator.objects.all_interfaces_for_user(user)
        return Response(
            serialize_auth_mfa_required(user, [interface.interface_id for interface in interfaces])
        )

    @extend_schema(
        operation_id="Complete a pending two-factor authentication login",
        request=AuthTwoFactorRequestSerializer,
        responses={200: AuthSuccessSerializer},
    )
    def post(self, request: Request) -> Response:
        serializer = AuthTwoFactorRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        user, interface = get_pending_interface(request, serializer.validated_data["method"])
        if user is None:
            return Response({"detail": "No pending two-factor authentication"}, status=401)
        if interface is None:
            return Response({"detail": "Unsupported two-factor authentication method"}, status=400)

        if is_rate_limited(user.id):
            return Response(
                {"detail": "Too many two-factor authentication attempts"},
                status=429,
            )

        if "otp" in serializer.validated_data:
            if not interface.can_validate_otp:
                return Response(
                    {"detail": "Unsupported two-factor authentication method"}, status=400
                )
            is_valid = interface.validate_otp(serializer.validated_data["otp"])
        elif "response" in serializer.validated_data:
            is_valid = interface.validate_response(
                request, None, serializer.validated_data["response"]
            )
        else:
            is_valid = False

        if not is_valid:
            return Response({"detail": "Invalid two-factor authentication response"}, status=400)

        if not auth.login(request, user, passed_2fa=True):
            return Response({"detail": "Unable to complete authentication"}, status=400)

        assert interface.authenticator is not None
        interface.authenticator.mark_used()

        return Response(get_auth_success_payload(request, user))


@extend_schema(tags=["Users"])
@control_silo_endpoint
class AuthTwoFactorChallengeEndpoint(Endpoint):
    publish_status = {
        "POST": ApiPublishStatus.PRIVATE,
    }
    owner = ApiOwner.FOUNDATIONS
    permission_classes = ()

    @extend_schema(
        operation_id="Activate a two-factor authentication challenge",
        request=AuthTwoFactorChallengeRequestSerializer,
        responses={200: AuthMfaChallengeSerializer},
    )
    def post(self, request: Request) -> Response:
        serializer = AuthTwoFactorChallengeRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        user, interface = get_pending_interface(request, serializer.validated_data["method"])
        if user is None:
            return Response({"detail": "No pending two-factor authentication"}, status=401)

        if interface is None or not interface.requires_activation:
            return Response(
                {"detail": "Authentication method does not require a challenge"}, status=400
            )

        try:
            activation = interface.activate(request)
        except ActivationRateLimited:
            return Response(
                {"detail": "Too many authentication challenge attempts"},
                status=429,
            )

        if isinstance(activation, ActivationMessageResult) and activation.type == "error":
            return Response({"detail": "Unable to activate authentication challenge"}, status=503)
        if not isinstance(activation, (ActivationChallengeResult, ActivationMessageResult)):
            return Response({"detail": "Unable to activate authentication challenge"}, status=500)

        try:
            response = serialize_activation(interface.interface_id, activation, user)
        except ValueError:
            return Response({"detail": "Unsupported authentication challenge"}, status=400)
        return Response(response)
