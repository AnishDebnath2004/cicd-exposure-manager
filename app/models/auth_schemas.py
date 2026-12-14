from __future__ import annotations

import re
from datetime import datetime
from typing import Optional, List, Literal, Any, Dict
from pydantic import BaseModel, Field, field_validator, model_validator, ConfigDict

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


class UserSignupRequest(BaseModel):
    """Payload for user registration."""
    email: str = Field(..., description="User email address")
    password: str = Field(..., min_length=8, description="Password (at least 8 characters)")
    full_name: Optional[str] = Field(None, description="User full name or display name")
    organization: Optional[str] = Field(None, description="Organization or team name")
    role: Literal["developer", "user", "admin"] = Field("developer", description="User role: 'developer', 'user', or 'admin'")
    preferred_domain: Optional[str] = Field("domain_01", description="Preferred development domain (e.g. domain_01, domain_02, domain_03)")

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not EMAIL_REGEX.match(v):
            raise ValueError("Invalid email format")
        return v


class UserLoginRequest(BaseModel):
    """Payload for user login."""
    email: str = Field(..., description="User email address")
    password: str = Field(..., description="User password")
    required_role: Optional[Literal["admin", "developer", "user"]] = Field(
        None, description="Enforce that the authenticating account matches this specific role"
    )

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not EMAIL_REGEX.match(v):
            raise ValueError("Invalid email format")
        return v


class UserResponse(BaseModel):
    """Public user profile returned to client."""
    model_config = ConfigDict(extra="ignore")
    id: str
    email: str
    full_name: Optional[str] = None
    organization: Optional[str] = None
    role: str = "developer"
    preferred_domain: Optional[str] = "domain_01"
    token_version: int = 1
    created_at: datetime
    last_login_at: Optional[datetime] = None
    scan_count: int = 0
    mfa_enabled: bool = False
    email_verified: bool = True


class AuthTokenResponse(BaseModel):
    """Response returned upon successful login/signup, or when MFA/email confirmation is required."""
    model_config = ConfigDict(extra="ignore")
    access_token: Optional[str] = None
    token_type: str = "bearer"
    expires_in_seconds: int = 86400 * 7  # 7 days
    user: Optional[UserResponse] = None
    mfa_required: bool = False
    mfa_enrollment_required: bool = False
    mfa_token: Optional[str] = None
    email_verification_required: bool = False
    verification_token: Optional[str] = None
    verification_code: Optional[str] = None
    verification_link: Optional[str] = None
    message: Optional[str] = None


class UserProfileUpdateRequest(BaseModel):
    """Payload for updating user profile information."""
    full_name: Optional[str] = Field(None, description="User full or display name")
    organization: Optional[str] = Field(None, description="Organization or team name")
    preferred_domain: Optional[str] = Field(None, description="Preferred development domain")


class PasswordChangeRequest(BaseModel):
    """Payload for changing password."""
    current_password: str = Field(..., description="Existing account password")
    new_password: str = Field(..., min_length=8, description="New password (minimum 8 characters)")


class AccountDeleteRequest(BaseModel):
    """Payload for permanent self-service account deletion."""
    password: str = Field(..., min_length=1, description="Current account password for confirmation")
    mfa_code: Optional[str] = Field(None, description="6-digit TOTP or recovery code if MFA is enabled")


class UserRoleUpdateRequest(BaseModel):
    """Payload for updating a user's role and domain delegation (Admin only)."""
    role: Literal["admin", "developer", "user"] = Field(..., description="Target role: 'admin', 'developer', or 'user'")
    preferred_domain: Optional[str] = Field(None, description="Preferred domain delegation: 'domain_01', 'domain_02', or 'domain_03'")


class AdminCreateUserRequest(BaseModel):
    """Payload for an admin provisioning a new user/admin directly."""
    email: str = Field(..., description="User email address")
    password: str = Field(..., min_length=8, description="Initial account password")
    full_name: Optional[str] = Field(None, description="User full name")
    organization: Optional[str] = Field(None, description="Organization or team name")
    role: Literal["admin", "developer", "user"] = Field("admin", description="Assigned role: 'admin', 'developer', or 'user'")
    preferred_domain: Optional[str] = Field("domain_01", description="Preferred domain")

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not EMAIL_REGEX.match(v):
            raise ValueError("Invalid email format")
        return v


class UserListResponse(BaseModel):
    """Admin response containing list of all registered users."""
    total: int
    users: List[UserResponse]


# ==============================================================
# Multi-Factor Authentication (MFA / 2FA) Schemas
# ==============================================================
class MfaSetupResponse(BaseModel):
    """Response returned when initiating TOTP MFA enrollment."""
    model_config = ConfigDict(extra="ignore")
    secret: str = Field(..., description="Base32 TOTP secret key for manual entry")
    otpauth_uri: str = Field(..., description="Standard otpauth:// URI for authenticator apps")
    totp_uri: Optional[str] = Field(None, description="Standard otpauth:// URI for authenticator apps (alias for frontend compatibility)")
    recovery_codes: List[str] = Field(..., description="List of single-use emergency recovery codes")

    @model_validator(mode="before")
    @classmethod
    def populate_uri_aliases(cls, data: Any) -> Any:
        if isinstance(data, dict):
            uri = data.get("otpauth_uri") or data.get("totp_uri")
            if uri:
                data["otpauth_uri"] = uri
                data["totp_uri"] = uri
        return data


class MfaEnableRequest(BaseModel):
    """Payload to confirm TOTP code and enable MFA."""
    secret: str = Field(..., description="The base32 secret provided during setup")
    code: str = Field(..., min_length=6, max_length=6, description="6-digit TOTP verification code from authenticator app")
    recovery_codes: Optional[List[str]] = Field(default=None, description="Recovery codes provided during setup")


class MfaDisableRequest(BaseModel):
    """Payload to disable MFA for an account."""
    password: str = Field(..., description="Current account password for confirmation")
    code: Optional[str] = Field(None, description="6-digit TOTP code or backup recovery code")


class MfaVerifyRequest(BaseModel):
    """Payload to verify MFA challenge during login."""
    mfa_token: str = Field(..., description="Temporary signed challenge token received during initial login")
    code: str = Field(..., description="6-digit TOTP code or 8-character recovery code")


class MfaStatusResponse(BaseModel):
    """MFA status and governance statistics for admin section."""
    mfa_enabled: bool = False
    recovery_codes_remaining: int = 0
    enforce_admin_mfa: bool = False
    enforce_all_users_mfa: bool = False
    total_users_enrolled: int = 0
    total_users_count: int = 0
    adoption_percentage: float = 0.0
    metrics: Optional[Dict[str, Any]] = None


class MfaPolicyUpdateRequest(BaseModel):
    """Admin payload to update platform-wide MFA policies."""
    enforce_admin_mfa: bool = Field(False, description="Require all administrators to enroll in MFA")
    enforce_all_users_mfa: bool = Field(False, description="Require all developers and users to enroll in MFA")


class UserScansResponse(BaseModel):
    """Scans performed by a specific user for admin inspection."""
    user_id: str
    email: str
    full_name: Optional[str] = None
    total_scans: int
    scans: List[Any] = []


# ==============================================================
# Password Reset / Forgot Password Schemas
# ==============================================================
class PasswordResetRequest(BaseModel):
    """Payload to request a password reset code."""
    email: str = Field(..., description="Registered account email address")
    role: Optional[Literal["admin", "developer", "user"]] = Field(
        None, description="Account role ('admin' or 'user'/'developer')"
    )

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not EMAIL_REGEX.match(v):
            raise ValueError("Invalid email format")
        return v


class PasswordResetRequestResponse(BaseModel):
    """Response returned after password reset request."""
    model_config = ConfigDict(extra="ignore")
    status: str = "success"
    message: str
    reset_token: str
    reset_code: Optional[str] = None  # Included for immediate UI verification/dev mode
    email: str
    role: Optional[str] = None
    mfa_required: bool = False


class PasswordResetConfirmRequest(BaseModel):
    """Payload to verify reset code and set a new password."""
    reset_token: str = Field(..., description="Temporary signed reset token")
    code: str = Field(..., min_length=4, max_length=12, description="Verification code")
    new_password: str = Field(..., min_length=8, description="New account password (min 8 characters)")
    confirm_password: Optional[str] = Field(None, description="Password confirmation")
    mfa_code: Optional[str] = Field(None, description="Optional TOTP or recovery code if MFA enabled")

    @model_validator(mode="after")
    def check_passwords_match(self) -> PasswordResetConfirmRequest:
        if self.confirm_password is not None and self.new_password != self.confirm_password:
            raise ValueError("New password and confirmation password do not match")
        return self


class EmailVerificationConfirmRequest(BaseModel):
    """Payload to confirm user email via 6-digit verification code or clickable confirmation link token."""
    verification_token: Optional[str] = Field(None, description="Challenge token bound to 6-digit email verification code")
    code: Optional[str] = Field(None, min_length=4, max_length=12, description="6-digit verification code from confirmation email")
    token: Optional[str] = Field(None, description="Single-use signed verification link token from confirmation email")


class EmailVerificationResendRequest(BaseModel):
    """Payload to resend an account confirmation email."""
    verification_token: Optional[str] = Field(None, description="Pending email verification challenge token")
    email: Optional[str] = Field(None, description="Registered email address awaiting confirmation")

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.strip().lower()
        if not v:
            return None
        if not EMAIL_REGEX.match(v):
            raise ValueError("Invalid email format")
        return v


class PasswordResetConfirmResponse(BaseModel):
    """Response returned upon successful password reset."""
    model_config = ConfigDict(extra="ignore")
    status: str = "success"
    message: str
    access_token: Optional[str] = None
    token_type: str = "bearer"
    user: Optional[UserResponse] = None




