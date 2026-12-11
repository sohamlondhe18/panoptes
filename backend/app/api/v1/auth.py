from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import (
    create_access_token,
    hash_password,
    require_authenticated_user,
    verify_password,
)
from app.database.session import get_db
from app.models import AuditLog, Role, User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        db.add(
            AuditLog(
                event_type="auth_event",
                severity="warning",
                actor=payload.username,
                message="Failed login attempt",
                details={"username": payload.username},
                ip_address=request.client.host if request.client else None,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive")

    role_name = user.role.name if user.role else "viewer"
    token = create_access_token(subject=user.username, role=role_name)
    db.add(
        AuditLog(
            event_type="auth_event",
            severity="info",
            actor=user.username,
            message="User logged in successfully",
            details={"role": role_name},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()

    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserOut(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=role_name,
            is_active=user.is_active,
        ),
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserOut:
    if not settings.PUBLIC_REGISTRATION_ENABLED:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Public registration is disabled")

    if db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists")

    viewer_role = db.query(Role).filter(Role.name == "viewer").first()
    if not viewer_role:
        viewer_role = Role(name="viewer", description="Read-only SOC dashboard access", permissions_json='["read"]')
        db.add(viewer_role)
        db.flush()

    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name,
        is_active=True,
        role_id=viewer_role.id,
    )
    db.add(user)
    db.add(
        AuditLog(
            event_type="auth_event",
            severity="info",
            actor=payload.username,
            message="New user registered with viewer role",
            details={"username": payload.username},
        )
    )
    db.commit()
    db.refresh(user)

    return UserOut(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role="viewer",
        is_active=user.is_active,
    )


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(require_authenticated_user)) -> UserOut:
    return UserOut(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        full_name=current_user.full_name,
        role=current_user.role.name if current_user.role else "viewer",
        is_active=current_user.is_active,
    )
