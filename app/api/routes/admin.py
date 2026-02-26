import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.schemas.auth import (
    AuditLogListResponse,
    MessageResponse,
    RoleUpdateRequest,
    UserListResponse,
    UserResponse,
    WebhookCreateRequest,
    WebhookListResponse,
    WebhookResponse,
)
from app.services.auth import AuthService
from app.services.audit import AuditService
from app.api.deps import get_current_user
from app.models.user import User, UserRole, WebhookEndpoint
from app.core.permissions import require_role

router = APIRouter(prefix="/admin", tags=["Admin"])


# --- User Management ---

@router.get("/users", response_model=UserListResponse)
@require_role(UserRole.ADMIN)
async def list_users(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    users = await auth_service.list_users(skip=skip, limit=limit)
    return UserListResponse(users=users, total=len(users))


@router.patch("/users/{user_id}/role", response_model=UserResponse)
@require_role(UserRole.SUPER_ADMIN)
async def update_user_role(
    user_id: str,
    role_data: RoleUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot change your own role",
        )

    auth_service = AuthService(db)
    user = await auth_service.update_user_role(user_id, role_data.role)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found or invalid role",
        )

    return user


@router.post("/users/{user_id}/deactivate", response_model=UserResponse)
@require_role(UserRole.ADMIN)
async def deactivate_user(
    user_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot deactivate yourself",
        )

    auth_service = AuthService(db)
    user = await auth_service.deactivate_user(user_id)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return user


@router.post("/users/{user_id}/activate", response_model=UserResponse)
@require_role(UserRole.ADMIN)
async def activate_user(
    user_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    user = await auth_service.activate_user(user_id)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return user


# --- Audit Logs ---

@router.get("/audit-logs", response_model=AuditLogListResponse)
@require_role(UserRole.ADMIN)
async def list_audit_logs(
    user_id: str | None = Query(None),
    action: str | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    audit_service = AuditService(db)
    logs, total = await audit_service.get_logs(user_id=user_id, action=action, skip=skip, limit=limit)
    return AuditLogListResponse(logs=logs, total=total)


# --- Webhook Management ---

@router.post("/webhooks", response_model=WebhookResponse, status_code=status.HTTP_201_CREATED)
@require_role(UserRole.ADMIN)
async def create_webhook(
    data: WebhookCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    webhook = WebhookEndpoint(
        url=data.url,
        secret=secrets.token_urlsafe(32),
        events=",".join(data.events),
    )
    db.add(webhook)
    await db.flush()
    await db.refresh(webhook)
    return webhook


@router.get("/webhooks", response_model=WebhookListResponse)
@require_role(UserRole.ADMIN)
async def list_webhooks(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WebhookEndpoint).order_by(WebhookEndpoint.created_at.desc()))
    webhooks = list(result.scalars().all())
    return WebhookListResponse(webhooks=webhooks)


@router.delete("/webhooks/{webhook_id}", response_model=MessageResponse)
@require_role(UserRole.ADMIN)
async def delete_webhook(
    webhook_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WebhookEndpoint).where(WebhookEndpoint.id == webhook_id))
    webhook = result.scalar_one_or_none()
    if not webhook:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    await db.delete(webhook)
    await db.flush()
    return MessageResponse(message="Webhook deleted")


@router.patch("/webhooks/{webhook_id}/toggle", response_model=WebhookResponse)
@require_role(UserRole.ADMIN)
async def toggle_webhook(
    webhook_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WebhookEndpoint).where(WebhookEndpoint.id == webhook_id))
    webhook = result.scalar_one_or_none()
    if not webhook:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    webhook.is_active = not webhook.is_active
    await db.flush()
    await db.refresh(webhook)
    return webhook
