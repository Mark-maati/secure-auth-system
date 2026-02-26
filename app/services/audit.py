import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import AuditLog
from app.config import settings

logger = logging.getLogger(__name__)


class AuditService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def log(
        self,
        action: str,
        user_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        details: str | None = None,
    ) -> None:
        entry = AuditLog(
            user_id=user_id,
            action=action,
            ip_address=ip_address,
            user_agent=user_agent,
            details=details,
        )
        self.db.add(entry)
        await self.db.flush()
        logger.info("AUDIT | %s | user=%s | ip=%s | %s", action, user_id, ip_address, details or "")

    async def get_logs(
        self,
        user_id: str | None = None,
        action: str | None = None,
        skip: int = 0,
        limit: int = 50,
    ) -> tuple[list[AuditLog], int]:
        query = select(AuditLog).order_by(AuditLog.created_at.desc())

        if user_id:
            query = query.where(AuditLog.user_id == user_id)
        if action:
            query = query.where(AuditLog.action == action)

        # Count
        from sqlalchemy import func
        count_query = select(func.count()).select_from(AuditLog)
        if user_id:
            count_query = count_query.where(AuditLog.user_id == user_id)
        if action:
            count_query = count_query.where(AuditLog.action == action)
        count_result = await self.db.execute(count_query)
        total = count_result.scalar() or 0

        result = await self.db.execute(query.offset(skip).limit(limit))
        return list(result.scalars().all()), total

    async def purge_old_logs(self) -> int:
        """Delete audit log entries older than the configured retention period."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=settings.audit_log_retention_days)
        result = await self.db.execute(
            delete(AuditLog).where(AuditLog.created_at < cutoff)
        )
        deleted = result.rowcount
        if deleted:
            await self.db.flush()
            logger.info("Purged %d audit log entries older than %s", deleted, cutoff.isoformat())
        return deleted
