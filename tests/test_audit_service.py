"""Integration tests for the audit service."""
import pytest
import pytest_asyncio

from app.services.audit import AuditService


pytestmark = pytest.mark.asyncio


class TestAuditService:
    async def test_log_event(self, db_session, test_user):
        audit = AuditService(db_session)
        await audit.log("user.login", user_id=test_user.id, ip_address="127.0.0.1")
        logs, total = await audit.get_logs()
        assert total >= 1
        assert any(log.action == "user.login" for log in logs)

    async def test_log_without_user(self, db_session):
        audit = AuditService(db_session)
        await audit.log("system.startup", ip_address="127.0.0.1")
        logs, total = await audit.get_logs(action="system.startup")
        assert total >= 1

    async def test_filter_by_user_id(self, db_session, test_user, admin_user):
        audit = AuditService(db_session)
        await audit.log("user.login", user_id=test_user.id)
        await audit.log("admin.action", user_id=admin_user.id)

        logs, total = await audit.get_logs(user_id=test_user.id)
        assert all(log.user_id == test_user.id for log in logs)

    async def test_filter_by_action(self, db_session, test_user):
        audit = AuditService(db_session)
        await audit.log("user.login", user_id=test_user.id)
        await audit.log("user.logout", user_id=test_user.id)

        logs, total = await audit.get_logs(action="user.login")
        assert all(log.action == "user.login" for log in logs)

    async def test_pagination(self, db_session, test_user):
        audit = AuditService(db_session)
        for i in range(10):
            await audit.log(f"event.{i}", user_id=test_user.id)

        logs, total = await audit.get_logs(skip=0, limit=5)
        assert len(logs) == 5
        assert total == 10

    async def test_log_with_details(self, db_session, test_user):
        audit = AuditService(db_session)
        await audit.log("user.login", user_id=test_user.id, details="from mobile app")

        logs, _ = await audit.get_logs(user_id=test_user.id, action="user.login")
        assert logs[0].details == "from mobile app"
