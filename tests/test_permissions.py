"""Unit tests for permissions system."""
import pytest
from unittest.mock import MagicMock

from app.core.permissions import has_permission, ROLE_HIERARCHY
from app.models.user import UserRole


class TestRoleHierarchy:
    def test_all_roles_in_hierarchy(self):
        for role in UserRole:
            assert role in ROLE_HIERARCHY

    def test_hierarchy_order(self):
        assert ROLE_HIERARCHY[UserRole.USER] < ROLE_HIERARCHY[UserRole.MODERATOR]
        assert ROLE_HIERARCHY[UserRole.MODERATOR] < ROLE_HIERARCHY[UserRole.ADMIN]
        assert ROLE_HIERARCHY[UserRole.ADMIN] < ROLE_HIERARCHY[UserRole.SUPER_ADMIN]


class TestHasPermission:
    def _make_user(self, role: UserRole):
        user = MagicMock()
        user.role = role
        return user

    def test_user_has_user_permission(self):
        assert has_permission(self._make_user(UserRole.USER), UserRole.USER) is True

    def test_admin_has_user_permission(self):
        assert has_permission(self._make_user(UserRole.ADMIN), UserRole.USER) is True

    def test_user_lacks_admin_permission(self):
        assert has_permission(self._make_user(UserRole.USER), UserRole.ADMIN) is False

    def test_super_admin_has_all_permissions(self):
        for role in UserRole:
            assert has_permission(self._make_user(UserRole.SUPER_ADMIN), role) is True

    def test_user_lacks_moderator_permission(self):
        assert has_permission(self._make_user(UserRole.USER), UserRole.MODERATOR) is False

    def test_moderator_has_moderator_permission(self):
        assert has_permission(self._make_user(UserRole.MODERATOR), UserRole.MODERATOR) is True

    def test_moderator_lacks_admin_permission(self):
        assert has_permission(self._make_user(UserRole.MODERATOR), UserRole.ADMIN) is False
