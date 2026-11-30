import unittest
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from backend.edr_session_routes import (
    edr_central_audit_export,
    edr_central_audit_list,
    router,
)


class AuditRouteAuthTests(unittest.TestCase):
    def request(self, scheme="https"):
        return Request(
            {
                "type": "http",
                "scheme": scheme,
                "headers": [(b"host", b"localhost")],
                "client": ("127.0.0.1", 1234),
                "path": "/",
            }
        )

    def test_export_and_list_routes_registered(self):
        paths = {route.path for route in router.routes}
        self.assertIn("/api/edr/audit/logs", paths)
        self.assertIn("/api/edr/audit/export", paths)

    def test_central_audit_export_requires_admin(self):
        request = self.request()
        with patch("backend.edr_session_routes._require_user", return_value={"role": "analyst"}):
            with self.assertRaises(HTTPException) as raised:
                edr_central_audit_export(request)
            self.assertEqual(raised.exception.status_code, 403)
        with patch("backend.edr_session_routes._require_admin", return_value={"role": "admin", "username": "root"}), patch(
            "backend.edr_session_routes._audit"
        ), patch(
            "backend.audit.export_audit_csv", return_value=(b"a,b\n", "audit.csv", 1)
        ):
            resp = edr_central_audit_export(request)
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"a,b", resp.body)
            self.assertIn("attachment", resp.headers.get("content-disposition", ""))

    def test_central_audit_list_requires_admin(self):
        request = self.request()
        with patch("backend.edr_session_routes._require_user", return_value={"role": "analyst"}):
            with self.assertRaises(HTTPException):
                edr_central_audit_list(request)
        with patch("backend.edr_session_routes._require_admin", return_value={"role": "admin"}), patch(
            "backend.audit.list_audit", return_value={"items": [], "total": 0}
        ):
            out = edr_central_audit_list(request)
            self.assertEqual(out.status_code, 200)


if __name__ == "__main__":
    unittest.main()