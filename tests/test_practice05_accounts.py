
"""Regression tests for the Practice 6 account API contract."""

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_routes_are_in_existing_application():
    paths = app.openapi()["paths"]

    assert "post" in paths["/api/v1/auth/login"]
    assert "get" in paths["/api/v1/auth/me"]

    assert "get" in paths["/api/v1/users"]
    assert "post" in paths["/api/v1/users"]
    assert "get" in paths["/api/v1/users/{user_id}"]
    assert "patch" in paths["/api/v1/users/{user_id}/status"]
    assert "patch" in paths["/api/v1/users/{user_id}/block"]

    assert "get" in paths["/health"]


def test_user_operations_require_authentication():
    requests = [
        ("get", "/api/v1/users"),
        ("post", "/api/v1/users"),
        ("get", "/api/v1/users/1"),
        ("patch", "/api/v1/users/1/status"),
        ("patch", "/api/v1/users/1/block"),
    ]

    for method, path in requests:
        response = getattr(client, method)(path)
        assert response.status_code == 401, (
            f"{method.upper()} {path}: expected 401, "
            f"got {response.status_code}"
        )


def test_physical_user_deletion_is_not_available():
    response = client.delete("/api/v1/users/1")

    assert response.status_code == 405


def test_legacy_student_and_crypto_routes_are_not_available():
    paths = app.openapi()["paths"]

    assert "/api/v1/students" not in paths
    assert "/api/v1/lab/crypto/hash-benchmark-results" not in paths
    assert "/api/v1/lab/crypto/asymmetric-benchmark-results" not in paths


def test_health_endpoint_remains_available():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
