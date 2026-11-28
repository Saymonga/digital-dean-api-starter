
from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_legacy_student_routes_are_not_registered():
    paths = app.openapi()["paths"]

    legacy_routes = {
        "/api/v1/students": {"get", "post"},
        "/api/v1/students/{student_id}": {"get", "patch"},
    }

    for path, methods in legacy_routes.items():
        registered_methods = set(paths.get(path, {}))
        assert registered_methods.isdisjoint(methods)


def test_legacy_student_collection_returns_not_found():
    assert client.get("/api/v1/students").status_code == 404
    assert client.post(
        "/api/v1/students",
        json={
            "full_name": "Test Student",
            "email": "student@example.com",
            "group_code": "KN-01",
            "enrollment_year": 2025,
        },
    ).status_code == 404


def test_legacy_student_item_routes_return_not_found():
    student_id = "00000000-0000-0000-0000-000000000001"
    url = f"/api/v1/students/{student_id}"

    assert client.get(url).status_code == 404
    assert client.patch(
        url,
        json={"full_name": "Updated Student"},
    ).status_code == 404


def test_practice06_student_routes_are_registered():
    paths = app.openapi()["paths"]

    assert "/api/v1/courses/{course_id}/students/{user_id}" in paths
    assert "/api/v1/me/grades" in paths
