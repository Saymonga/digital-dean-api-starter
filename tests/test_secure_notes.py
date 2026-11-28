
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import app
from app.schemas.secure_note import NoteCreate


client = TestClient(app)


@pytest.mark.parametrize(
    "text",
    ("x" * 4096, "я" * 2048, "  текст  "),
)
def test_accepted_text_is_preserved(text):
    assert NoteCreate(text=text).text == text


@pytest.mark.parametrize(
    "payload",
    (
        {"text": ""},
        {"text": " "},
        {"text": "x" * 4097},
        {"text": "я" * 2049},
        {"text": 42},
        {"text": "demo", "key": "do-not-accept"},
    ),
)
def test_invalid_note_input(payload):
    with pytest.raises(ValidationError):
        NoteCreate(**payload)


def test_legacy_secure_note_routes_are_not_registered():
    paths = app.openapi()["paths"]

    assert "/api/v1/students/{student_id}/secure-notes" not in paths
    assert "/api/v1/students/{student_id}/secure-notes/{note_id}" not in paths


def test_legacy_crypto_benchmark_route_is_not_registered():
    paths = app.openapi()["paths"]

    assert "/api/v1/lab/crypto/benchmark-results" not in paths


def test_legacy_secure_note_endpoints_return_not_found():
    student_id = "00000000-0000-0000-0000-000000000001"
    note_id = "00000000-0000-0000-0000-000000000002"

    assert client.post(
        f"/api/v1/students/{student_id}/secure-notes",
        json={"text": "Test note", "category": "academic"},
    ).status_code == 404

    assert client.get(
        f"/api/v1/students/{student_id}/secure-notes/{note_id}"
    ).status_code == 404
