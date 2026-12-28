from starlette.testclient import TestClient


def test_get_health_should_return_200(
    client: TestClient,
) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["components"] == {}
