"""User management, password changes, roles and the audit trail."""
from conftest import ADMIN_PASSWORD, ApiClient, login

from dnscore.passwords import INITIAL_PASSWORD_FILE, hash_password
from dnscore.repositories import users as users_repo


def new_user(admin, username="bob", role="viewer", password="long-enough"):
    return admin.post("/api/users", json={"username": username, "password": password, "role": role})


def test_list_users_includes_me(admin):
    data = admin.get("/api/users").get_json()["data"]
    assert data["me"]["username"] == "admin"
    assert data["me"]["role"] == "admin"
    assert [u["username"] for u in data["users"]] == ["admin"]


def test_create_user_validation(admin):
    assert new_user(admin, username="ab").status_code == 422
    assert new_user(admin, password="short").status_code == 422
    assert new_user(admin, role="root").status_code == 422
    assert new_user(admin).status_code == 201
    assert new_user(admin, username="BOB").status_code == 422


def test_admin_cannot_delete_own_account(admin):
    me = admin.get("/api/users").get_json()["data"]["me"]
    assert admin.delete(f"/api/users/{me['id']}").status_code == 422


def test_delete_user(admin):
    user = new_user(admin, username="temp").get_json()["data"]
    assert admin.delete(f"/api/users/{user['id']}").status_code == 200
    assert admin.delete(f"/api/users/{user['id']}").status_code == 404


def test_change_password(admin, client):
    wrong = admin.post("/api/account/password",
                       json={"current_password": "wrong-one", "new_password": "brand-new-pass"})
    assert wrong.status_code == 422
    changed = admin.post("/api/account/password",
                         json={"current_password": ADMIN_PASSWORD, "new_password": "brand-new-pass"})
    assert changed.status_code == 200
    assert login(client, "admin", "brand-new-pass").status_code == 302


def test_viewer_permissions(viewer):
    assert viewer.get("/api/users").status_code == 200
    assert new_user(viewer, username="eve", role="admin").status_code == 403
    assert viewer.get("/api/activity").status_code == 403


def test_viewer_sees_only_own_account(viewer):
    data = viewer.get("/api/users").get_json()["data"]
    assert [u["username"] for u in data["users"]] == ["viewer"]


def test_password_change_is_throttled(admin):
    wrong = {"current_password": "wrong-one-xx", "new_password": "brand-new-pass"}
    for _ in range(5):
        assert admin.post("/api/account/password", json=wrong).status_code == 422
    blocked = admin.post("/api/account/password",
                         json={"current_password": ADMIN_PASSWORD, "new_password": "brand-new-pass"})
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_new_password_must_not_contain_username(admin):
    response = admin.post("/api/account/password",
                          json={"current_password": ADMIN_PASSWORD, "new_password": "my-admin-password"})
    assert response.status_code == 422


def test_initial_password_must_be_changed_first(config, conn, client):
    users_repo.create_user(conn, "fresh", hash_password("initial-pass-123"), "admin", 0, must_change=True)
    credentials_file = config.db_path.parent / INITIAL_PASSWORD_FILE
    credentials_file.write_text("username: fresh\n", encoding="utf-8")
    assert login(client, "fresh", "initial-pass-123").status_code == 302
    api = ApiClient(client)
    assert client.get("/analytics").headers["Location"].endswith("/settings?setup=1")
    assert client.get("/settings").status_code == 200
    assert api.get("/api/dashboard").status_code == 200
    assert api.post("/api/policies/rules", json={"domain": "x.example.com", "action": "block"}).status_code == 403
    changed = api.post("/api/account/password",
                       json={"current_password": "initial-pass-123", "new_password": "a-better-secret"})
    assert changed.status_code == 200
    assert not credentials_file.exists()
    assert client.get("/analytics").status_code == 200
    assert api.get("/api/users").get_json()["data"]["me"]["must_change_password"] is False


def test_new_password_must_differ_from_the_current_one(conn, client):
    users_repo.create_user(conn, "fresh", hash_password("initial-pass-123"), "admin", 0, must_change=True)
    assert login(client, "fresh", "initial-pass-123").status_code == 302
    same = ApiClient(client).post("/api/account/password",
                                  json={"current_password": "initial-pass-123", "new_password": "initial-pass-123"})
    assert same.status_code == 422
    assert "new_password" in same.get_json()["details"]
    assert users_repo.get_credentials(conn, "fresh")[0].must_change_password is True


def test_audit_trail_records_admin_actions(admin):
    new_user(admin, username="audited")
    audit = admin.get("/api/activity").get_json()["data"]["audit"]
    assert audit[0]["action"] == "user.create"
    assert "audited" in audit[0]["detail"]
