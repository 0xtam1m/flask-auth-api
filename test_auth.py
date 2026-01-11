import pytest
from app import app
from database import db
from models import User


@pytest.fixture
def client():
    app.config["TESTING"] = True
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"

    with app.app_context():
        db.drop_all()
        db.create_all()
        # Create a test user
        user = User(username="testuser", email="test@example.com")
        user.set_password("password123")
        db.session.add(user)
        db.session.commit()

        with app.test_client() as client:
            yield client

        db.session.remove()
        db.drop_all()


class TestLogin:
    def test_login_success(self, client):
        """Test successful login with valid credentials."""
        response = client.post(
            "/auth/login",
            json={"username": "testuser", "password": "password123"},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert "access_token" in data
        assert data["user"]["username"] == "testuser"

    def test_login_invalid_password(self, client):
        """Test login with incorrect password."""
        response = client.post(
            "/auth/login",
            json={"username": "testuser", "password": "wrongpassword"},
        )
        assert response.status_code == 401
        data = response.get_json()
        assert data["error"] == "Invalid username or password"

    def test_login_nonexistent_user(self, client):
        """Test login with non-existent username."""
        response = client.post(
            "/auth/login",
            json={"username": "nouser", "password": "password123"},
        )
        assert response.status_code == 401
        data = response.get_json()
        assert data["error"] == "Invalid username or password"

    def test_login_missing_username(self, client):
        """Test login with missing username."""
        response = client.post(
            "/auth/login",
            json={"password": "password123"},
        )
        assert response.status_code == 400
        data = response.get_json()
        assert data["error"] == "Missing username or password"

    def test_login_missing_password(self, client):
        """Test login with missing password."""
        response = client.post(
            "/auth/login",
            json={"username": "testuser"},
        )
        assert response.status_code == 400
        data = response.get_json()
        assert data["error"] == "Missing username or password"

    def test_login_empty_body(self, client):
        """Test login with empty request body."""
        response = client.post(
            "/auth/login",
            data="",
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_login_returns_user_info(self, client):
        """Test that login returns user information."""
        response = client.post(
            "/auth/login",
            json={"username": "testuser", "password": "password123"},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert "user" in data
        assert data["user"]["username"] == "testuser"
        assert data["user"]["email"] == "test@example.com"
        assert "password" not in data["user"]
        assert "password_hash" not in data["user"]
