from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def init_db(app):
    """Initialize the database with the Flask app."""
    db.init_app(app)


def create_tables(app):
    """Create all database tables."""
    with app.app_context():
        db.create_all()
