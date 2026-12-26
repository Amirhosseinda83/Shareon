import os
from flask import Flask
from .database import init_db

def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("SHAREON_SECRET", "change-this-secret-before-deployment")
    app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "uploads")
    app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    init_db()
    from .routes import bp
    app.register_blueprint(bp)
    return app
