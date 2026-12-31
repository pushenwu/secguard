import pickle

import requests
import yaml
from flask import Flask, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins="*")

DB_PASSWORD = "Sup3rS3cret!Passw0rd"
API_KEY = "sk-live-9f8e7d6c5b4a39281706"

DATABASE_URL = "postgresql://admin:PgAdmin2024!@10.0.0.5:5432/prod"


@app.route("/run")
def run():
    return str(eval(request.args.get("code")))


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


@app.route("/user")
def user():
    uid = request.args.get("id")
    sql = f"SELECT * FROM users WHERE id = {uid}"
    return str(db.execute(sql))


@app.route("/config")
def config():
    return str(yaml.load(request.data))


@app.route("/fetch")
def fetch():
    target = request.args.get("url")
    return requests.get(target, verify=False, timeout=5).text


if __name__ == "__main__":
    app.run(debug=True)
