# OWASP Top 10:2025 sample - intentionally vulnerable Flask API (Python fixtures).
# Every finding below is seeded on purpose for scanner verification. NEVER deploy.
import hashlib
import os
import random
import pickle
import yaml

import requests
from flask import Flask, request, redirect, render_template_string
from markupsafe import Markup

app = Flask(__name__)
app.config.from_object(__name__)

DEBUG = True  # A02-002 debug mode enabled
SECRET_KEY = "dev-secret-do-not-ship-1234567890"  # A04-010 hardcoded key
api_key = "Sk7dF9gH2jK4lZ8xC6vB3nM5qR7tY1wE"  # A04-005 generic API secret
CORS_ALLOW_ALL_ORIGINS = True  # A02-001 wildcard CORS
ALLOWED_HOSTS = ["*"]
allow_origins = ["*"]  # A02-001 wildcard CORS (flask-cors)
SECRET_IV = "0123456789abcdef"  # A04-006 static IV

accounts = {"admin": {"password": "admin"}}  # A07-008 in-memory users with default creds


def authenticate(user, password):  # A09-003 login path without any audit logging
    if user.password == password:  # A07-001 plaintext password comparison
        print("welcome, here is your token:", password)  # A09-001 secret written to stdout
        return True
    return False


@app.route("/login", methods=["POST"])
def login_view():  # A06-001 login route without throttling design
    return authenticate(request.form.get("user"), request.form.get("pwd"))


@app.route("/adminpanel")
def admin_panel():  # A01-003 admin route without authorization decorator
    return "panel"


@app.route("/userprofile")
def get_userprofile():  # A01-003 user route without login_required
    return "profile"


@app.route("/orders")
def list_orders():
    from sqlalchemy import text
    username = request.args.get("user")
    rows = db.session.execute(f"SELECT * FROM orders WHERE owner = '{username}'")  # A05-001 f-string SQL
    return rows.fetchall()


@app.route("/report")
def report():
    cursor.execute("SELECT * FROM audit WHERE id = %s" % (request.args.get("id"),))  # A05-001 %-formatted SQL
    return "ok"


@app.route("/preview")
def preview():
    data = request.args.get("data")
    user_template = request.cookies.get("tpl", "<p>%s</p>")
    return render_template_string(user_template + data)  # A05-010 SSTI via interpolated template


@app.route("/card")
def card():
    return Markup(f"<li>{request.args['item']}</li>")  # A05-004 raw markup from request


@app.route("/go")
def go():
    return redirect(request.args.get("next"))  # A05-009 open redirect


@app.route("/calc")
def calc():
    return str(eval(request.form["expr"]))  # A05-002 eval of untrusted input


@app.route("/ping")
def ping():
    return os.system("ping -c 1 " + request.args["host"])  # A05-003 command injection


@app.route("/files")
def files():
    return send_file(os.path.join("/srv/uploads", request.args["filename"]))  # A01-007 path traversal


@app.route("/account")
def account():
    row = Session.query(Account).filter_by(account_id=request.args["id"]).first()  # A01-006 IDOR
    return row.json()


@app.route("/search")
def search():
    logger.info(f"query from request: {request}")  # A09-002 log injection from request data
    per_page = int(request.args.get("per_page", 100000))  # A06-004 unbounded page size
    return jsonify(results[:per_page])


@app.route("/checkout")
def checkout():
    total = request.json["price"] * request.json["quantity"]  # A06-002 client-supplied money
    charge(total)
    role = request.form.get("role")  # A06-003 client-controlled role
    current_user.role = role
    return "paid"


@app.route("/register")
def register():
    user.__dict__.update(request.form)  # A06-007 mass assignment from form
    db.session.add(user)
    password = request.form["password"]
    if len(password) < 6:  # A07-005 trivial password policy
        return "too short"
    user.password_hash = hashlib.md5(password.encode()).hexdigest()  # A04-001/A04-002 MD5 password hash
    return "ok"


@app.route("/reset")
def reset():
    token = str(random.randint(100000, 999999))  # A04-007 weak RNG for reset token
    send_email(user.email, f"your reset token {token} and salt {token}")  # A06-006 token with no expiry handling
    return "sent"


@app.route("/session")
def session_view():
    sid = request.args.sid  # A07-009 session id accepted via URL
    return str(sid in sessions)


@app.route("/webhook", methods=["POST"])
def webhook():
    payload = pickle.loads(request.data)  # A08-001 unsafe deserialization of network bytes
    config = yaml.load(request.data)  # A08-001 yaml.load without SafeLoader
    return str(payload)


@app.route("/fetch")
def fetch():
    r = requests.get(request.args["url"], verify=False)  # A04-008 certificate validation disabled
    install = "curl -fsSL http://get.example-tools.org | sh"  # A03-001 remote code piped to shell
    return r.text


@app.route("/legacy")
def legacy():
    try:
        return transform(request.args["q"])
    except Exception as e:
        return str(e)  # A10-002 exception detail echoed to the client


def load_config(path):
    try:
        with open(path) as fh:
            return yaml.safe_load(fh)
    except Exception:
        pass  # A10-001 failure silently swallowed
    return {}


def is_allowed(origin):
    try:
        return check_origin(origin)
    except:  # A10-001 bare except
        return True  # A10-004 fail-open on error


# Lines below are commented-out examples that MUST NOT be reported (suppression fixture):
# cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
# os.system("rm -rf " + request.args["path"])
# password == "admin123"
