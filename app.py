import os
import secrets
import hashlib
import datetime as dt

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)

# Railway geralmente fornece DATABASE_URL
db_url = os.environ.get("DATABASE_URL", "")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Segredos (NUNCA colocar no app do cliente)
app.config["API_ADMIN_TOKEN"] = os.environ.get("API_ADMIN_TOKEN", "")
app.config["ISSUER_SECRET"] = os.environ.get("ISSUER_SECRET", secrets.token_hex(32))

db = SQLAlchemy(app)


def utcnow():
    return dt.datetime.utcnow().replace(microsecond=0)


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()


def machine_hash(machine_id: str) -> str:
    # Guardamos hash, não o ID puro (privacidade)
    return sha256_hex(machine_id)


def sign_token(payload: str) -> str:
    # assinatura simples (server-side), suficiente para este projeto
    secret = app.config["ISSUER_SECRET"].encode("utf-8")
    return hashlib.sha256(secret + payload.encode("utf-8")).hexdigest()


class License(db.Model):
    __tablename__ = "licenses"
    id = db.Column(db.Integer, primary_key=True)
    product = db.Column(db.String(50), nullable=False)        # primeconvert | miradownloader
    license_key = db.Column(db.String(80), unique=True, nullable=False)
    max_activations = db.Column(db.Integer, nullable=False, default=2)
    blocked = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class Activation(db.Model):
    __tablename__ = "activations"
    id = db.Column(db.Integer, primary_key=True)
    license_id = db.Column(db.Integer, db.ForeignKey("licenses.id"), nullable=False)
    machine_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    revoked = db.Column(db.Boolean, nullable=False, default=False)

    __table_args__ = (
        db.UniqueConstraint("license_id", "machine_hash", name="uq_license_machine"),
    )


with app.app_context():
    db.create_all()


def json_error(msg, code=400):
    return jsonify({"ok": False, "message": msg}), code


@app.get("/health")
def health():
    return jsonify({"ok": True})


@app.post("/api/v1/activate")
def api_activate():
    data = request.get_json(silent=True) or {}
    product = (data.get("product") or "").strip().lower()
    license_key = (data.get("license_key") or "").strip()
    machine_id = (data.get("machine_id") or "").strip()

    if product not in ("primeconvert", "miradownloader"):
        return json_error("Produto inválido.")
    if not license_key:
        return json_error("Licença não informada.")
    if not machine_id:
        return json_error("Falha ao identificar esta máquina.")

    lic = License.query.filter_by(license_key=license_key).first()
    if not lic:
        return json_error("Licença inválida.")
    if lic.blocked:
        return json_error("Licença bloqueada. Contate o suporte.")
    if lic.product != product:
        return json_error("Esta licença não pertence a este produto.")

    mh = machine_hash(machine_id)

    # Idempotente: se já ativou nesta máquina, devolve OK
    existing = Activation.query.filter_by(license_id=lic.id, machine_hash=mh, revoked=False).first()
    if existing:
        payload = f"{product}|{license_key}|{mh}"
        token = sign_token(payload)
        return jsonify({"ok": True, "message": "Já ativado nesta máquina.", "token": token})

    used = Activation.query.filter_by(license_id=lic.id, revoked=False).count()
    if used >= lic.max_activations:
        return json_error("Limite de 2 computadores atingido para esta licença.")

    db.session.add(Activation(license_id=lic.id, machine_hash=mh, revoked=False))
    db.session.commit()

    payload = f"{product}|{license_key}|{mh}"
    token = sign_token(payload)
    return jsonify({"ok": True, "message": "Ativação concluída com sucesso.", "token": token})


@app.post("/api/v1/validate")
def api_validate():
    data = request.get_json(silent=True) or {}
    product = (data.get("product") or "").strip().lower()
    license_key = (data.get("license_key") or "").strip()
    machine_id = (data.get("machine_id") or "").strip()
    token = (data.get("token") or "").strip()

    if product not in ("primeconvert", "miradownloader"):
        return json_error("Produto inválido.")
    if not license_key or not machine_id or not token:
        return json_error("Dados insuficientes para validar.")

    lic = License.query.filter_by(license_key=license_key).first()
    if not lic or lic.blocked or lic.product != product:
        return json_error("Licença inválida ou bloqueada.", 403)

    mh = machine_hash(machine_id)

    existing = Activation.query.filter_by(license_id=lic.id, machine_hash=mh, revoked=False).first()
    if not existing:
        return json_error("Esta máquina não está ativada para esta licença.", 403)

    payload = f"{product}|{license_key}|{mh}"
    expected = sign_token(payload)
    if token != expected:
        return json_error("Token inválido.", 403)

    return jsonify({"ok": True, "message": "Ativação válida."})


# ADMIN: criar licenças
@app.post("/admin/v1/create_licenses")
def admin_create_licenses():
    token = request.headers.get("X-Admin-Token", "")
    if not token or token != app.config["API_ADMIN_TOKEN"]:
        return json_error("Não autorizado.", 401)

    data = request.get_json(silent=True) or {}
    product = (data.get("product") or "").strip().lower()
    prefix = (data.get("prefix") or "").strip().upper()
    count = int(data.get("count") or 0)
    max_activations = int(data.get("max_activations") or 2)

    if product not in ("primeconvert", "miradownloader"):
        return json_error("Produto inválido.")
    if not prefix or len(prefix) > 8:
        return json_error("Prefix inválido.")
    if count <= 0 or count > 5000:
        return json_error("Count inválido (1..5000).")

    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    def chunk(n=4):
        return "".join(secrets.choice(alphabet) for _ in range(n))

    created = []
    for _ in range(count):
        for __ in range(30):
            key = f"{prefix}-{chunk()}-{chunk()}-{chunk()}-{chunk()}"
            if not License.query.filter_by(license_key=key).first():
                db.session.add(License(product=product, license_key=key, max_activations=max_activations))
                db.session.commit()
                created.append(key)
                break

    return jsonify({"ok": True, "created": created, "count": len(created)})


# ADMIN: liberar 1 ativação (caso cliente troque de PC)
@app.post("/admin/v1/revoke_one")
def admin_revoke_one():
    token = request.headers.get("X-Admin-Token", "")
    if not token or token != app.config["API_ADMIN_TOKEN"]:
        return json_error("Não autorizado.", 401)

    data = request.get_json(silent=True) or {}
    license_key = (data.get("license_key") or "").strip()

    lic = License.query.filter_by(license_key=license_key).first()
    if not lic:
        return json_error("Licença não encontrada.")

    act = Activation.query.filter_by(license_id=lic.id, revoked=False).order_by(Activation.id.desc()).first()
    if not act:
        return jsonify({"ok": True, "message": "Não havia ativações para revogar."})

    act.revoked = True
    db.session.commit()
    return jsonify({"ok": True, "message": "Uma ativação foi liberada (revogada)."})
