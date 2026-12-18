import hmac
import io
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify, send_file
)
from PIL import Image
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.environ.get("DECKART_DB_PATH", os.path.join(BASE_DIR, "deckart.db"))
UPLOAD_FOLDER = os.environ.get("DECKART_UPLOAD_FOLDER", os.path.join(BASE_DIR, "static", "uploads"))
MARCA_DAGUA_PATH = os.path.join(BASE_DIR, "static", "img", "marca-dagua.png")

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
ALLOWED_VIDEO_EXTENSIONS = {"mp4", "mov", "webm"}
ALLOWED_EXTENSIONS = ALLOWED_IMAGE_EXTENSIONS | ALLOWED_VIDEO_EXTENSIONS

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)

_env_secret = os.environ.get("SECRET_KEY", "").strip()
app.secret_key = _env_secret if _env_secret else secrets.token_hex(32)
if not _env_secret:
    print("AVISO: SECRET_KEY não definida no ambiente; usando chave temporária por processo.")

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # Até 50 MB (ideal para vídeos curtos)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
if os.environ.get("COOKIE_SECURE", "1").strip().lower() in ("1", "true", "yes", "on"):
    app.config["SESSION_COOKIE_SECURE"] = True

ADMIN_USER = os.environ.get("ADMIN_USER", "admin").strip() or "admin"
_ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()
_ADMIN_PASSWORD_PLAIN = os.environ.get("ADMIN_PASSWORD", "").strip()

if _ADMIN_PASSWORD_HASH:
    ADMIN_PASSWORD_HASH = _ADMIN_PASSWORD_HASH
elif _ADMIN_PASSWORD_PLAIN:
    ADMIN_PASSWORD_HASH = generate_password_hash(_ADMIN_PASSWORD_PLAIN)
else:
    ADMIN_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(24))
    print("AVISO: ADMIN_PASSWORD_HASH / ADMIN_PASSWORD não configurados no ambiente.")

# Rate limit simples em memória para /admin/login
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300
LOGIN_BLOCK_SECONDS = 900
_login_attempts = {}


def _client_key():
    forwarded = request.headers.get("X-Forwarded-For", "")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "local")
    return f"{ip}:{ADMIN_USER}"


def _is_login_blocked(key):
    entry = _login_attempts.get(key)
    if not entry:
        return False, 0
    now = time.time()
    blocked_until = entry.get("blocked_until", 0)
    if blocked_until > now:
        return True, int(blocked_until - now)
    if now - entry.get("first_attempt", now) > LOGIN_WINDOW_SECONDS:
        _login_attempts.pop(key, None)
        return False, 0
    return False, 0


def _register_login_failure(key):
    now = time.time()
    entry = _login_attempts.get(key)
    if not entry or (now - entry.get("first_attempt", now) > LOGIN_WINDOW_SECONDS):
        entry = {"count": 1, "first_attempt": now, "blocked_until": 0}
    else:
        entry["count"] += 1
    if entry["count"] >= LOGIN_MAX_ATTEMPTS:
        entry["blocked_until"] = now + LOGIN_BLOCK_SECONDS
    _login_attempts[key] = entry


def _clear_login_failures(key):
    _login_attempts.pop(key, None)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS depoimentos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                servico TEXT NOT NULL,
                comentario TEXT NOT NULL,
                imagem TEXT NOT NULL,
                aprovado INTEGER NOT NULL DEFAULT 0,
                criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS midias_portfolio (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                titulo TEXT NOT NULL,
                descricao TEXT NOT NULL,
                tipo TEXT NOT NULL,
                arquivo TEXT NOT NULL,
                criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS clientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                telefone TEXT NOT NULL,
                email TEXT DEFAULT '',
                endereco TEXT DEFAULT '',
                observacoes TEXT DEFAULT '',
                criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ordens_servico (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                numero_os TEXT NOT NULL UNIQUE,
                token_publico TEXT UNIQUE,
                cliente_id INTEGER NOT NULL,
                tipo_servico TEXT NOT NULL,
                descricao_servico TEXT NOT NULL,
                valor_estimado REAL NOT NULL DEFAULT 0,
                forma_pagamento TEXT NOT NULL DEFAULT 'Pix / Dinheiro',
                parcelas INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'Aberta',
                criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (cliente_id) REFERENCES clientes (id) ON DELETE CASCADE
            )
        """)
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(ordens_servico)").fetchall()]
        if "token_publico" not in cols:
            conn.execute("ALTER TABLE ordens_servico ADD COLUMN token_publico TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_os_token ON ordens_servico(token_publico)")
        sem_token = conn.execute(
            "SELECT id FROM ordens_servico WHERE token_publico IS NULL OR token_publico = ''"
        ).fetchall()
        for row in sem_token:
            conn.execute(
                "UPDATE ordens_servico SET token_publico = ? WHERE id = ?",
                (secrets.token_urlsafe(18), row["id"])
            )


init_db()


def get_ext(filename):
    if not filename or "." not in filename:
        return ""
    return secure_filename(filename).rsplit(".", 1)[1].lower()


def allowed_file(filename, apenas_imagem=False):
    ext = get_ext(filename)
    if apenas_imagem:
        return ext in ALLOWED_IMAGE_EXTENSIONS
    return ext in ALLOWED_EXTENSIONS


def imagem_valida(caminho_imagem):
    try:
        with Image.open(caminho_imagem) as img:
            img.verify()
        with Image.open(caminho_imagem) as img:
            fmt = (img.format or "").upper()
            return fmt in {"JPEG", "PNG", "WEBP"}
    except Exception:
        return False


def remover_arquivo_upload(nome_arquivo):
    if not nome_arquivo:
        return
    nome_seguro = os.path.basename(nome_arquivo)
    caminho = os.path.join(UPLOAD_FOLDER, nome_seguro)
    if os.path.exists(caminho):
        os.remove(caminho)


def parse_valor_brl(valor_str):
    if not valor_str:
        return 0.0
    limpo = valor_str.strip().replace("R$", "").replace(" ", "")
    if "," in limpo and "." in limpo:
        limpo = limpo.replace(".", "").replace(",", ".")
    elif "," in limpo:
        limpo = limpo.replace(",", ".")
    try:
        return max(0.0, float(limpo))
    except ValueError:
        return 0.0


def formatar_brl(valor):
    return f"R$ {valor:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def limpar_telefone(telefone):
    return re.sub(r"\D", "", telefone or "")


def aplicar_marca_dagua(caminho_imagem, logo_path=MARCA_DAGUA_PATH, opacidade=0.50):
    if not os.path.exists(logo_path):
        return

    try:
        with Image.open(caminho_imagem) as img, Image.open(logo_path) as logo:
            formato_original = img.format or "JPEG"
            base = img.convert("RGBA")

            logo_rgba = logo.convert("RGBA")
            pixels = logo_rgba.getdata()
            novo_logo = []
            for r, g, b, a in pixels:
                brilho = max(r, g, b)
                if brilho < 25 or a == 0:
                    novo_logo.append((255, 255, 255, 0))
                else:
                    alfa_final = int(min(255, (brilho / 255.0) * (a / 255.0) * 255 * opacidade))
                    novo_logo.append((255, 255, 255, alfa_final))
            logo_rgba.putdata(novo_logo)

            bbox_logo = logo_rgba.getbbox()
            if bbox_logo:
                logo_rgba = logo_rgba.crop(bbox_logo)

            largura_alvo = max(100, int(base.width * 0.28))
            proporcao = largura_alvo / float(logo_rgba.width)
            altura_alvo = max(50, int(logo_rgba.height * proporcao))
            logo_redimensionado = logo_rgba.resize(
                (largura_alvo, altura_alvo),
                Image.Resampling.LANCZOS
            )

            camada = Image.new("RGBA", base.size, (255, 255, 255, 0))
            x = (base.width - largura_alvo) // 2
            y = (base.height - altura_alvo) // 2

            camada.paste(logo_redimensionado, (x, y), logo_redimensionado)
            combinada = Image.alpha_composite(base, camada)

            if formato_original.upper() in ("JPG", "JPEG"):
                combinada.convert("RGB").save(caminho_imagem, format="JPEG", quality=90, optimize=True)
            elif formato_original.upper() == "WEBP":
                combinada.save(caminho_imagem, format="WEBP", quality=90)
            else:
                combinada.save(caminho_imagem, format="PNG", optimize=True)
    except Exception as e:
        print(f"Aviso ao aplicar marca d'água com logótipo: {e}")


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logado"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated


def quebrar_texto(c, texto, max_largura, fonte="Helvetica", tamanho=10):
    palavras = (texto or "").split()
    linhas = []
    linha_atual = ""
    for palavra in palavras:
        teste = f"{linha_atual} {palavra}".strip()
        if c.stringWidth(teste, fonte, tamanho) <= max_largura:
            linha_atual = teste
        else:
            if linha_atual:
                linhas.append(linha_atual)
            linha_atual = palavra
    if linha_atual:
        linhas.append(linha_atual)
    return linhas or [""]


def _gerar_pdf_os(ordem):
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    largura, altura = A4

    # Cabeçalho
    c.setFillColor(colors.HexColor("#4a2c18"))
    c.rect(0, altura - 3.2 * cm, largura, 3.2 * cm, fill=1, stroke=0)

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(2 * cm, altura - 1.5 * cm, "DECK & ART")
    c.setFont("Helvetica", 10)
    c.drawString(2 * cm, altura - 2.2 * cm, "Decks de Madeira • Hidromassagem • Piscinas • Pergolados • Manutenções")

    c.setFont("Helvetica-Bold", 14)
    c.drawRightString(largura - 2 * cm, altura - 1.5 * cm, f"ORDEM DE SERVIÇO: {ordem['numero_os']}")
    c.setFont("Helvetica", 9)
    data_str = ordem["criado_em"][:16] if ordem["criado_em"] else datetime.now().strftime("%Y-%m-%d %H:%M")
    c.drawRightString(largura - 2 * cm, altura - 2.2 * cm, f"Emitida em: {data_str} | Status: {ordem['status']}")

    y = altura - 4.5 * cm

    # Dados do Cliente
    c.setFillColor(colors.HexColor("#1c7c94"))
    c.setFont("Helvetica-Bold", 11)
    c.drawString(2 * cm, y, "DADOS DO CLIENTE")
    y -= 0.25 * cm
    c.setStrokeColor(colors.HexColor("#e2dcd0"))
    c.line(2 * cm, y, largura - 2 * cm, y)
    y -= 0.7 * cm

    c.setFillColor(colors.HexColor("#262b2d"))
    c.setFont("Helvetica-Bold", 10)
    c.drawString(2 * cm, y, "Nome:")
    c.setFont("Helvetica", 10)
    c.drawString(4.5 * cm, y, ordem["cliente_nome"])
    y -= 0.6 * cm

    c.setFont("Helvetica-Bold", 10)
    c.drawString(2 * cm, y, "WhatsApp:")
    c.setFont("Helvetica", 10)
    c.drawString(4.5 * cm, y, ordem["cliente_telefone"])
    if ordem["cliente_email"]:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(10.5 * cm, y, "E-mail:")
        c.setFont("Helvetica", 10)
        c.drawString(12.2 * cm, y, ordem["cliente_email"])
    y -= 0.6 * cm

    c.setFont("Helvetica-Bold", 10)
    c.drawString(2 * cm, y, "Endereço:")
    c.setFont("Helvetica", 10)
    c.drawString(4.5 * cm, y, ordem["cliente_endereco"] or "Não informado")
    y -= 1.2 * cm

    # Dados do Serviço
    c.setFillColor(colors.HexColor("#1c7c94"))
    c.setFont("Helvetica-Bold", 11)
    c.drawString(2 * cm, y, "DETALHES DO SERVIÇO")
    y -= 0.25 * cm
    c.line(2 * cm, y, largura - 2 * cm, y)
    y -= 0.7 * cm

    c.setFillColor(colors.HexColor("#262b2d"))
    c.setFont("Helvetica-Bold", 10)
    c.drawString(2 * cm, y, "Categoria:")
    c.setFont("Helvetica", 10)
    c.drawString(4.5 * cm, y, ordem["tipo_servico"])
    y -= 0.8 * cm

    c.setFont("Helvetica-Bold", 10)
    c.drawString(2 * cm, y, "Descrição:")
    y -= 0.55 * cm
    c.setFont("Helvetica", 10)
    linhas = quebrar_texto(c, ordem["descricao_servico"], largura - 4 * cm, "Helvetica", 10)
    for linha in linhas:
        c.drawString(2 * cm, y, linha)
        y -= 0.55 * cm
        if y < 6 * cm:
            c.showPage()
            y = altura - 3 * cm

    y -= 0.8 * cm

    # Valores e Pagamento
    c.setFillColor(colors.HexColor("#f7f5f0"))
    c.rect(2 * cm, y - 2.4 * cm, largura - 4 * cm, 2.8 * cm, fill=1, stroke=1)

    c.setFillColor(colors.HexColor("#4a2c18"))
    c.setFont("Helvetica-Bold", 11)
    c.drawString(2.5 * cm, y - 0.1 * cm, "VALORES E CONDIÇÕES DE PAGAMENTO")

    c.setFillColor(colors.HexColor("#262b2d"))
    c.setFont("Helvetica-Bold", 12)
    c.drawString(2.5 * cm, y - 0.95 * cm, f"Valor Total: {formatar_brl(ordem['valor_estimado'])}")

    c.setFont("Helvetica", 10)
    c.drawString(2.5 * cm, y - 1.55 * cm, f"Forma de pagamento: {ordem['forma_pagamento']}")
    if ordem["parcelas"] > 1 and ordem["valor_estimado"] > 0:
        valor_parcela = ordem["valor_estimado"] / ordem["parcelas"]
        c.drawString(
            2.5 * cm,
            y - 2.05 * cm,
            f"Parcelamento: {ordem['parcelas']}x de {formatar_brl(valor_parcela)} (dividimos em até 18x no cartão)"
        )
    else:
        c.drawString(2.5 * cm, y - 2.05 * cm, "Condição: À vista (também dividimos em até 18x no cartão)")

    # Rodapé
    c.setFillColor(colors.HexColor("#5c6468"))
    c.setFont("Helvetica", 9)
    c.drawCentredString(largura / 2, 2.2 * cm, "Deck & Art | WhatsApp: (31) 98789-4164 | Instagram: @deckeart.hidromassagem")
    c.drawCentredString(largura / 2, 1.7 * cm, "https://deckart.pythonanywhere.com/")

    c.showPage()
    c.save()
    buffer.seek(0)
    return buffer


@app.route("/")
def index():
    with get_db() as conn:
        depoimentos = conn.execute(
            "SELECT * FROM depoimentos WHERE aprovado = 1 ORDER BY id DESC"
        ).fetchall()
        fotos_extra = conn.execute(
            "SELECT * FROM midias_portfolio WHERE tipo = 'imagem' ORDER BY id DESC"
        ).fetchall()
        videos_extra = conn.execute(
            "SELECT * FROM midias_portfolio WHERE tipo = 'video' ORDER BY id DESC"
        ).fetchall()
    return render_template(
        "index.html",
        depoimentos=depoimentos,
        fotos_extra=fotos_extra,
        videos_extra=videos_extra
    )


@app.route("/enviar-depoimento", methods=["POST"])
def enviar_depoimento():
    nome = request.form.get("nome", "").strip()
    servico = request.form.get("servico", "").strip()
    comentario = request.form.get("comentario", "").strip()
    foto = request.files.get("foto")

    if not nome or not servico or not comentario or not foto or foto.filename == "":
        flash("Preencha todos os campos e selecione uma foto do seu projeto.", "erro")
        return redirect(url_for("index") + "#depoimentos")

    if len(nome) > 80 or len(comentario) > 500:
        flash("Texto muito longo. Resuma seu comentário em até 500 caracteres.", "erro")
        return redirect(url_for("index") + "#depoimentos")

    if not allowed_file(foto.filename, apenas_imagem=True):
        flash("Formato inválido. Envie apenas imagens JPG, PNG ou WEBP.", "erro")
        return redirect(url_for("index") + "#depoimentos")

    ext = get_ext(foto.filename)
    nome_arquivo = f"{uuid.uuid4().hex}.{ext}"
    caminho_arquivo = os.path.join(UPLOAD_FOLDER, nome_arquivo)
    foto.save(caminho_arquivo)

    if not imagem_valida(caminho_arquivo):
        remover_arquivo_upload(nome_arquivo)
        flash("Arquivo de imagem inválido ou corrompido.", "erro")
        return redirect(url_for("index") + "#depoimentos")

    aplicar_marca_dagua(caminho_arquivo)

    with get_db() as conn:
        conn.execute(
            "INSERT INTO depoimentos (nome, servico, comentario, imagem, aprovado) VALUES (?, ?, ?, ?, 0)",
            (nome, servico, comentario, nome_arquivo)
        )

    flash("Obrigado! Sua foto e comentário foram enviados e aparecerão no site após aprovação.", "sucesso")
    return redirect(url_for("index") + "#depoimentos")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    key = _client_key()
    if request.method == "POST":
        bloqueado, restante = _is_login_blocked(key)
        if bloqueado:
            minutos = max(1, (restante + 59) // 60)
            flash(f"Muitas tentativas inválidas. Tente novamente em ~{minutos} min.", "erro")
            return render_template("admin.html", modo="login"), 429

        usuario = request.form.get("usuario", "").strip()
        senha = request.form.get("senha", "")
        usuario_ok = hmac.compare_digest(usuario, ADMIN_USER)
        senha_ok = bool(senha) and check_password_hash(ADMIN_PASSWORD_HASH, senha)

        if usuario_ok and senha_ok:
            _clear_login_failures(key)
            session.clear()
            session.permanent = True
            session["admin_logado"] = True
            return redirect(url_for("admin_painel"))

        _register_login_failure(key)
        flash("Usuário ou senha incorretos.", "erro")
    return render_template("admin.html", modo="login")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/admin")
@login_required
def admin_painel():
    with get_db() as conn:
        pendentes = conn.execute(
            "SELECT * FROM depoimentos WHERE aprovado = 0 ORDER BY id DESC"
        ).fetchall()
        aprovados = conn.execute(
            "SELECT * FROM depoimentos WHERE aprovado = 1 ORDER BY id DESC"
        ).fetchall()
        midias = conn.execute(
            "SELECT * FROM midias_portfolio ORDER BY id DESC"
        ).fetchall()
        clientes = conn.execute(
            "SELECT * FROM clientes ORDER BY id DESC"
        ).fetchall()
        ordens = conn.execute("""
            SELECT os.*, c.nome AS cliente_nome, c.telefone AS cliente_telefone, c.endereco AS cliente_endereco
            FROM ordens_servico os
            JOIN clientes c ON c.id = os.cliente_id
            ORDER BY os.id DESC
        """).fetchall()
    return render_template(
        "admin.html",
        modo="painel",
        pendentes=pendentes,
        aprovados=aprovados,
        midias=midias,
        clientes=clientes,
        ordens=ordens,
        formatar_brl=formatar_brl,
        limpar_telefone=limpar_telefone
    )


# ----------------- MÍDIAS -----------------
@app.route("/admin/midia/novo", methods=["POST"])
@login_required
def admin_nova_midia():
    titulo = request.form.get("titulo", "").strip()
    descricao = request.form.get("descricao", "").strip()
    arquivo = request.files.get("arquivo")

    if not titulo or not arquivo or arquivo.filename == "":
        flash("Informe um título e selecione uma foto ou vídeo.", "erro")
        return redirect(url_for("admin_painel") + "#midias")

    if len(titulo) > 100 or len(descricao) > 250:
        flash("Título ou descrição muito longos.", "erro")
        return redirect(url_for("admin_painel") + "#midias")

    if not allowed_file(arquivo.filename, apenas_imagem=False):
        flash("Formato não suportado. Use JPG, PNG, WEBP para fotos ou MP4, MOV, WEBM para vídeos.", "erro")
        return redirect(url_for("admin_painel") + "#midias")

    ext = get_ext(arquivo.filename)
    tipo = "imagem" if ext in ALLOWED_IMAGE_EXTENSIONS else "video"
    nome_arquivo = f"{uuid.uuid4().hex}.{ext}"
    caminho_arquivo = os.path.join(UPLOAD_FOLDER, nome_arquivo)
    arquivo.save(caminho_arquivo)

    if tipo == "imagem":
        if not imagem_valida(caminho_arquivo):
            remover_arquivo_upload(nome_arquivo)
            flash("Arquivo de imagem inválido ou corrompido.", "erro")
            return redirect(url_for("admin_painel") + "#midias")
        aplicar_marca_dagua(caminho_arquivo)

    with get_db() as conn:
        conn.execute(
            "INSERT INTO midias_portfolio (titulo, descricao, tipo, arquivo) VALUES (?, ?, ?, ?)",
            (titulo, descricao or "Trabalho executado pela Deck & Art.", tipo, nome_arquivo)
        )

    flash(f"{'Foto' if tipo == 'imagem' else 'Vídeo'} adicionado ao site com sucesso!", "sucesso")
    return redirect(url_for("admin_painel") + "#midias")


@app.route("/admin/midia/excluir/<int:midia_id>", methods=["POST"])
@login_required
def admin_excluir_midia(midia_id):
    with get_db() as conn:
        item = conn.execute("SELECT arquivo FROM midias_portfolio WHERE id = ?", (midia_id,)).fetchone()
        if item:
            remover_arquivo_upload(item["arquivo"])
            conn.execute("DELETE FROM midias_portfolio WHERE id = ?", (midia_id,))
    flash("Item do portfólio removido.", "sucesso")
    return redirect(url_for("admin_painel") + "#midias")


# ----------------- DEPOIMENTOS -----------------
@app.route("/admin/aprovar/<int:item_id>", methods=["POST"])
@login_required
def admin_aprovar(item_id):
    with get_db() as conn:
        conn.execute("UPDATE depoimentos SET aprovado = 1 WHERE id = ?", (item_id,))
    flash("Depoimento aprovado e publicado no site!", "sucesso")
    return redirect(url_for("admin_painel"))


@app.route("/admin/ocultar/<int:item_id>", methods=["POST"])
@login_required
def admin_ocultar(item_id):
    with get_db() as conn:
        conn.execute("UPDATE depoimentos SET aprovado = 0 WHERE id = ?", (item_id,))
    flash("Depoimento movido para pendentes.", "sucesso")
    return redirect(url_for("admin_painel"))


@app.route("/admin/excluir/<int:item_id>", methods=["POST"])
@login_required
def admin_excluir(item_id):
    with get_db() as conn:
        item = conn.execute("SELECT imagem FROM depoimentos WHERE id = ?", (item_id,)).fetchone()
        if item:
            remover_arquivo_upload(item["imagem"])
            conn.execute("DELETE FROM depoimentos WHERE id = ?", (item_id,))
    flash("Item excluído permanentemente.", "sucesso")
    return redirect(url_for("admin_painel"))


# ----------------- CLIENTES -----------------
@app.route("/admin/clientes/novo", methods=["POST"])
@login_required
def admin_novo_cliente():
    nome = request.form.get("nome", "").strip()
    telefone = request.form.get("telefone", "").strip()
    email = request.form.get("email", "").strip()
    endereco = request.form.get("endereco", "").strip()
    observacoes = request.form.get("observacoes", "").strip()

    if not nome or not telefone:
        flash("Informe pelo menos o nome e o telefone/WhatsApp do cliente.", "erro")
        return redirect(url_for("admin_painel") + "#clientes")

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO clientes (nome, telefone, email, endereco, observacoes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (nome, telefone, email, endereco, observacoes)
        )

    flash(f"Cliente '{nome}' cadastrado com sucesso! Agora você já pode gerar a Ordem de Serviço.", "sucesso")
    return redirect(url_for("admin_painel") + "#ordens")


@app.route("/admin/clientes/editar/<int:cliente_id>", methods=["POST"])
@login_required
def admin_editar_cliente(cliente_id):
    nome = request.form.get("nome", "").strip()
    telefone = request.form.get("telefone", "").strip()
    email = request.form.get("email", "").strip()
    endereco = request.form.get("endereco", "").strip()
    observacoes = request.form.get("observacoes", "").strip()

    if not nome or not telefone:
        flash("Informe pelo menos o nome e o telefone/WhatsApp do cliente.", "erro")
        return redirect(url_for("admin_painel") + "#clientes")

    with get_db() as conn:
        conn.execute(
            """
            UPDATE clientes
            SET nome = ?, telefone = ?, email = ?, endereco = ?, observacoes = ?
            WHERE id = ?
            """,
            (nome, telefone, email, endereco, observacoes, cliente_id)
        )

    flash(f"Cliente '{nome}' atualizado com sucesso!", "sucesso")
    return redirect(url_for("admin_painel") + "#clientes")


@app.route("/admin/clientes/excluir/<int:cliente_id>", methods=["POST"])
@login_required
def admin_excluir_cliente(cliente_id):
    with get_db() as conn:
        conn.execute("DELETE FROM clientes WHERE id = ?", (cliente_id,))
    flash("Cliente e suas ordens de serviço foram removidos.", "sucesso")
    return redirect(url_for("admin_painel") + "#clientes")


@app.route("/admin/api/clientes")
@login_required
def admin_api_clientes():
    q = request.args.get("q", "").strip()
    with get_db() as conn:
        if q:
            rows = conn.execute(
                """
                SELECT id, nome, telefone, email, endereco
                FROM clientes
                WHERE nome LIKE ? OR telefone LIKE ?
                ORDER BY nome ASC
                LIMIT 20
                """,
                (f"%{q}%", f"%{q}%")
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, nome, telefone, email, endereco FROM clientes ORDER BY nome ASC LIMIT 20"
            ).fetchall()
    return jsonify([dict(r) for r in rows])


# ----------------- ORDENS DE SERVIÇO -----------------
@app.route("/admin/os/nova", methods=["POST"])
@login_required
def admin_nova_os():
    cliente_id = request.form.get("cliente_id", "").strip()
    tipo_servico = request.form.get("tipo_servico", "").strip()
    descricao_servico = request.form.get("descricao_servico", "").strip()
    valor_estimado = parse_valor_brl(request.form.get("valor_estimado", "0"))
    forma_pagamento = request.form.get("forma_pagamento", "Pix / Dinheiro").strip()
    try:
        parcelas = int(request.form.get("parcelas", 1))
    except ValueError:
        parcelas = 1
    parcelas = max(1, min(18, parcelas))

    if not cliente_id or not tipo_servico or not descricao_servico:
        flash("Selecione um cliente cadastrado, o tipo de serviço e descreva o serviço.", "erro")
        return redirect(url_for("admin_painel") + "#ordens")

    with get_db() as conn:
        cliente = conn.execute("SELECT id FROM clientes WHERE id = ?", (cliente_id,)).fetchone()
        if not cliente:
            flash("Cliente não encontrado. Cadastre o cliente antes de gerar a OS.", "erro")
            return redirect(url_for("admin_painel") + "#clientes")

        ultimo = conn.execute("SELECT MAX(id) AS max_id FROM ordens_servico").fetchone()
        proximo_num = (ultimo["max_id"] or 0) + 1
        numero_os = f"OS-{proximo_num:04d}"
        token_publico = secrets.token_urlsafe(18)

        cur = conn.execute(
            """
            INSERT INTO ordens_servico
                (numero_os, token_publico, cliente_id, tipo_servico, descricao_servico, valor_estimado, forma_pagamento, parcelas, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Aberta')
            """,
            (numero_os, token_publico, cliente_id, tipo_servico, descricao_servico, valor_estimado, forma_pagamento, parcelas)
        )
        nova_id = cur.lastrowid

    flash(f"Ordem de Serviço {numero_os} gerada com sucesso!", "sucesso")
    return redirect(url_for("admin_ver_os", os_id=nova_id))


@app.route("/admin/os/editar/<int:os_id>", methods=["POST"])
@login_required
def admin_editar_os(os_id):
    cliente_id = request.form.get("cliente_id", "").strip()
    tipo_servico = request.form.get("tipo_servico", "").strip()
    descricao_servico = request.form.get("descricao_servico", "").strip()
    valor_estimado = parse_valor_brl(request.form.get("valor_estimado", "0"))
    forma_pagamento = request.form.get("forma_pagamento", "Pix / Dinheiro").strip()
    status = request.form.get("status", "Aberta").strip()
    try:
        parcelas = int(request.form.get("parcelas", 1))
    except ValueError:
        parcelas = 1
    parcelas = max(1, min(18, parcelas))

    if not cliente_id or not tipo_servico or not descricao_servico:
        flash("Preencha o cliente, o tipo de serviço e a descrição da OS.", "erro")
        return redirect(url_for("admin_ver_os", os_id=os_id))

    with get_db() as conn:
        conn.execute(
            """
            UPDATE ordens_servico
            SET cliente_id = ?, tipo_servico = ?, descricao_servico = ?,
                valor_estimado = ?, forma_pagamento = ?, parcelas = ?, status = ?
            WHERE id = ?
            """,
            (cliente_id, tipo_servico, descricao_servico, valor_estimado, forma_pagamento, parcelas, status, os_id)
        )

    flash("Ordem de Serviço atualizada com sucesso!", "sucesso")
    return redirect(url_for("admin_ver_os", os_id=os_id))


@app.route("/admin/os/<int:os_id>")
@login_required
def admin_ver_os(os_id):
    with get_db() as conn:
        ordem = conn.execute("""
            SELECT os.*, c.nome AS cliente_nome, c.telefone AS cliente_telefone,
                   c.email AS cliente_email, c.endereco AS cliente_endereco
            FROM ordens_servico os
            JOIN clientes c ON c.id = os.cliente_id
            WHERE os.id = ?
        """, (os_id,)).fetchone()
        clientes = conn.execute("SELECT id, nome FROM clientes ORDER BY nome ASC").fetchall()

    if not ordem:
        flash("Ordem de Serviço não encontrada.", "erro")
        return redirect(url_for("admin_painel") + "#ordens")

    token_publico = ordem["token_publico"]
    if not token_publico:
        token_publico = secrets.token_urlsafe(18)
        with get_db() as conn:
            conn.execute(
                "UPDATE ordens_servico SET token_publico = ? WHERE id = ?",
                (token_publico, os_id)
            )

    url_pdf = url_for("os_publica_pdf", token=token_publico, _external=True)
    valor_parcela = (ordem["valor_estimado"] / ordem["parcelas"]) if ordem["parcelas"] > 0 else ordem["valor_estimado"]
    tel_limpo = limpar_telefone(ordem["cliente_telefone"])

    return render_template(
        "os_view.html",
        ordem=ordem,
        clientes=clientes,
        url_pdf=url_pdf,
        valor_parcela=valor_parcela,
        tel_limpo=tel_limpo,
        formatar_brl=formatar_brl
    )


@app.route("/os/<token>/pdf")
def os_publica_pdf(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", token or ""):
        return "Link inválido.", 404

    with get_db() as conn:
        ordem = conn.execute("""
            SELECT os.*, c.nome AS cliente_nome, c.telefone AS cliente_telefone,
                   c.email AS cliente_email, c.endereco AS cliente_endereco
            FROM ordens_servico os
            JOIN clientes c ON c.id = os.cliente_id
            WHERE os.token_publico = ?
        """, (token,)).fetchone()

    if not ordem:
        return "Ordem de Serviço não encontrada.", 404

    buffer = _gerar_pdf_os(ordem)
    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=False,
        download_name=f"{ordem['numero_os']}.pdf"
    )


@app.route("/admin/os/<int:os_id>/pdf")
@login_required
def admin_os_pdf(os_id):
    with get_db() as conn:
        ordem = conn.execute("""
            SELECT os.*, c.nome AS cliente_nome, c.telefone AS cliente_telefone,
                   c.email AS cliente_email, c.endereco AS cliente_endereco
            FROM ordens_servico os
            JOIN clientes c ON c.id = os.cliente_id
            WHERE os.id = ?
        """, (os_id,)).fetchone()

    if not ordem:
        return "Ordem de Serviço não encontrada.", 404

    buffer = _gerar_pdf_os(ordem)
    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=False,
        download_name=f"{ordem['numero_os']}.pdf"
    )


@app.route("/admin/os/excluir/<int:os_id>", methods=["POST"])
@login_required
def admin_excluir_os(os_id):
    with get_db() as conn:
        conn.execute("DELETE FROM ordens_servico WHERE id = ?", (os_id,))
    flash("Ordem de Serviço excluída.", "sucesso")
    return redirect(url_for("admin_painel") + "#ordens")


if __name__ == "__main__":
    app.run(debug=False)