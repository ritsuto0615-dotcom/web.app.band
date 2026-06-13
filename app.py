from flask import Flask, render_template, request, redirect, url_for, session
import psycopg2
import bcrypt
import os
from datetime import timedelta

app = Flask(__name__)

# =========================
# セキュリティ・セッション設定
# =========================
app.secret_key = os.environ.get("SECRET_KEY", "dev_secret")

# 🔐 ログイン保持（7日）
app.permanent_session_lifetime = timedelta(days=7)


# =========================
# DB接続（Render PostgreSQL）
# =========================
def get_db():
    return psycopg2.connect(os.environ["DATABASE_URL"])


# =========================
# 初期化
# =========================
def init_db():
    conn = get_db()
    cur = conn.cursor()

    # ユーザー
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        name TEXT,
        part TEXT,
        password_hash TEXT,
        group_code TEXT
    )
    """)

    # 投稿
    cur.execute("""
    CREATE TABLE IF NOT EXISTS posts (
        id SERIAL PRIMARY KEY,
        user_name TEXT,
        part TEXT,
        content TEXT,
        type TEXT,
        group_code TEXT
    )
    """)

    conn.commit()
    conn.close()


init_db()


# =========================
# パスワード処理
# =========================
def hash_pw(pw):
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()

def check_pw(pw, hashed):
    return bcrypt.checkpw(pw.encode(), hashed.encode())


# =========================
# ログイン（団体コード）
# =========================
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form["name"]
        password = request.form["password"]
        group_code = request.form["group_code"]

        conn = get_db()
        cur = conn.cursor()

        cur.execute("""
        SELECT name, part, password_hash, group_code
        FROM users
        WHERE name=%s AND group_code=%s
        """, (name, group_code))

        user = cur.fetchone()
        conn.close()

        if not user:
            return "ログイン失敗（ユーザーなし）"

        db_name, part, pw_hash, db_group = user

        if not check_pw(password, pw_hash):
            return "ログイン失敗（パスワード違い）"

        # 🔥 ログイン成功
        session.permanent = True
        session["name"] = db_name
        session["part"] = part
        session["group_code"] = db_group

        return redirect(url_for("home"))


    return render_template("login.html")


# =========================
# 新規登録
# =========================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"]
        part = request.form["part"]
        password = request.form["password"]
        group_code = request.form["group_code"]

        conn = get_db()
        cur = conn.cursor()

        cur.execute("""
        INSERT INTO users (name, part, password_hash, group_code)
        VALUES (%s, %s, %s, %s)
        """, (name, part, hash_pw(password), group_code))

        conn.commit()
        conn.close()

        return redirect(url_for("login"))

    return render_template("register.html")


# =========================
# ホーム
# =========================
@app.route("/home")
def home():
    if "name" not in session:
        return redirect(url_for("login"))

    return render_template("home.html", name=session["name"])


# =========================
# 投稿
# =========================
@app.route("/post", methods=["GET", "POST"])
def post():
    if "name" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        content = request.form["content"]
        post_type = request.form["type"]

        conn = get_db()
        cur = conn.cursor()

        cur.execute("""
        INSERT INTO posts (user_name, part, content, type, group_code)
        VALUES (%s, %s, %s, %s, %s)
        """, (
            session["name"],
            session["part"],
            content,
            post_type,
            session["group_code"]
        ))

        conn.commit()
        conn.close()

        return redirect(url_for("list_posts"))

    return render_template("post.html")


# =========================
# 一覧（個人・パート・全体）
# =========================
@app.route("/list")
def list_posts():
    if "name" not in session:
        return redirect(url_for("login"))

    mode = request.args.get("mode", "all")

    conn = get_db()
    cur = conn.cursor()

    if mode == "personal":
        cur.execute("""
        SELECT user_name, part, content, type
        FROM posts
        WHERE group_code=%s AND user_name=%s
        ORDER BY id DESC
        """, (session["group_code"], session["name"]))

    elif mode == "part":
        cur.execute("""
        SELECT user_name, part, content, type
        FROM posts
        WHERE group_code=%s AND part=%s
        ORDER BY id DESC
        """, (session["group_code"], session["part"]))

    else:
        cur.execute("""
        SELECT user_name, part, content, type
        FROM posts
        WHERE group_code=%s
        ORDER BY id DESC
        """, (session["group_code"],))

    posts = cur.fetchall()
    conn.close()

    return render_template("list.html", posts=posts, mode=mode)


# =========================
# ログアウト
# =========================
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================
# 起動
# =========================
if __name__ == "__main__":
    app.run(debug=True)