import sqlite3

DB_PATH = "app.db"
SORTABLE = {"created", "title"}


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def find_user(username):
    cur = get_conn().cursor()
    cur.execute("SELECT id, username, role FROM users WHERE username = '%s'" % username)
    return cur.fetchone()


def find_user_v2(username):
    cur = get_conn().cursor()
    cur.execute("SELECT id, username, role FROM users WHERE username = ?", (username,))
    return cur.fetchone()


def list_posts(order_by):
    column = order_by if order_by in SORTABLE else "created"
    cur = get_conn().cursor()
    cur.execute(f"SELECT id, title FROM posts ORDER BY {column}")
    return cur.fetchall()
