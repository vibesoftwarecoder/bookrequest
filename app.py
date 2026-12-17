import os, re, time, sqlite3, secrets, bcrypt
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, Response, session, redirect
import requests as req

# ---------------------------------------------------------------------------
# Config  (all overridable via environment variables)
# ---------------------------------------------------------------------------
READARR_URL         = os.environ.get("READARR_URL",          "http://readarr:8787")
READARR_KEY         = os.environ.get("READARR_KEY",          "")
QUALITY_PROFILE_ID  = int(os.environ.get("QUALITY_PROFILE_ID",  "1"))
METADATA_PROFILE_ID = int(os.environ.get("METADATA_PROFILE_ID", "1"))
ROOT_FOLDER         = os.environ.get("ROOT_FOLDER",          "/data/Books")
DATA_DIR            = os.environ.get("DATA_DIR",             "/data")
FLARESOLVERR_URL    = os.environ.get("FLARESOLVERR_URL",     "http://flaresolverr:8191")
HEADERS             = {"X-Api-Key": READARR_KEY}

os.makedirs(DATA_DIR, exist_ok=True)

app = Flask(__name__)

_key_file = os.path.join(DATA_DIR, ".secret")
if os.path.exists(_key_file):
    app.secret_key = open(_key_file).read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    open(_key_file, "w").write(app.secret_key)

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
DB_PATH = os.path.join(DATA_DIR, "bookrequest.db")

def get_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c

with get_db() as cx:
    cx.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    )""")
    cx.execute("""CREATE TABLE IF NOT EXISTS book_requests (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        foreign_book_id TEXT NOT NULL,
        title TEXT, author TEXT, cover TEXT,
        created_at TEXT DEFAULT (datetime('now')),
        UNIQUE(user_id, foreign_book_id)
    )""")

def user_count():
    with get_db() as cx:
        return cx.execute("SELECT COUNT(*) FROM users").fetchone()[0]

# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def g(*a, **kw):
        if "uid" not in session:
            return (jsonify({"error": "auth required"}), 401) if request.path.startswith("/api/") else redirect("/login")
        return f(*a, **kw)
    return g

def admin_required(f):
    @wraps(f)
    def g(*a, **kw):
        if "uid" not in session:
            return jsonify({"error": "auth required"}), 401
        with get_db() as cx:
            u = cx.execute("SELECT is_admin FROM users WHERE id=?", (session["uid"],)).fetchone()
        if not u or not u["is_admin"]:
            return jsonify({"error": "forbidden"}), 403
        return f(*a, **kw)
    return g

# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return Response(render_login(), mimetype="text/html")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    with get_db() as cx:
        u = cx.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not u or not bcrypt.checkpw(password.encode(), u["password_hash"]):
        return Response(render_login("Invalid username or password"), mimetype="text/html")
    session["uid"]      = u["id"]
    session["username"] = u["username"]
    session["is_admin"] = bool(u["is_admin"])
    return redirect("/")

@app.route("/register", methods=["GET", "POST"])
def register():
    first = user_count() == 0
    if request.method == "GET":
        return Response(render_register(first=first), mimetype="text/html")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    confirm  = request.form.get("confirm", "")
    if not username or not password:
        return Response(render_register("Username and password are required", first), mimetype="text/html")
    if password != confirm:
        return Response(render_register("Passwords do not match", first), mimetype="text/html")
    if len(password) < 6:
        return Response(render_register("Password must be at least 6 characters", first), mimetype="text/html")
    pw_hash  = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    is_admin = 1 if first else 0
    try:
        with get_db() as cx:
            cx.execute("INSERT INTO users (username, password_hash, is_admin) VALUES (?,?,?)",
                       (username, pw_hash, is_admin))
    except sqlite3.IntegrityError:
        return Response(render_register("Username already taken", first), mimetype="text/html")
    with get_db() as cx:
        u = cx.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    session["uid"]      = u["id"]
    session["username"] = u["username"]
    session["is_admin"] = bool(is_admin)
    return redirect("/")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")

# ---------------------------------------------------------------------------
# Main app
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def index():
    return Response(render_main(session["username"], session.get("is_admin", False)),
                    mimetype="text/html")

# ---------------------------------------------------------------------------
# Readarr helpers
# ---------------------------------------------------------------------------
def _add_book_to_readarr(book):
    # Readarr's lookup returns author=null; fetch the author object separately so the
    # validator doesn't crash on a null qualityProfileId reference.
    if not book.get("author"):
        author_term = book.get("authorTitle") or ""
        if author_term:
            ar = req.get(f"{READARR_URL}/api/v1/author/lookup",
                         params={"term": author_term}, headers=HEADERS, timeout=30)
            authors = ar.json()
            if authors and isinstance(authors, list):
                book["author"] = authors[0]

    # Readarr's AddSkyhookData calls .Single(x => x.Monitored) on editions;
    # the lookup result omits editions entirely, so build a minimal entry.
    if not book.get("editions"):
        feid = book.get("foreignEditionId", "")
        book["editions"] = [{"foreignEditionId": feid, "monitored": True}] if feid else []

    book.update({
        "monitored": True,
        "qualityProfileId": QUALITY_PROFILE_ID,
        "metadataProfileId": METADATA_PROFILE_ID,
        "rootFolderPath": ROOT_FOLDER,
        "addOptions": {"searchForNewBook": True},
    })
    if book.get("author"):
        book["author"].update({
            "monitored": True,
            "qualityProfileId": QUALITY_PROFILE_ID,
            "metadataProfileId": METADATA_PROFILE_ID,
            "rootFolderPath": ROOT_FOLDER,
        })
    return req.post(f"{READARR_URL}/api/v1/book", json=book,
                    headers={**HEADERS, "Content-Type": "application/json"}, timeout=30)

def _track_request(book, cover=""):
    fid = str(book.get("foreignBookId", ""))
    if not fid:
        return
    cover = cover or next(
        (i.get("remoteUrl", "") for i in book.get("images", []) if i.get("coverType") == "cover"), ""
    )
    with get_db() as cx:
        cx.execute(
            "INSERT OR IGNORE INTO book_requests (user_id, foreign_book_id, title, author, cover) VALUES (?,?,?,?,?)",
            (session["uid"], fid, book.get("title"),
             book.get("author", {}).get("authorName", ""), cover)
        )

def _parse_openlibrary_works(works):
    out = []
    for w in works:
        cover_id  = w.get("cover_id")
        cover_key = w.get("cover_edition_key", "")
        if cover_id:
            img = f"https://covers.openlibrary.org/b/id/{cover_id}-M.jpg"
        elif cover_key:
            img = f"https://covers.openlibrary.org/b/olid/{cover_key}-M.jpg"
        else:
            img = ""
        authors = w.get("authors", [])
        out.append({
            "title":  w.get("title", ""),
            "author": authors[0].get("name", "") if authors else "",
            "cover":  img,
            "year":   str(w.get("first_publish_year", "") or ""),
        })
    return out

def _parse_openlibrary_search(docs):
    out = []
    for doc in docs:
        cover_id = doc.get("cover_i")
        img = f"https://covers.openlibrary.org/b/id/{cover_id}-M.jpg" if cover_id else ""
        author_names = doc.get("author_name") or []
        out.append({
            "title":  doc.get("title", ""),
            "author": author_names[0] if author_names else "",
            "cover":  img,
            "year":   str(doc.get("first_publish_year", "") or ""),
        })
    return out

GENRES = [
    ("Fiction",     "fiction"),       ("Mystery",    "mystery"),
    ("Thriller",    "thriller"),      ("Sci-Fi",     "science_fiction"),
    ("Fantasy",     "fantasy"),       ("Romance",    "romance"),
    ("Horror",      "horror"),        ("Biography",  "biography"),
    ("History",     "history"),       ("Self-Help",  "self_help"),
    ("Business",    "business"),      ("Technology", "technology"),
    ("Cooking",     "cooking"),       ("Young Adult","young_adult"),
]

# ---------------------------------------------------------------------------
# Goodreads shelf scraping via FlareSolverr
# ---------------------------------------------------------------------------
GR_SHELVES = [
    ("New Releases",   "new-releases"),
    ("Best of 2026",   "best-books-of-2026"),
    ("Bestsellers",    "bestsellers"),
    ("Reading Now",    "currently-reading"),
]
_GR_VALID = {v for _, v in GR_SHELVES}

_gr_cache: dict = {}
_GR_TTL = 7200  # 2-hour cache — shelf lists rarely change mid-day

def _gr_fetch(url: str) -> str:
    entry = _gr_cache.get(url)
    if entry and time.time() - entry["t"] < _GR_TTL:
        return entry["html"]
    r = req.post(FLARESOLVERR_URL + "/v1", json={
        "cmd": "request.get", "url": url, "maxTimeout": 60000,
    }, timeout=90)
    r.raise_for_status()
    html = r.json()["solution"]["response"]
    _gr_cache[url] = {"html": html, "t": time.time()}
    return html

def _parse_gr_shelf(html: str) -> list:
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, "html.parser")
    books = []
    for el in soup.select(".elementList"):
        t = el.select_one(".bookTitle a") or el.select_one(".bookTitle")
        title = t.get_text(strip=True) if t else ""
        a = el.select_one(".authorName span") or el.select_one(".authorName")
        author = a.get_text(strip=True) if a else ""
        img = el.select_one("img[src*='compressed.photo.goodreads.com/books/']")
        cover_raw = img["src"] if img else ""
        cover = re.sub(r'\._(?:[A-Z]{2}\d+_)+', '', cover_raw) if cover_raw else ""
        if title:
            books.append({"title": title, "author": author, "cover": cover})
    return books[:24]

# ---------------------------------------------------------------------------
# API — search & add
# ---------------------------------------------------------------------------
@app.route("/api/search")
@login_required
def api_search():
    q = request.args.get("q", "").strip()
    if not q:
        return jsonify([])
    try:
        r = req.get(f"{READARR_URL}/api/v1/book/lookup",
                    params={"term": q}, headers=HEADERS, timeout=120)
        return jsonify(r.json())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/library")
@login_required
def api_library():
    try:
        r = req.get(f"{READARR_URL}/api/v1/book", headers=HEADERS, timeout=10)
        return jsonify([str(b["foreignBookId"]) for b in r.json()])
    except:
        return jsonify([])

@app.route("/api/add", methods=["POST"])
@login_required
def api_add():
    book = request.json
    try:
        r = _add_book_to_readarr(book)
        _track_request(book)
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/add-by-title", methods=["POST"])
@login_required
def api_add_by_title():
    data   = request.json
    title  = data.get("title", "")
    author = data.get("author", "")
    cover  = data.get("cover", "")
    try:
        r = req.get(f"{READARR_URL}/api/v1/book/lookup",
                    params={"term": f"{title} {author}".strip()},
                    headers=HEADERS, timeout=120)
        results = r.json()
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    if not results or not isinstance(results, list):
        return jsonify({"error": "Book not found in catalog"}), 404
    book = results[0]
    try:
        r2 = _add_book_to_readarr(book)
        _track_request(book, cover)
        return jsonify(r2.json()), r2.status_code
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# API — requests & queue
# ---------------------------------------------------------------------------
@app.route("/api/requests")
@login_required
def api_requests():
    try:
        with get_db() as cx:
            rows = cx.execute(
                "SELECT * FROM book_requests WHERE user_id=? ORDER BY created_at DESC",
                (session["uid"],)
            ).fetchall()
        if not rows:
            return jsonify([])
        try:
            books_r   = req.get(f"{READARR_URL}/api/v1/book", headers=HEADERS, timeout=10)
            queue_r   = req.get(f"{READARR_URL}/api/v1/queue", headers=HEADERS, timeout=10)
            queue_ids = {str(q.get("bookId")) for q in queue_r.json().get("records", [])}
            fid_map   = {str(b.get("foreignBookId")): b for b in books_r.json()}
        except:
            fid_map, queue_ids = {}, set()
        result = []
        for row in rows:
            fid = str(row["foreign_book_id"])
            b   = fid_map.get(fid)
            if b:
                bid    = str(b.get("id", ""))
                status = "available" if b.get("hasFile") else ("downloading" if bid in queue_ids else "wanted")
                cover  = next((i.get("remoteUrl","") for i in b.get("images",[]) if i.get("coverType")=="cover"), "") or row["cover"] or ""
                author = b.get("author",{}).get("authorName","") or row["author"] or ""
                title  = b.get("title","") or row["title"] or ""
            else:
                status = "searching"
                cover, author, title = row["cover"] or "", row["author"] or "", row["title"] or ""
            result.append({"id": fid, "title": title, "author": author, "cover": cover, "status": status})
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# API — community (popular & recent)
# ---------------------------------------------------------------------------
def _readarr_books_with_queue():
    books_r = req.get(f"{READARR_URL}/api/v1/book", headers=HEADERS, timeout=10)
    queue_r = req.get(f"{READARR_URL}/api/v1/queue", headers=HEADERS, timeout=10)
    queue_ids = {str(q.get("bookId")) for q in queue_r.json().get("records", [])}
    return books_r.json(), queue_ids

def _book_card(b, queue_ids, extra=None):
    bid    = str(b.get("id"))
    fid    = str(b.get("foreignBookId"))
    status = "available" if b.get("hasFile") else ("downloading" if bid in queue_ids else "wanted")
    cover  = next((i.get("remoteUrl","") for i in b.get("images",[]) if i.get("coverType")=="cover"), "")
    card   = {"id": fid, "title": b.get("title"),
              "author": b.get("author",{}).get("authorName",""), "cover": cover, "status": status}
    if extra:
        card.update(extra)
    return card

@app.route("/api/popular")
@login_required
def api_popular():
    try:
        with get_db() as cx:
            counts = {row[0]: row[1] for row in cx.execute(
                "SELECT foreign_book_id, COUNT(DISTINCT user_id) cnt "
                "FROM book_requests GROUP BY foreign_book_id ORDER BY cnt DESC"
            ).fetchall()}
        books, queue_ids = _readarr_books_with_queue()
        result = [_book_card(b, queue_ids, {"request_count": counts.get(str(b.get("foreignBookId")), 0)})
                  for b in books]
        result.sort(key=lambda x: -x["request_count"])
        return jsonify([r for r in result if r["request_count"] > 0][:20])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/recent")
@login_required
def api_recent():
    try:
        cutoff = (datetime.now() - timedelta(days=30)).isoformat()
        with get_db() as cx:
            recent_fids = [row[0] for row in cx.execute(
                "SELECT DISTINCT foreign_book_id FROM book_requests "
                "WHERE created_at > ? AND user_id != ? ORDER BY created_at DESC LIMIT 20",
                (cutoff, session["uid"])
            ).fetchall()]
        if not recent_fids:
            return jsonify([])
        books, queue_ids = _readarr_books_with_queue()
        fid_map = {str(b.get("foreignBookId")): b for b in books}
        return jsonify([_book_card(fid_map[fid], queue_ids) for fid in recent_fids if fid in fid_map])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# API — discovery
# ---------------------------------------------------------------------------
@app.route("/api/genres")
@login_required
def api_genres():
    return jsonify([{"label": l, "value": v} for l, v in GENRES])

@app.route("/api/gr-shelves")
@login_required
def api_gr_shelves():
    return jsonify([{"label": l, "value": v} for l, v in GR_SHELVES])

@app.route("/api/goodreads-shelf")
@login_required
def api_goodreads_shelf():
    shelf = request.args.get("shelf", "new-releases")
    page  = max(1, int(request.args.get("page", "1")))
    if shelf not in _GR_VALID:
        return jsonify({"error": "invalid shelf"}), 400
    try:
        url   = f"https://www.goodreads.com/shelf/show/{shelf}?page={page}"
        html  = _gr_fetch(url)
        books = _parse_gr_shelf(html)
        return jsonify(books)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/browse")
@login_required
def api_browse():
    genre  = request.args.get("genre", "fiction")
    sort   = request.args.get("sort", "")
    offset = max(0, int(request.args.get("offset", "0")))
    params = {"limit": 24, "offset": offset}
    if sort == "newest":
        params["sort"] = "new"
    try:
        r = req.get(f"https://openlibrary.org/subjects/{genre}.json",
                    params=params, timeout=10)
        return jsonify(_parse_openlibrary_works(r.json().get("works", [])))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

_FALLBACK_SUBJECTS = [
    ("Popular Fiction",  "fiction"),
    ("Thrillers",        "thriller"),
    ("Sci-Fi & Fantasy", "science_fiction"),
    ("Biography",        "biography"),
    ("Self-Help",        "self_help"),
    ("Mystery",          "mystery"),
]

@app.route("/api/recommendations")
@login_required
def api_recommendations():
    import random

    def _gr_fallback():
        try:
            html  = _gr_fetch("https://www.goodreads.com/shelf/show/bestsellers")
            books = _parse_gr_shelf(html)
            if books:
                return {"source": "goodreads", "sections": [{"label": "Bestsellers on Goodreads", "books": books}]}
        except:
            pass
        label, subject = random.choice(_FALLBACK_SUBJECTS)
        try:
            r = req.get(f"https://openlibrary.org/subjects/{subject}.json",
                        params={"limit": 24}, timeout=10)
            return {"source": "fallback",
                    "sections": [{"label": label,
                                  "books": _parse_openlibrary_works(r.json().get("works", []))}]}
        except:
            return {"source": "fallback", "sections": []}

    try:
        # Use SQLite author names — Readarr often stores books with null author objects
        with get_db() as cx:
            my_books = cx.execute(
                "SELECT author FROM book_requests WHERE user_id=? AND author!='' ORDER BY created_at DESC",
                (session["uid"],)
            ).fetchall()
        authors = list(dict.fromkeys(row["author"] for row in my_books if row["author"]))
        if not authors:
            return jsonify(_gr_fallback())

        random.shuffle(authors)
        sections, seen = [], set()
        for author in authors[:6]:
            if author in seen:
                continue
            seen.add(author)
            try:
                r = req.get("https://openlibrary.org/search.json", params={
                    "author": author, "limit": 8,
                    "fields": "key,title,author_name,cover_i,first_publish_year",
                }, timeout=10)
                books = _parse_openlibrary_search(r.json().get("docs", []))
                if books:
                    sections.append({"label": f"More by {author}", "books": books})
            except:
                continue
            if len(sections) >= 3:
                break

        if not sections:
            return jsonify(_gr_fallback())
        return jsonify({"source": "personal", "sections": sections})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# API — admin
# ---------------------------------------------------------------------------
@app.route("/api/admin/users")
@admin_required
def api_admin_users():
    with get_db() as cx:
        rows = cx.execute("SELECT id,username,is_admin,created_at FROM users ORDER BY created_at").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/admin/users/<int:uid>", methods=["DELETE"])
@admin_required
def api_admin_delete_user(uid):
    if uid == session["uid"]:
        return jsonify({"error": "Cannot delete yourself"}), 400
    with get_db() as cx:
        cx.execute("DELETE FROM users WHERE id=?", (uid,))
    return jsonify({"ok": True})

@app.route("/api/admin/users/<int:uid>/toggle-admin", methods=["POST"])
@admin_required
def api_admin_toggle(uid):
    if uid == session["uid"]:
        return jsonify({"error": "Cannot change your own role"}), 400
    with get_db() as cx:
        u = cx.execute("SELECT is_admin FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            return jsonify({"error": "not found"}), 404
        cx.execute("UPDATE users SET is_admin=? WHERE id=?", (0 if u["is_admin"] else 1, uid))
    return jsonify({"ok": True})

@app.route("/api/admin/requests")
@admin_required
def api_admin_requests():
    try:
        books_r   = req.get(f"{READARR_URL}/api/v1/book", headers=HEADERS, timeout=10)
        queue_r   = req.get(f"{READARR_URL}/api/v1/queue", headers=HEADERS, timeout=10)
        queue_ids = {str(q.get("bookId")) for q in queue_r.json().get("records", [])}
        fid_map   = {str(b.get("foreignBookId")): b for b in books_r.json()}
        with get_db() as cx:
            rows = cx.execute("""
                SELECT r.*, u.username FROM book_requests r
                JOIN users u ON r.user_id = u.id ORDER BY r.created_at DESC
            """).fetchall()
        result = []
        for row in rows:
            b      = fid_map.get(str(row["foreign_book_id"]))
            status = "unknown"
            if b:
                bid    = str(b.get("id"))
                status = "available" if b.get("hasFile") else ("downloading" if bid in queue_ids else "wanted")
            result.append({"id": row["id"], "title": row["title"], "author": row["author"],
                           "cover": row["cover"], "username": row["username"],
                           "status": status, "created_at": row["created_at"]})
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# HTML rendering
# ---------------------------------------------------------------------------
_CSS_SHARED = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#111827;color:#f9fafb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;min-height:100vh}
a{color:#f97316;text-decoration:none}
input{background:#1f2937;border:2px solid #374151;border-radius:.4rem;color:#f9fafb;font-size:.9rem;outline:none;padding:.6rem .9rem;width:100%;transition:border-color .15s}
input:focus{border-color:#f97316}input::placeholder{color:#6b7280}
.btn-primary{background:#f97316;border:none;border-radius:.4rem;color:#fff;cursor:pointer;font-size:.95rem;font-weight:600;padding:.7rem;transition:background .15s;width:100%}
.btn-primary:hover{background:#ea6c0a}
.err{background:#7f1d1d;border-radius:.4rem;color:#fca5a5;font-size:.85rem;padding:.6rem .9rem;margin-bottom:1rem}
"""

def render_login(error=""):
    err_html = f'<div class="err">{error}</div>' if error else ""
    return f"""<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Book Requests — Sign In</title><style>{_CSS_SHARED}
.wrap{{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem}}
.card{{background:#1f2937;border-radius:.75rem;border:1px solid #374151;padding:2rem;width:100%;max-width:360px}}
.logo{{display:flex;align-items:center;gap:.6rem;margin-bottom:1.75rem}}
.logo h1{{font-size:1.3rem;font-weight:700}}.logo h1 span{{color:#f97316}}
.field{{margin-bottom:1rem}}.field label{{display:block;font-size:.8rem;font-weight:600;color:#9ca3af;margin-bottom:.4rem;text-transform:uppercase;letter-spacing:.05em}}
.foot{{margin-top:1.25rem;text-align:center;font-size:.82rem;color:#6b7280}}
</style></head><body><div class="wrap"><div class="card">
  <div class="logo"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#f97316" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>
  <h1>Book <span>Requests</span></h1></div>
  {err_html}
  <form method="POST">
    <div class="field"><label>Username</label><input name="username" autocomplete="username" autofocus></div>
    <div class="field"><label>Password</label><input name="password" type="password" autocomplete="current-password"></div>
    <button class="btn-primary" type="submit">Sign In</button>
  </form>
  <div class="foot">Don't have an account? <a href="/register">Register</a></div>
</div></div></body></html>"""

def render_register(error="", first=False):
    err_html  = f'<div class="err">{error}</div>' if error else ""
    note_html = '<div class="admin-note">You will be the admin — first account created.</div>' if first else ""
    return f"""<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Book Requests — Register</title><style>{_CSS_SHARED}
.wrap{{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem}}
.card{{background:#1f2937;border-radius:.75rem;border:1px solid #374151;padding:2rem;width:100%;max-width:360px}}
.logo{{display:flex;align-items:center;gap:.6rem;margin-bottom:.5rem}}
.logo h1{{font-size:1.3rem;font-weight:700}}.logo h1 span{{color:#f97316}}
.subtitle{{font-size:.82rem;color:#9ca3af;margin-bottom:1.5rem}}
.field{{margin-bottom:1rem}}.field label{{display:block;font-size:.8rem;font-weight:600;color:#9ca3af;margin-bottom:.4rem;text-transform:uppercase;letter-spacing:.05em}}
.foot{{margin-top:1.25rem;text-align:center;font-size:.82rem;color:#6b7280}}
.admin-note{{background:#1c3a2b;border:1px solid #166534;border-radius:.4rem;color:#4ade80;font-size:.8rem;padding:.5rem .75rem;margin-bottom:1rem}}
</style></head><body><div class="wrap"><div class="card">
  <div class="logo"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#f97316" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>
  <h1>Book <span>Requests</span></h1></div>
  <p class="subtitle">Create your account</p>
  {note_html}{err_html}
  <form method="POST">
    <div class="field"><label>Username</label><input name="username" autocomplete="username" autofocus></div>
    <div class="field"><label>Password</label><input name="password" type="password" autocomplete="new-password"></div>
    <div class="field"><label>Confirm Password</label><input name="confirm" type="password" autocomplete="new-password"></div>
    <button class="btn-primary" type="submit">Create Account</button>
  </form>
  <div class="foot">Already have an account? <a href="/login">Sign in</a></div>
</div></div></body></html>"""

def render_main(username, is_admin):
    admin_js  = "true" if is_admin else "false"
    admin_tab = "" if is_admin else "display:none"
    return f"""<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Book Requests</title>
<style>
{_CSS_SHARED}
header{{background:#1f2937;padding:.85rem 1.25rem;display:flex;align-items:center;gap:.75rem;border-bottom:1px solid #374151;position:sticky;top:0;z-index:10}}
header h1{{font-size:1.1rem;font-weight:700;flex:1}}.logo-icon{{flex-shrink:0}}
header h1 span{{color:#f97316}}
.user-chip{{display:flex;align-items:center;gap:.5rem;font-size:.82rem;color:#9ca3af;white-space:nowrap}}
.user-chip strong{{color:#f9fafb}}
.logout-btn{{background:transparent;border:1px solid #374151;border-radius:.35rem;color:#9ca3af;cursor:pointer;font-size:.75rem;padding:.3rem .6rem;transition:all .15s}}
.logout-btn:hover{{border-color:#f97316;color:#f97316}}
.tabs{{background:#1f2937;border-bottom:1px solid #374151;display:flex;overflow-x:auto;padding:0 1rem;position:sticky;top:57px;z-index:9;scrollbar-width:none}}
.tabs::-webkit-scrollbar{{display:none}}
.tab{{border-bottom:2px solid transparent;color:#9ca3af;cursor:pointer;font-size:.82rem;font-weight:600;margin-bottom:-1px;padding:.6rem 1rem;transition:color .15s,border-color .15s;white-space:nowrap}}
.tab.active{{border-bottom-color:#f97316;color:#f97316}}
.tab:hover:not(.active){{color:#f9fafb}}
.pane{{display:none}}.pane.active{{display:block}}
.search-wrap{{max-width:640px;margin:1.5rem auto;padding:0 1rem}}
.search-box{{position:relative}}
.search-box svg{{position:absolute;left:.85rem;top:50%;transform:translateY(-50%);color:#6b7280;pointer-events:none}}
#q{{padding:.8rem 1rem .8rem 2.75rem}}
.section-label{{color:#9ca3af;font-size:.78rem;font-weight:700;letter-spacing:.06em;max-width:1200px;margin:0 auto;padding:.75rem 1rem .4rem;text-transform:uppercase}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:1rem;max-width:1200px;margin:0 auto;padding:0 1rem 2rem}}
.card{{background:#1f2937;border-radius:.5rem;display:flex;flex-direction:column;overflow:hidden;transition:transform .2s,box-shadow .2s}}
.card:hover{{transform:translateY(-3px);box-shadow:0 8px 24px rgba(0,0,0,.5)}}
.cover-wrap{{aspect-ratio:2/3;background:#374151;flex-shrink:0;overflow:hidden;position:relative;width:100%}}
.cover-wrap img{{display:block;height:100%;object-fit:cover;width:100%}}
.cover-ph{{align-items:center;background:linear-gradient(135deg,#374151 0%,#1e293b 100%);display:flex;flex-direction:column;gap:.5rem;inset:0;justify-content:center;padding:.75rem;position:absolute;text-align:center}}
.cover-ph svg{{opacity:.3}}
.cover-ph span{{-webkit-box-orient:vertical;-webkit-line-clamp:4;color:#9ca3af;display:-webkit-box;font-size:.7rem;line-height:1.3;overflow:hidden}}
.card-body{{display:flex;flex-direction:column;flex:1;gap:.3rem;padding:.6rem}}
.card-title{{-webkit-box-orient:vertical;-webkit-line-clamp:2;display:-webkit-box;font-size:.78rem;font-weight:600;line-height:1.3;overflow:hidden}}
.card-author{{color:#9ca3af;font-size:.7rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.btn{{border:none;border-radius:.35rem;cursor:pointer;font-size:.72rem;font-weight:600;margin-top:auto;padding:.38rem;transition:background .15s,color .15s;width:100%}}
.btn-req{{background:#f97316;color:#fff}}.btn-req:hover{{background:#ea6c0a}}
.btn-added{{background:#374151;color:#6b7280;cursor:default}}
.btn-loading{{background:#374151;color:#9ca3af;cursor:default}}
.btn-ok{{background:#16a34a;color:#fff;cursor:default}}
.btn-err{{background:#dc2626;color:#fff}}
.badge{{border-radius:.3rem;display:block;font-size:.68rem;font-weight:700;letter-spacing:.04em;margin-top:auto;padding:.25rem .55rem;text-align:center;text-transform:uppercase;width:100%}}
.badge-available{{background:#14532d;color:#4ade80}}
.badge-downloading{{background:#1e3a5f;color:#60a5fa}}
.badge-wanted{{background:#78350f;color:#fb923c}}
.badge-searching{{background:#1e1e3f;color:#a78bfa}}
.genre-bar{{display:flex;flex-wrap:wrap;gap:.5rem;max-width:1200px;margin:1rem auto .5rem;padding:0 1rem}}
.genre-pill{{background:#1f2937;border:1px solid #374151;border-radius:2rem;color:#9ca3af;cursor:pointer;font-size:.78rem;font-weight:600;padding:.35rem .9rem;transition:all .15s}}
.genre-pill.active,.genre-pill:hover{{background:#f97316;border-color:#f97316;color:#fff}}
.admin-wrap{{max-width:960px;margin:1.5rem auto;padding:0 1rem}}
.admin-section{{margin-bottom:2rem}}
.admin-section h2{{font-size:.85rem;font-weight:700;color:#9ca3af;text-transform:uppercase;letter-spacing:.06em;margin-bottom:.75rem}}
table{{border-collapse:collapse;font-size:.82rem;width:100%}}
th{{border-bottom:1px solid #374151;color:#6b7280;font-weight:600;padding:.5rem .75rem;text-align:left}}
td{{border-bottom:1px solid #1f2937;padding:.5rem .75rem;vertical-align:middle}}
.a-badge{{border-radius:.25rem;font-size:.68rem;font-weight:700;padding:.15rem .45rem;text-transform:uppercase}}
.a-badge-admin{{background:#1e3a5f;color:#60a5fa}}
.a-badge-user{{background:#374151;color:#9ca3af}}
.btn-sm{{background:transparent;border:1px solid #374151;border-radius:.3rem;color:#9ca3af;cursor:pointer;font-size:.72rem;padding:.25rem .55rem;transition:all .15s}}
.btn-sm:hover{{border-color:#f97316;color:#f97316}}
.btn-sm.del:hover{{border-color:#dc2626;color:#dc2626}}
.status{{color:#6b7280;font-size:.9rem;padding:3rem 1rem;text-align:center}}
.spinner{{animation:spin .7s linear infinite;border:3px solid #374151;border-radius:50%;border-top-color:#f97316;height:2rem;margin:3rem auto;width:2rem}}
@keyframes spin{{to{{transform:rotate(360deg)}}}}
</style></head><body>

<header>
  <svg class="logo-icon" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#f97316" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>
  </svg>
  <h1>Book <span>Requests</span></h1>
  <div class="user-chip">
    <strong>{username}</strong>
    <form method="POST" action="/logout" style="margin:0">
      <button class="logout-btn" type="submit">Sign out</button>
    </form>
  </div>
</header>

<div class="tabs" id="tabs">
  <div class="tab active" data-pane="search">Search</div>
  <div class="tab" data-pane="browse">Browse</div>
  <div class="tab" data-pane="new-releases">New Releases</div>
  <div class="tab" data-pane="recommendations">Recommendations</div>
  <div class="tab" data-pane="requests">My Requests</div>
  <div class="tab" data-pane="admin" style="{admin_tab}">Admin</div>
</div>

<div class="pane active" id="pane-search">
  <div class="search-wrap">
    <div class="search-box">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
      </svg>
      <input id="q" type="search" placeholder="Search for a book or author…" autocomplete="off" autofocus>
    </div>
  </div>
  <div id="search-results"></div>
</div>

<div class="pane" id="pane-browse">
  <div class="genre-bar" id="browse-genres"></div>
  <div id="browse-results"></div>
</div>

<div class="pane" id="pane-new-releases">
  <div class="genre-bar" id="nr-period-bar" style="margin-bottom:0"></div>
  <div id="nr-trending-results"></div>
  <div class="genre-bar" id="nr-genres" style="margin-top:.5rem"></div>
  <div id="nr-results"></div>
</div>

<div class="pane" id="pane-recommendations">
  <div id="rec-results"></div>
</div>

<div class="pane" id="pane-requests">
  <div id="req-results"></div>
</div>

<div class="pane" id="pane-admin">
  <div class="admin-wrap">
    <div class="admin-section"><h2>Users</h2><div id="admin-users"></div></div>
    <div class="admin-section"><h2>All Requests</h2><div id="admin-requests"></div></div>
  </div>
</div>

<script>
const IS_ADMIN = {admin_js};
const store = {{}};
let library = new Set();
let genreList = [];
let activeGenreBrowse = 'fiction';
let activeGenreNR    = 'fiction';

fetch('/api/library').then(r=>r.json()).then(ids=>{{ library = new Set(ids); }});
const GR_SHELVES = [{{'label':'New Releases','value':'new-releases'}},{{'label':'Best of 2026','value':'best-books-of-2026'}},{{'label':'Bestsellers','value':'bestsellers'}},{{'label':'Reading Now','value':'currently-reading'}}];
let activeShelf = 'new-releases';

fetch('/api/genres').then(r=>r.json()).then(g=>{{
  genreList = g;
  buildPills('browse-genres', activeGenreBrowse, genre=>{{
    activeGenreBrowse = genre;
    loadBrowse(genre, 'relevance', 'browse-results');
  }});
  buildPills('nr-genres', activeGenreNR, genre=>{{
    activeGenreNR = genre;
    loadBrowse(genre, 'newest', 'nr-results');
  }});
  buildPills('nr-period-bar', activeShelf, shelf=>{{
    activeShelf = shelf;
    loadShelf(shelf);
  }}, GR_SHELVES);
}});

document.getElementById('tabs').addEventListener('click', e=>{{
  const tab = e.target.closest('.tab');
  if (!tab) return;
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('active'));
  tab.classList.add('active');
  document.getElementById('pane-'+tab.dataset.pane).classList.add('active');
  const p = tab.dataset.pane;
  if (p==='browse'       && !document.querySelector('#browse-results .card'))       loadBrowse(activeGenreBrowse,'relevance','browse-results');
  if (p==='new-releases' && !document.querySelector('#nr-trending-results .card')) loadShelf(activeShelf);
  if (p==='recommendations')  loadRecs();
  if (p==='requests')         loadRequests();
  if (p==='admin')            loadAdmin();
}});

let debounce;
document.getElementById('q').addEventListener('input', e=>{{
  clearTimeout(debounce);
  const q = e.target.value.trim();
  const el = document.getElementById('search-results');
  if (!q) {{ el.innerHTML=''; return; }}
  debounce = setTimeout(async()=>{{
    el.innerHTML='<div class="spinner"></div>';
    try {{
      const r = await fetch('/api/search?q='+encodeURIComponent(q));
      const data = await r.json();
      if (Array.isArray(data) && data.length) {{
        data.forEach(b=>{{ store[b.foreignBookId]=b; }});
        el.innerHTML='<div class="grid">'+data.map(searchCard).join('')+'</div>';
      }} else {{
        el.innerHTML='<div class="status">'+(data.error?'Error: '+esc(data.error):'No results found.')+'</div>';
      }}
    }} catch{{ el.innerHTML='<div class="status">Search failed.</div>'; }}
  }}, 500);
}});

document.getElementById('search-results').addEventListener('click', async e=>{{
  const btn = e.target.closest('button[data-id]');
  if (!btn||btn.disabled) return;
  const book = store[btn.dataset.id];
  if (!book) return;
  await doAdd(btn, ()=>fetch('/api/add',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(book)}}));
  if (btn.classList.contains('btn-ok')) library.add(String(btn.dataset.id));
}});

function buildPills(containerId, active, onClick, list) {{
  const items = list || genreList;
  const el = document.getElementById(containerId);
  el.innerHTML = items.map(g=>`<button class="genre-pill${{g.value===active?' active':''}}" data-genre="${{g.value}}">${{g.label}}</button>`).join('');
  el.addEventListener('click', e=>{{
    const pill = e.target.closest('.genre-pill');
    if (!pill) return;
    el.querySelectorAll('.genre-pill').forEach(p=>p.classList.remove('active'));
    pill.classList.add('active');
    onClick(pill.dataset.genre);
  }});
}}

async function loadShelf(shelf, page, append) {{
  page = page || 1; append = !!append;
  const el = document.getElementById('nr-trending-results');
  if (!append) {{
    el.innerHTML='<div class="status" style="color:#6b7280;padding:1rem 1rem .25rem;font-size:.8rem">Fetching real-time data from Goodreads — first load may take ~20s…</div><div class="spinner"></div>';
  }} else {{ const lm=el.querySelector('.load-more-wrap'); if(lm) lm.remove(); }}
  try {{
    const data = await (await fetch('/api/goodreads-shelf?shelf='+encodeURIComponent(shelf)+'&page='+page)).json();
    const lbl = (GR_SHELVES.find(s=>s.value===shelf)||{{}}).label || shelf;
    if (!append) {{
      el.innerHTML = data.error ? '<div class="status">'+esc(data.error)+'</div>'
        : data.length ? '<div class="section-label">'+esc(lbl)+'</div><div class="grid">'+data.map(discoveryCard).join('')+'</div>'
        : '<div class="status">No results found.</div>';
    }} else if (data.length) {{
      const grid=el.querySelector('.grid'); if(grid) grid.insertAdjacentHTML('beforeend', data.map(discoveryCard).join(''));
    }}
    if (!data.error && data.length >= 20) {{
      el.insertAdjacentHTML('beforeend',
        `<div class="load-more-wrap" style="text-align:center;padding:.75rem 1rem 1.5rem"><button class="genre-pill" onclick="loadShelf('${{escA(shelf)}}',${{page+1}},true)">Load more</button></div>`);
    }}
  }} catch {{ if(!append) el.innerHTML='<div class="status">Failed to load.</div>'; }}
}}

async function loadBrowse(genre, sort, resultId, offset) {{
  offset = offset || 0;
  const el = document.getElementById(resultId);
  if (!offset) {{ el.innerHTML='<div class="spinner"></div>'; }}
  else {{ const lm=el.querySelector('.load-more-wrap'); if(lm) lm.remove(); }}
  try {{
    const r = await fetch(`/api/browse?genre=${{encodeURIComponent(genre)}}&sort=${{sort}}&offset=${{offset}}`);
    const data = await r.json();
    if (data.error) {{ if(!offset) el.innerHTML='<div class="status">'+esc(data.error)+'</div>'; return; }}
    if (!data.length && !offset) {{ el.innerHTML='<div class="status">No results.</div>'; return; }}
    if (data.length) {{
      if (!offset) {{
        el.innerHTML='<div class="grid">'+data.map(discoveryCard).join('')+'</div>';
      }} else {{
        const grid=el.querySelector('.grid'); if(grid) grid.insertAdjacentHTML('beforeend', data.map(discoveryCard).join(''));
      }}
      if (data.length >= 24) {{
        el.insertAdjacentHTML('beforeend',
          `<div class="load-more-wrap" style="text-align:center;padding:.75rem 1rem 1.5rem"><button class="genre-pill" onclick="loadBrowse('${{escA(genre)}}','${{sort}}','${{resultId}}',${{offset+24}})">Load more</button></div>`);
      }}
    }}
  }} catch {{ if(!offset) el.innerHTML='<div class="status">Failed to load.</div>'; }}
}}

document.getElementById('browse-results').addEventListener('click', e=>handleDiscovery(e));
document.getElementById('nr-trending-results').addEventListener('click', e=>handleDiscovery(e));
document.getElementById('nr-results').addEventListener('click', e=>handleDiscovery(e));
document.getElementById('rec-results').addEventListener('click', e=>handleDiscovery(e));

async function loadRecs() {{
  const el = document.getElementById('rec-results');
  el.innerHTML='<div class="spinner"></div>';

  const [popularR, recentR, personalR] = await Promise.allSettled([
    fetch('/api/popular').then(r=>r.json()),
    fetch('/api/recent').then(r=>r.json()),
    fetch('/api/recommendations').then(r=>r.json()),
  ]);

  let html = '';

  const popular = popularR.status==='fulfilled' && !popularR.value.error ? popularR.value : [];
  if (popular.length) {{
    html += '<div class="section-label">Popular on this server</div>'
          + '<div class="grid">'+popular.map(communityCard).join('')+'</div>';
  }}

  const recent = recentR.status==='fulfilled' && !recentR.value.error ? recentR.value : [];
  if (recent.length) {{
    html += '<div class="section-label">Recently added</div>'
          + '<div class="grid">'+recent.map(communityCard).join('')+'</div>';
  }}

  const personal = personalR.status==='fulfilled' && !personalR.value.error ? personalR.value : null;
  if (personal?.sections?.length) {{
    personal.sections.forEach(s=>{{
      html += '<div class="section-label">'+esc(s.label)+'</div>'
            + '<div class="grid">'+s.books.map(discoveryCard).join('')+'</div>';
    }});
  }}

  el.innerHTML = html || '<div class="status">Nothing to show yet — search for a book to get started.</div>';
}}

async function loadRequests() {{
  const el = document.getElementById('req-results');
  el.innerHTML='<div class="spinner"></div>';
  try {{
    const data = await (await fetch('/api/requests')).json();
    el.innerHTML = data.length ? '<div class="grid">'+data.map(reqCard).join('')+'</div>'
                               : '<div class="status">No requests yet.</div>';
  }} catch{{ el.innerHTML='<div class="status">Failed to load.</div>'; }}
}}

async function loadAdmin() {{
  loadAdminUsers(); loadAdminRequests();
}}
async function loadAdminUsers() {{
  const el = document.getElementById('admin-users');
  const users = await (await fetch('/api/admin/users')).json();
  el.innerHTML = '<table><thead><tr><th>Username</th><th>Role</th><th>Joined</th><th></th></tr></thead><tbody>'
    + users.map(u=>`<tr>
        <td>${{esc(u.username)}}</td>
        <td><span class="a-badge ${{u.is_admin?'a-badge-admin':'a-badge-user'}}">${{u.is_admin?'Admin':'User'}}</span></td>
        <td style="color:#6b7280">${{u.created_at.slice(0,10)}}</td>
        <td style="display:flex;gap:.4rem">
          <button class="btn-sm" onclick="toggleAdmin(${{u.id}})">${{u.is_admin?'Remove admin':'Make admin'}}</button>
          <button class="btn-sm del" onclick="deleteUser(${{u.id}})">Delete</button>
        </td></tr>`).join('')
    + '</tbody></table>';
}}
async function loadAdminRequests() {{
  const el = document.getElementById('admin-requests');
  const data = await (await fetch('/api/admin/requests')).json();
  if (!data.length) {{ el.innerHTML='<div class="status" style="padding:1rem 0;text-align:left">No requests yet.</div>'; return; }}
  const BC={{'available':'badge-available','downloading':'badge-downloading','wanted':'badge-wanted','unknown':'badge-wanted'}};
  const BT={{'available':'Available','downloading':'Downloading','wanted':'Searching','unknown':'Unknown'}};
  el.innerHTML = '<table><thead><tr><th>Book</th><th>Author</th><th>Requested by</th><th>Status</th><th>Date</th></tr></thead><tbody>'
    + data.map(r=>`<tr>
        <td>${{esc(r.title||'')}}</td><td style="color:#9ca3af">${{esc(r.author||'')}}</td>
        <td>${{esc(r.username)}}</td>
        <td><span class="badge ${{BC[r.status]}}" style="width:auto;display:inline-block">${{BT[r.status]}}</span></td>
        <td style="color:#6b7280">${{(r.created_at||'').slice(0,10)}}</td></tr>`).join('')
    + '</tbody></table>';
}}
async function toggleAdmin(uid) {{ await fetch(`/api/admin/users/${{uid}}/toggle-admin`,{{method:'POST'}}); loadAdminUsers(); }}
async function deleteUser(uid)  {{ if(!confirm('Delete this user?')) return; await fetch(`/api/admin/users/${{uid}}`,{{method:'DELETE'}}); loadAdminUsers(); }}

function searchCard(b) {{
  const id=b.foreignBookId, title=esc(b.title||''), auth=esc(b.author?.authorName||'');
  const img=(b.images||[]).find(i=>i.coverType==='cover')?.remoteUrl||'';
  const inLib=library.has(String(id));
  const cover=img?`<img src="${{esc(img)}}" alt="${{title}}" loading="lazy" onerror="this.parentNode.innerHTML=ph('${{escA(b.title||'')}}')">`:ph(b.title||'');
  const [cls,txt,dis]=inLib?['btn-added','&#10003; Added','disabled']:['btn-req','Request',''];
  return `<div class="card"><div class="cover-wrap">${{cover}}</div>
    <div class="card-body"><div class="card-title">${{title}}</div><div class="card-author">${{auth}}</div>
    <button class="btn ${{cls}}" ${{dis}} data-id="${{id}}">${{txt}}</button></div></div>`;
}}
function discoveryCard(b) {{
  const title=esc(b.title||''), auth=esc(b.author||'');
  const cover=b.cover?`<img src="${{esc(b.cover)}}" alt="${{title}}" loading="lazy" onerror="this.parentNode.innerHTML=ph('${{escA(b.title||'')}}')">`:ph(b.title||'');
  return `<div class="card"><div class="cover-wrap">${{cover}}</div>
    <div class="card-body"><div class="card-title">${{title}}</div><div class="card-author">${{auth}}</div>
    <button class="btn btn-req" data-title="${{escA(b.title||'')}}" data-author="${{escA(b.author||'')}}" data-cover="${{escA(b.cover||'')}}">Request</button>
    </div></div>`;
}}
function reqCard(b) {{
  const title=esc(b.title||''), auth=esc(b.author||'');
  const cover=b.cover?`<img src="${{esc(b.cover)}}" alt="${{title}}" loading="lazy" onerror="this.parentNode.innerHTML=ph('${{escA(b.title||'')}}')">`:ph(b.title||'');
  const [cls,txt]={{available:['badge-available','&#10003; Available'],downloading:['badge-downloading','&#8595; Downloading'],wanted:['badge-wanted','&#8981; Searching'],searching:['badge-searching','&#8943; Pending']}}[b.status]||['badge-wanted','&#8981; Searching'];
  return `<div class="card"><div class="cover-wrap">${{cover}}</div>
    <div class="card-body"><div class="card-title">${{title}}</div><div class="card-author">${{auth}}</div>
    <div class="badge ${{cls}}">${{txt}}</div></div></div>`;
}}
function communityCard(b) {{
  const title=esc(b.title||''), auth=esc(b.author||'');
  const cover=b.cover?`<img src="${{esc(b.cover)}}" alt="${{title}}" loading="lazy" onerror="this.parentNode.innerHTML=ph('${{escA(b.title||'')}}')">`:ph(b.title||'');
  const [cls,txt]={{available:['badge-available','&#10003; Available'],downloading:['badge-downloading','&#8595; Downloading'],wanted:['badge-wanted','&#8981; Searching']}}[b.status]||['badge-wanted','&#8981; Searching'];
  const countBadge = b.request_count>1 ? `<div style="font-size:.65rem;color:#6b7280;text-align:center;margin-top:.2rem">${{b.request_count}} users</div>` : '';
  return `<div class="card"><div class="cover-wrap">${{cover}}</div>
    <div class="card-body"><div class="card-title">${{title}}</div><div class="card-author">${{auth}}</div>
    <div class="badge ${{cls}}">${{txt}}</div>${{countBadge}}</div></div>`;
}}

async function handleDiscovery(e) {{
  const btn=e.target.closest('button[data-title]');
  if (!btn||btn.disabled) return;
  const {{title,author,cover}}=btn.dataset;
  await doAdd(btn, ()=>fetch('/api/add-by-title',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{title,author,cover}})}}));
}}

async function doAdd(btn, fetchFn) {{
  btn.disabled=true; btn.className='btn btn-loading'; btn.innerHTML='Adding&hellip;';
  try {{
    const r=await fetchFn();
    if (r.ok||r.status===201||r.status===400) {{
      btn.className='btn btn-ok';
      btn.innerHTML=r.status===400?'&#10003; Added':'&#10003; Requested';
    }} else throw new Error('HTTP '+r.status);
  }} catch {{
    btn.className='btn btn-err'; btn.textContent='Error'; btn.disabled=false;
    setTimeout(()=>{{btn.className='btn btn-req';btn.textContent='Request';}},3000);
  }}
}}

function ph(t) {{
  return `<div class="cover-ph"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#9ca3af" stroke-width="1.5"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg><span>${{esc(t)}}</span></div>`;
}}
function esc(s)  {{ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }}
function escA(s) {{ return String(s).replace(/'/g,"\\\'").replace(/"/g,'&quot;'); }}
</script></body></html>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8484, debug=False)
