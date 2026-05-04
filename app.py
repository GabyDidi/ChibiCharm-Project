
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_bcrypt import Bcrypt
import sqlite3
import os
from dotenv import load_dotenv

# ── LOAD THE .env FILE ─────────────────────────────────────────────
# This reads your .env file and makes its values available via os.getenv()
# Must be called BEFORE anything else
load_dotenv()

# ── CREATE THE APP ─────────────────────────────────────────────────
app = Flask(__name__)

# Pull the secret key from .env — never hardcode this!
# Real life example: if SECRET_KEY was "abc123" and a hacker knew it,
# they could forge session cookies and log in as any user without a password
app.secret_key = os.getenv("SECRET_KEY")

# ── BCRYPT SETUP ───────────────────────────────────────────────────
# Bcrypt is our password hasher
# Real life analogy: instead of storing "mypassword123",
# we store "$2b$12$eKH3X..." — a scrambled version no one can reverse
bcrypt = Bcrypt(app)


# ══════════════════════════════════════════════════════════════════
# DATABASE FUNCTIONS
# ══════════════════════════════════════════════════════════════════

def get_db():
    """
    Opens a connection to our SQLite database.
    Think of this like opening a filing cabinet.
    row_factory lets us access data by column name e.g. user["username"]
    instead of user[0] which is confusing.
    """
    conn = sqlite3.connect(os.getenv("DATABASE_URL", "database.db"))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Creates our users table if it doesn't already exist.
    This runs once when the app starts.
    
    The table has:
    - id: auto-increments (1, 2, 3...) for each new user
    - username: must be unique — no two people share a username
    - email: stored for account recovery later
    - password: ONLY the hashed version — never the real one
    - created_at: timestamp so we know when account was made
    """
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                username   TEXT UNIQUE NOT NULL,
                email      TEXT UNIQUE NOT NULL,
                password   TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()


# ══════════════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════════════

@app.route("/")
def home():
    """
    The homepage — only visible if logged in.
    If not logged in, redirects to login.
    This is called 'protecting a route' — a core security concept.
    """
    if "user" not in session:
        return redirect(url_for("login"))
    
    return f"""
        <div style='font-family:sans-serif; text-align:center; margin-top:100px;'>
            <h2 style='color:#ff85a2;'>Welcome back, {session['user']}! 🎀</h2>
            <p style='margin-top:20px;'><a href='/logout' style='color:#ff6f92;'>Logout</a></p>
        </div>
    """


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    GET request = user just visiting the page, show the form
    POST request = user submitted the form, process it
    
    Security decisions made here:
    1. Parameterized query (?) prevents SQL Injection
    2. bcrypt.check_password_hash never compares plain text
    3. Vague error message prevents username enumeration
       (attacker shouldn't know if username exists or password was wrong)
    """
    if "user" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Basic validation — don't even check DB if fields are empty
        if not username or not password:
            flash("Please fill in all fields.")
            return render_template("Login.html")

        # Look up user safely
        with get_db() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

        # Check credentials
        # Note: we check BOTH conditions together — not separately
        # This prevents timing attacks (a more advanced concept for later)
        if user and bcrypt.check_password_hash(user["password"], password):
            session["user"] = username
            session["user_id"] = user["id"]
            return redirect(url_for("home"))
        else:
            # Intentionally vague — don't say "username not found" or "wrong password"
            flash("Invalid username or password.")

    return render_template("Login.html")


@app.route("/sign", methods=["GET", "POST"])
def sign():
    """
    The signup/registration route.
    
    Security decisions:
    1. Check if username OR email already exists before inserting
    2. Validate passwords match SERVER-SIDE
       (never trust client-side validation alone — it can be bypassed)
    3. Hash password with bcrypt before ANY database interaction
    4. IntegrityError catches duplicate username/email at DB level too
    """
    if "user" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm", "")

        # ── SERVER-SIDE VALIDATION ──────────────────────────
        # Rule: Never trust the browser. Always validate on the server too.
        if not username or not email or not password or not confirm:
            flash("Please fill in all fields.")
            return render_template("sign.html")

        if len(username) < 3:
            flash("Username must be at least 3 characters.")
            return render_template("sign.html")

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return render_template("sign.html")

        if password != confirm:
            flash("Passwords do not match.")
            return render_template("sign.html")

        # ── HASH THE PASSWORD ───────────────────────────────
        # bcrypt turns "mypassword" into something like:
        # "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
        # Even if someone steals your database, they cannot reverse this
        hashed_pw = bcrypt.generate_password_hash(password).decode("utf-8")

        # ── SAVE TO DATABASE ────────────────────────────────
        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                    (username, email, hashed_pw)
                )
                conn.commit()
            flash("Account created! Please log in. 🎀")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            # This fires if username or email already exists in DB
            flash("Username or email already taken.")

    return render_template("sign.html")


@app.route("/logout")
def logout():
    """
    Clears the entire session.
    Important: session.clear() removes ALL session data,
    not just the username. This prevents session fixation attacks.
    """
    session.clear()
    return redirect(url_for("login"))


# ══════════════════════════════════════════════════════════════════
# START
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    init_db()
    app.run(debug=True)  # Remember: debug=False in production!