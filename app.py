from flask import Flask, render_template, request, redirect, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import sqlite3, os, secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# 🔐 session security
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# 📁 upload folder
UPLOAD_FOLDER = 'static/uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

ALLOWED_EXTENSIONS = {'png','jpg','jpeg','webp'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS


# ---------------- DATABASE ----------------

def get_db():
    conn = sqlite3.connect('store.db')
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    db = get_db()

    db.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password TEXT,
        is_admin INTEGER DEFAULT 0
    )''')

    db.execute('''
    CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY,
        name TEXT,
        price REAL,
        img TEXT,
        desc TEXT
    )''')

    db.commit()
    db.close()

init_db()


# ---------------- DECORATORS ----------------

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get('user_id'):
            return redirect('/login')
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get('is_admin'):
            return redirect('/')
        return f(*args, **kwargs)
    return wrapper


# ---------------- AUTH ----------------

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = generate_password_hash(request.form['password'].strip())

        db = get_db()
        try:
            db.execute("INSERT INTO users(username,password) VALUES(?,?)",
                       (username,password))
            db.commit()
            flash('تم إنشاء الحساب')
            return redirect('/login')
        except:
            flash('المستخدم موجود بالفعل')
        db.close()

    return render_template('register.html')


@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['is_admin'] = user['is_admin']
            return redirect('/')
        else:
            flash('بيانات الدخول غلط')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')


# ---------------- HOME ----------------

@app.route('/')
def index():
    db = get_db()
    products = db.execute("SELECT * FROM products").fetchall()
    db.close()
    return render_template('index.html', products=products)


# ---------------- ADD PRODUCT (ADMIN) ----------------

@app.route('/add-product', methods=['GET','POST'])
@admin_required
def add_product():
    if request.method == 'POST':
        name = request.form['name']
        price = request.form['price']
        desc = request.form['desc']

        file = request.files['img']
        filename = None

        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        db = get_db()
        db.execute(
            "INSERT INTO products(name,price,img,desc) VALUES (?,?,?,?)",
            (name, price, filename, desc)
        )
        db.commit()
        db.close()

        return redirect('/')

    return render_template('add_product.html')


# ---------------- PRODUCT PAGE ----------------

@app.route('/product/<int:id>')
def product(id):
    db = get_db()
    product = db.execute(
        "SELECT * FROM products WHERE id = ?",
        (id,)
    ).fetchone()
    db.close()

    return render_template('product.html', product=product)


# ---------------- RUN ----------------

if __name__ == "__main__":
    app.run(debug=True)