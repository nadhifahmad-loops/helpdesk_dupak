import os
from werkzeug.utils import secure_filename
from MySQLdb.cursors import DictCursor
from flask import Flask, render_template, redirect, url_for, request, flash, session, jsonify
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
from config import Config
from datetime import datetime
from authlib.integrations.flask_client import OAuth

# ------------------------------------------
# KONFIGURASI DASAR FLASK & DATABASE
# ------------------------------------------
app = Flask(__name__)
app.config.from_object(Config)
mysql = MySQL(app)

# ------------------------------------------
# KONFIGURASI GOOGLE LOGIN (Authlib)
# ------------------------------------------
app.secret_key = Config.SECRET_KEY
os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'  # Hanya untuk development


oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=Config.GOOGLE_CLIENT_ID,
    client_secret=Config.GOOGLE_CLIENT_SECRET,
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid email profile',
        'prompt': 'select_account consent'
    }
)


# ------------------------------------------
# KONFIGURASI UPLOAD FOLDER
# ------------------------------------------
UPLOAD_FOLDER = 'static/uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER


# ------------------------------------------
# ROUTE REGISTER
# ------------------------------------------
# ------------------------------------------
# ROUTE REGISTER (dengan validasi email)
# ------------------------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        nama = request.form['nama']
        email = request.form['email']
        password = generate_password_hash(request.form['password'])

        cur = mysql.connection.cursor(DictCursor)
        cur.execute("SELECT * FROM users WHERE email = %s", [email])
        existing_user = cur.fetchone()

        if existing_user:
            if existing_user['password']:  # akun manual sudah ada
                flash('Email sudah digunakan untuk akun lain!', 'danger')
                cur.close()
                return redirect(url_for('register'))
            else:
                # akun Google ditemukan tapi password kosong → izinkan akun manual baru
                cur.execute("""
                    UPDATE users 
                    SET nama=%s, password=%s 
                    WHERE email=%s
                """, (nama, password, email))
                mysql.connection.commit()
                cur.close()
                flash('Akun berhasil dibuat! Silakan login.', 'success')
                return redirect(url_for('login'))
        else:
            # email belum pernah terdaftar sama sekali → buat akun baru
            cur.execute("""
                INSERT INTO users (nama, email, password, role)
                VALUES (%s, %s, %s, %s)
            """, (nama, email, password, 'user'))
            mysql.connection.commit()
            cur.close()
            flash('Akun berhasil dibuat! Silakan login.', 'success')
            return redirect(url_for('login'))

    return render_template('register.html')



# ------------------------------------------
# ROUTE LOGIN BIASA
# ------------------------------------------
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password_input = request.form['password']

        cur = mysql.connection.cursor(DictCursor)
        cur.execute("SELECT * FROM users WHERE email = %s", [email])
        user = cur.fetchone()
        cur.close()

        if user:
            if user['password']:  # berarti ini akun manual
                if check_password_hash(user['password'], password_input):
                    session['user_id'] = user['id']
                    session['user_role'] = user['role']
                    session['user_name'] = user['nama']

                    if user['role'] == 'admin':
                        return redirect(url_for('dashboard_admin'))
                    elif user['role'] == 'support':
                        return redirect(url_for('dashboard_support'))
                    else:
                        return redirect(url_for('dashboard_user'))
                else:
                    flash('Email atau password salah!', 'danger')
            else:
                # Akun ini login via Google, jadi tolak login manual
                flash('Akun ini terdaftar melalui Google. Silakan login menggunakan Google.', 'warning')
        else:
            flash('Email tidak ditemukan!', 'danger')

    return render_template('login.html')



# ------------------------------------------
# ROUTE LOGIN GOOGLE
# ------------------------------------------
@app.route('/login/google')
def login_google():
    redirect_uri = url_for('auth_google_callback', _external=True)
    return google.authorize_redirect(redirect_uri)


# ------------------------------------------
# ROUTE CALLBACK GOOGLE
# ------------------------------------------
@app.route('/auth/google/callback')
def auth_google_callback():
    token = google.authorize_access_token()
    userinfo_endpoint = google.server_metadata.get('userinfo_endpoint')
    user_info = google.get(userinfo_endpoint).json()

    email = user_info.get('email')
    nama = user_info.get('name')

    cur = mysql.connection.cursor(DictCursor)
    cur.execute("SELECT * FROM users WHERE email = %s", [email])
    user = cur.fetchone()

    if not user:
        cur.execute("""
            INSERT INTO users (nama, email, password, role)
            VALUES (%s, %s, %s, %s)
        """, (nama, email, '', 'user'))
        mysql.connection.commit()
        cur.execute("SELECT * FROM users WHERE email = %s", [email])
        user = cur.fetchone()

    session['user_id'] = user['id']
    session['user_name'] = user['nama']
    session['user_role'] = user['role']

    return redirect(url_for(f"dashboard_{user['role']}"))


# ------------------------------------------
# ROUTE LOGOUT
# ------------------------------------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ------------------------------------------
# DASHBOARD ADMIN 
# ------------------------------------------
@app.route('/dashboard_admin')
def dashboard_admin():
    if 'user_role' not in session or session['user_role'] != 'admin':
        return redirect(url_for('login'))

    tanggal = request.args.get('tanggal')
    status = request.args.get('status')
    nama = request.args.get('nama')

    cur = mysql.connection.cursor(DictCursor)
    cur.execute("SELECT id, nama FROM users WHERE role = 'user'")
    all_users = cur.fetchall()

    query = """
        SELECT tickets.id, users.nama, tickets.judul, tickets.kategori, tickets.status, tickets.tanggal_buat
        FROM tickets
        JOIN users ON tickets.user_id = users.id
        WHERE 1=1
    """
    params = []

    # tambahkan filter tanggal
    if tanggal:
        query += " AND DATE(tickets.tanggal_buat) = %s"
        params.append(tanggal)

    # tambahkan filter status
    if status:
        query += " AND tickets.status = %s"
        params.append(status)

    # tambahkan filter nama
    if nama and nama != "all":  # pastikan “Semua Pegawai” tidak difilter
        query += " AND users.nama = %s"
        params.append(nama)

    query += " ORDER BY tickets.tanggal_buat DESC"

    cur.execute(query, params)
    tiket = cur.fetchall()
    cur.close()

    # Debugging sementara (cek di terminal Flask)
    print(f"DEBUG FILTERS => tanggal={tanggal}, status={status}, nama={nama}, hasil={len(tiket)} tiket")

    # kirim template sesuai fetch/ajax
    template = 'partials/dashboard_admin.html' if request.headers.get('X-Requested-With') == 'fetch' else 'dashboard_admin.html'
    return render_template(template, tiket=tiket, user=session['user_name'], all_users=all_users)



# ------------------------------------------
# DASHBOARD USER
# ------------------------------------------
@app.route('/dashboard_user')
def dashboard_user():
    if 'user_role' not in session or session['user_role'] != 'user':
        return redirect(url_for('login'))

    # Ambil parameter filter dari form
    tanggal_filter = request.args.get('tanggal')
    status_filter = request.args.get('status')

    # Query dasar
    query = """
        SELECT t.id, t.judul, t.kategori, t.status, t.tanggal_buat
        FROM tickets t
        WHERE t.user_id = %s
    """
    params = [session['user_id']]

    # Tambahkan kondisi filter jika ada
    if tanggal_filter:
        query += " AND DATE(t.tanggal_buat) = %s"
        params.append(tanggal_filter)
    if status_filter:
        query += " AND t.status = %s"
        params.append(status_filter)

    query += " ORDER BY t.tanggal_buat DESC"

    # Eksekusi query
    cur = mysql.connection.cursor(DictCursor)
    cur.execute(query, params)
    tiket = cur.fetchall()
    cur.close()

    return render_template('dashboard_user.html', tiket=tiket, user=session['user_name'])



# ------------------------------------------
# DASHBOARD SUPPORT
# ------------------------------------------
@app.route('/dashboard_support')
def dashboard_support():
    if 'user_role' not in session or session['user_role'] != 'support':
        return redirect(url_for('login'))

    cur = mysql.connection.cursor(DictCursor)
    cur.execute("""
        SELECT tickets.id, users.nama, tickets.judul, tickets.kategori, tickets.status, tickets.tanggal_buat
        FROM tickets
        JOIN users ON tickets.user_id = users.id
        ORDER BY tickets.tanggal_buat DESC
    """)
    tiket = cur.fetchall()
    cur.close()

    return render_template('dashboard_support.html', tiket=tiket, user=session['user_name'])

# -----------------------------
# ROUTE KELOLA USER (ADMIN)
# -----------------------------
@app.route('/kelola_user')
def kelola_user():
    if 'user_role' not in session or session['user_role'] != 'admin':
        return redirect(url_for('login'))

    cur = mysql.connection.cursor(DictCursor)
    cur.execute("SELECT id, nama, email, role FROM users WHERE role = 'user'")
    users = cur.fetchall()
    cur.close()

    # kalau dari fetch
    if request.headers.get('X-Requested-With') == 'fetch':
        return render_template('partials/kelola_user.html', users=users)
    else:
        return render_template('kelola_user.html', users=users)

# -----------------------------
# ROUTE KELOLA USER SUPPORT (ADMIN)
# -----------------------------
@app.route('/kelola_user_support')
def kelola_user_support():
    if 'user_role' not in session or session['user_role'] != 'admin':
        return redirect(url_for('login'))

    cur = mysql.connection.cursor(DictCursor)
    cur.execute("SELECT id, nama, email, role FROM users WHERE role = 'support'")
    users = cur.fetchall()
    cur.close()

    if request.headers.get('X-Requested-With') == 'fetch':
        return render_template('partials/kelola_user_support.html', users=users)
    else:
        return render_template('kelola_user_support.html', users=users)

# -----------------------------
# ROUTE LAPORAN (ADMIN)
# -----------------------------
@app.route('/laporan')
def laporan():
    if 'user_role' not in session or session['user_role'] != 'admin':
        return redirect(url_for('login'))

    tanggal = request.args.get('tanggal')
    status = request.args.get('status')
    nama = request.args.get('nama')

    query = """
        SELECT tickets.id, users.nama, tickets.judul, tickets.kategori, tickets.status,
               tickets.tanggal_buat, tickets.tanggal_update
        FROM tickets
        JOIN users ON tickets.user_id = users.id
        WHERE 1=1
    """
    params = []

    if tanggal:
        query += " AND DATE(tickets.tanggal_buat) = %s"
        params.append(tanggal)
    if status:
        query += " AND tickets.status = %s"
        params.append(status)
    if nama:
        query += " AND users.nama LIKE %s"
        params.append(f"%{nama}%")

    query += " ORDER BY tickets.tanggal_buat DESC"

    cur = mysql.connection.cursor(DictCursor)
    cur.execute(query, params)
    laporan_data = cur.fetchall()
    cur.close()

    # Jika request datang dari fetch(), kirim partial HTML
    if request.headers.get('X-Requested-With') == 'fetch':
        return render_template('partials/laporan.html', laporan=laporan_data, user=session['user_name'])
    else:
        # Kalau diakses langsung via browser
        return render_template('laporan.html', laporan=laporan_data, user=session['user_name'])




# -----------------------------
# ROUTE TAMBAH USER (ADMIN)
# -----------------------------
@app.route('/tambah_user', methods=['GET', 'POST'])
def tambah_user():
    if 'user_role' not in session or session['user_role'] != 'admin':
        return redirect(url_for('login'))

    if request.method == 'POST':
        nama = request.form['nama']
        email = request.form['email']
        password = generate_password_hash(request.form['password'])
        role = request.form['role']

        cur = mysql.connection.cursor(DictCursor)
        cur.execute("""
            INSERT INTO users (nama, email, password, role)
            VALUES (%s, %s, %s, %s)
        """, (nama, email, password, role))
        mysql.connection.commit()
        cur.close()

        flash('User baru berhasil ditambahkan!', 'success')

        # Cek apakah request dari fetch (AJAX)
        if request.headers.get('X-Requested-With') == 'fetch':
            cur = mysql.connection.cursor(DictCursor)
            cur.execute("SELECT id, nama, email, role FROM users WHERE role = 'user'")
            users = cur.fetchall()
            cur.close()
            return render_template('partials/kelola_user.html', users=users)
        else:
            # Jika akses langsung (bukan fetch), tampilkan template penuh
            return redirect(url_for('kelola_user'))

    return render_template('tambah_user.html')



# -----------------------------
# ROUTE BUAT TIKET
# -----------------------------
@app.route('/buat_tiket', methods=['GET', 'POST'])
def buat_tiket():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        judul = request.form['judul']
        deskripsi = request.form['deskripsi']
        kategori = request.form['kategori']

        cur = mysql.connection.cursor(DictCursor)
        cur.execute("""
            INSERT INTO tickets (user_id, judul, deskripsi, kategori, status, tanggal_buat, tanggal_update)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (session['user_id'], judul, deskripsi, kategori, 'Menunggu', datetime.now(), datetime.now()))
        mysql.connection.commit()
        cur.close()

        flash('Tiket berhasil dibuat!', 'success')

        # ✅ pakai key 'user_role' karena itu yang diset di login
        if session.get('user_role') == 'admin':
            return redirect(url_for('dashboard_admin'))
        elif session.get('user_role') == 'support':
            return redirect(url_for('dashboard_support'))
        else:
            return redirect(url_for('dashboard_user'))

    return render_template('ticket_form.html')




# -----------------------------
# ROUTE HAPUS TIKET
# -----------------------------
@app.route('/hapus_tiket/<int:id>', methods=['POST'])
def hapus_tiket(id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    cur = mysql.connection.cursor(DictCursor)
    # ambil tiket untuk cek kepemilikan
    cur.execute("SELECT user_id FROM tickets WHERE id = %s", [id])
    tiket = cur.fetchone()

    if not tiket:
        flash('Tiket tidak ditemukan!', 'danger')
        return redirect(url_for('dashboard_user'))

    # hanya admin atau pemilik tiket yang boleh hapus
    if session['user_role'] in ['admin', 'support'] or tiket['user_id'] == session['user_id']:

        # hapus semua komentar dulu (jika ada relasi)
        cur.execute("DELETE FROM komentar WHERE ticket_id = %s", [id])
        cur.execute("DELETE FROM tickets WHERE id = %s", [id])
        mysql.connection.commit()
        flash('Tiket berhasil dihapus!', 'success')
    else:
        flash('Anda tidak memiliki izin untuk menghapus tiket ini.', 'danger')

    cur.close()

    if session['user_role'] == 'admin':
        return redirect(url_for('dashboard_admin'))
    elif session['user_role'] == 'support':
        return redirect(url_for('dashboard_support'))
    else:
        return redirect(url_for('dashboard_user'))


# -----------------------------
# ROUTE LIHAT DETAIL TIKET + KOMENTAR
# -----------------------------
@app.route('/tiket/<int:id>', methods=['GET', 'POST'])
def tiket_detail(id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    cur = mysql.connection.cursor(DictCursor)
    # ambil data tiket
    cur.execute("""
        SELECT t.id, t.judul, t.deskripsi, t.kategori, t.status, t.tanggal_buat, u.nama 
        FROM tickets t 
        JOIN users u ON t.user_id = u.id 
        WHERE t.id = %s
    """, [id])
    tiket = cur.fetchone()

    # ambil komentar
    cur.execute("""
        SELECT k.isi, k.gambar, k.tanggal, u.nama, u.role
        FROM komentar k 
        JOIN users u ON k.user_id = u.id
        WHERE k.ticket_id = %s 
        ORDER BY k.tanggal ASC
    """, [id])
    komentar = cur.fetchall()

    # kirim komentar baru (text / image)
    if request.method == 'POST':
        isi = request.form.get('isi')
        gambar = request.files.get('gambar')
        gambar_filename = None

        if gambar and gambar.filename != '':
            gambar_filename = secure_filename(gambar.filename)
            gambar.save(os.path.join(app.config['UPLOAD_FOLDER'], gambar_filename))

        user_id = session['user_id']

        cur.execute("""
            INSERT INTO komentar (ticket_id, user_id, isi, gambar, tanggal)
            VALUES (%s, %s, %s, %s, %s)
        """, (id, user_id, isi, gambar_filename, datetime.now()))
        mysql.connection.commit()
        cur.close()

        if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return jsonify({'status': 'success'})
        return redirect(url_for('tiket_detail', id=id))

    cur.close()
    return render_template('tiket_detail.html', tiket=tiket, komentar=komentar)


# -----------------------------
# ROUTE KOMENTAR (JSON untuk AJAX)
# -----------------------------
@app.route('/tiket/<int:id>/komentar_json')
def komentar_json(id):
    cur = mysql.connection.cursor(DictCursor)
    cur.execute("""
        SELECT k.isi, k.gambar, k.tanggal, u.nama, u.role
        FROM komentar k 
        JOIN users u ON k.user_id = u.id
        WHERE k.ticket_id = %s
        ORDER BY k.tanggal ASC
    """, [id])
    komentar = cur.fetchall()
    cur.close()
    return jsonify(komentar)




# -----------------------------
# ROUTE PARTIAL PAGE
# -----------------------------
@app.route('/partials/<page>')
def load_partial(page):
    try:
        return render_template(f'partials/{page}.html')
    except:
        return "Halaman tidak ditemukan", 404

# -----------------------------
# ROUTE UBAH STATUS (ADMIN)
# -----------------------------
@app.route('/ubah_status/<int:id>', methods=['POST'])
def ubah_status(id):
    if 'user_role' not in session or session['user_role'] != 'admin':
        return redirect(url_for('login'))
    status_baru = request.form['status']
    cur = mysql.connection.cursor(DictCursor)
    cur.execute("UPDATE tickets SET status = %s, tanggal_update = %s WHERE id = %s",
                (status_baru, datetime.now(), id))
    mysql.connection.commit()
    cur.close()
    flash('Status tiket berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard_admin'))

if __name__ == '__main__':
    app.run(debug=True)
