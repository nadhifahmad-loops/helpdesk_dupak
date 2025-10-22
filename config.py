import os

class Config:
    # 🔑 Secret key Flask
    SECRET_KEY = os.getenv('SECRET_KEY', 'ticketing_secret_key')

    # 🗄️ Konfigurasi database MySQL
    MYSQL_HOST = os.getenv('MYSQL_HOST', 'localhost')
    MYSQL_USER = os.getenv('MYSQL_USER', 'root')
    MYSQL_PASSWORD = os.getenv('MYSQL_PASSWORD', '')
    MYSQL_DB = os.getenv('MYSQL_DB', 'ticketing_db')

    # 🔐 Konfigurasi Google OAuth (ambil dari environment variable)
    GOOGLE_CLIENT_ID = os.getenv(
        'GOOGLE_CLIENT_ID',
        '396779532678-5oncpc93lm00gu866h5p9iqti565qpvo.apps.googleusercontent.com'
    )
    GOOGLE_CLIENT_SECRET = os.getenv(
        'GOOGLE_CLIENT_SECRET',
        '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'
    )
