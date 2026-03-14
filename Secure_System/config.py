# config.py
import os
from cryptography.fernet import Fernet

# Encryption Key (Generate once and save securely)
ENCRYPTION_KEY = Fernet.generate_key()
CIPHER = Fernet(ENCRYPTION_KEY)

class Config:
    # MySQL Connection with PyMySQL (XAMPP)
    SQLALCHEMY_DATABASE_URI = 'mysql+pymysql://root:@localhost:3306/secure_system'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SECRET_KEY = os.urandom(32)

# Helper: Encrypt Data
def encrypt_data(data):
    return CIPHER.encrypt(data.encode('utf-8')).decode('utf-8')

# Helper: Decrypt Data
def decrypt_data(data):
    return CIPHER.decrypt(data.encode('utf-8')).decode('utf-8')

# Helper: Sanitize Input
def sanitize_input(data):
    return data.strip()