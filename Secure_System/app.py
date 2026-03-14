# app.py
import pymysql
pymysql.install_as_MySQLdb()

from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from models import db, User, Product
from config import Config, encrypt_data, sanitize_input

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    return redirect(url_for('login'))

# --- AUTHENTICATION ---

@app.route('/quick-login/admin', methods=['POST'])
def quick_login_admin():
    username = 'admin'
    password = 'admin123'
    
    user = User.query.filter_by(username=username).first()
    if user and user.check_password(password):
        login_user(user)
        return redirect(url_for('admin_dashboard'))
    flash('Invalid credentials', 'danger')
    return redirect(url_for('login'))

@app.route('/quick-login/user', methods=['POST'])
def quick_login_user():
    username = 'testuser'
    password = 'testuser123'
    
    user = User.query.filter_by(username=username).first()
    if user and user.check_password(password):
        login_user(user)
        return redirect(url_for('user_dashboard'))
    flash('Invalid credentials', 'danger')
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = sanitize_input(request.form['username'])
        password = request.form['password']
        
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            if user.role == 'admin':
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('user_dashboard'))
        flash('Invalid credentials', 'danger')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = sanitize_input(request.form['username'])
        email = sanitize_input(request.form['email'])
        password = request.form['password']

        if len(password) < 8 or not password.isalnum():
            flash('Password must be 8+ chars and alphanumeric', 'danger')
            return render_template('register.html')

        if User.query.filter_by(username=username).first():
            flash('Username taken', 'danger')
            return render_template('register.html')
        
        try:
            existing = User.query.filter_by(email_encrypted=encrypt_data(email)).first()
            if existing:
                flash('Email already exists', 'danger')
                return render_template('register.html')
        except:
            pass

        new_user = User(username=username, email_encrypted=encrypt_data(email))
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        flash('Registration successful', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# --- ADMIN ROUTES ---

@app.route('/admin')
@login_required
def admin_dashboard():
    if current_user.role != 'admin':
        return redirect(url_for('login'))
    
    users = User.query.all()
    products = Product.query.all()
    return render_template('admin_dashboard.html', users=users, products=products)

@app.route('/admin/user/delete/<int:id>')
@login_required
def delete_user(id):
    if current_user.role != 'admin': return redirect(url_for('login'))
    user = User.query.get_or_404(id)
    if user.role == 'admin':
        flash('Cannot delete admin', 'warning')
    else:
        db.session.delete(user)
        db.session.commit()
        flash('User deleted', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/product/create', methods=['POST'])
@login_required
def create_product():
    if current_user.role != 'admin': return redirect(url_for('login'))
    name = sanitize_input(request.form['name'])
    price = float(request.form['price'])
    desc = sanitize_input(request.form['description'])
    
    new_prod = Product(name=name, price=price, description=desc)
    db.session.add(new_prod)
    db.session.commit()
    flash('Product created', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/product/delete/<int:id>')
@login_required
def delete_product(id):
    if current_user.role != 'admin': return redirect(url_for('login'))
    prod = Product.query.get_or_404(id)
    db.session.delete(prod)
    db.session.commit()
    flash('Product deleted', 'success')
    return redirect(url_for('admin_dashboard'))

# --- USER ROUTES ---

@app.route('/user')
@login_required
def user_dashboard():
    if current_user.role == 'admin':
        return redirect(url_for('admin_dashboard'))
    
    products = Product.query.all()
    return render_template('user_dashboard.html', products=products)

@app.route('/user/profile/update', methods=['POST'])
@login_required
def update_profile():
    new_pass = request.form['new_password']
    
    if len(new_pass) < 8 or not new_pass.isalnum():
        flash('Password must be 8+ chars and alphanumeric', 'danger')
        return redirect(url_for('user_dashboard'))
    
    current_user.set_password(new_pass)
    db.session.commit()
    flash('Profile updated', 'success')
    return redirect(url_for('user_dashboard'))

# --- INIT DB ---
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=True)