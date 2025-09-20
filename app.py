# app.py -- Simple vulnerable XSS teaching app
# Run: python app.py
from flask import Flask, request, render_template, redirect, url_for, g
import sqlite3
import os
import html

DB = 'comments.db'
app = Flask(__name__)
app.config['TEMPLATES_AUTO_RELOAD'] = True

def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB)
        db.execute('CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, comment TEXT)')
        db.commit()
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()

@app.route('/')
def index():
    return render_template('index.html')

# --- Reflected XSS demo ---
@app.route('/reflected')
def reflected():
    q = request.args.get('q', '')
    return render_template('reflected.html', q=q)

# --- Stored XSS demo ---
@app.route('/stored', methods=['GET', 'POST'])
def stored():
    db = get_db()
    if request.method == 'POST':
        name = request.form.get('name', '')
        comment = request.form.get('comment', '')
        db.execute('INSERT INTO comments (name, comment) VALUES (?, ?)', (name, comment))
        db.commit()
        return redirect(url_for('stored'))
    cur = db.execute('SELECT id, name, comment FROM comments ORDER BY id DESC')
    comments = cur.fetchall()
    return render_template('stored.html', comments=comments)

# --- DOM XSS demo ---
@app.route('/dom')
def dom():
    return render_template('dom.html')

# --- Protected demo (server-side escaping) ---
@app.route('/protected', methods=['GET', 'POST'])
def protected():
    safe_q = ''
    if request.method == 'POST':
        raw = request.form.get('text', '')
        safe_q = html.escape(raw)
    return render_template('protected.html', safe_q=safe_q)

# --- Simple search endpoint showing contextual issues ---
@app.route('/search')
def search():
    term = request.args.get('term', '')
    results = [
        {'title': 'Result A', 'desc': f'Result mentioning {term}'},
        {'title': 'Result B', 'desc': f'Also mentions {term}'}
    ]
    return render_template('search.html', term=term, results=results)

if __name__ == '__main__':
    if not os.path.exists(DB):
        open(DB, 'a').close()
    app.run(host='127.0.0.1', port=5000, debug=True)
