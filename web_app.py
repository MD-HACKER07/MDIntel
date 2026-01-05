"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  MDIntel - Web Interface                                                     ║
║  Copyright © 2026 MD ABU SHALEM ALAM | https://abushalem.site                ║
║  ALL RIGHTS RESERVED                                                         ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import time
from md_intel import MDIntel, IntelType, Validators, asdict

app = Flask(__name__)
app.config['SECRET_KEY'] = 'mdintel_secret_2026'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

intel = None

def get_intel():
    global intel
    if intel is None:
        intel = MDIntel()
    return intel

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/investigate', methods=['POST'])
def investigate():
    data = request.json
    query = data.get('query', '').strip()
    intel_type = data.get('type')
    
    if not query:
        return jsonify({'error': 'No query provided'}), 400
    
    i = get_intel()
    
    if intel_type:
        try:
            itype = IntelType[intel_type.upper()]
        except:
            itype = None
    else:
        itype = None
    
    result = i.investigate(query, itype)
    
    return jsonify({
        'query': result.query,
        'type': result.intel_type.value,
        'data': result.data,
        'sources': result.sources,
        'threat_level': result.threat_level.value,
        'timestamp': result.timestamp
    })

@app.route('/api/domain/<domain>')
def domain_intel(domain):
    i = get_intel()
    result = i.investigate(domain, IntelType.DOMAIN)
    return jsonify(result.data)

@app.route('/api/ip/<ip>')
def ip_intel(ip):
    i = get_intel()
    result = i.investigate(ip, IntelType.IP_ADDRESS)
    return jsonify(result.data)

@app.route('/api/email/<email>')
def email_intel(email):
    i = get_intel()
    result = i.investigate(email, IntelType.EMAIL)
    return jsonify(result.data)

@app.route('/api/username/<username>')
def username_intel(username):
    i = get_intel()
    result = i.investigate(username, IntelType.USERNAME)
    return jsonify(result.data)

@app.route('/api/url', methods=['POST'])
def url_intel():
    data = request.json
    url = data.get('url', '')
    i = get_intel()
    result = i.investigate(url, IntelType.URL)
    return jsonify(result.data)

@app.route('/api/hash', methods=['POST'])
def hash_intel():
    data = request.json
    hash_str = data.get('hash', '')
    i = get_intel()
    result = i.investigate(hash_str, IntelType.HASH)
    return jsonify(result.data)

@app.route('/api/hash/calculate', methods=['POST'])
def calculate_hash():
    data = request.json
    text = data.get('text', '')
    i = get_intel()
    hashes = i.hash_intel.calculate_hashes(text)
    return jsonify(hashes)

@app.route('/api/detect-type', methods=['POST'])
def detect_type():
    data = request.json
    query = data.get('query', '')
    detected = Validators.detect_intel_type(query)
    return jsonify({'type': detected.value})

@app.route('/api/history')
def get_history():
    i = get_intel()
    limit = int(request.args.get('limit', 50))
    history = i.database.get_search_history(limit=limit)
    return jsonify({'history': history})

@app.route('/api/stats')
def get_stats():
    i = get_intel()
    return jsonify(i.get_stats())

@socketio.on('connect')
def handle_connect():
    emit('connected', {'status': 'connected', 'timestamp': time.time()})

if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║  MDIntel - Web Interface                                                     ║
║  © 2026 MD ABU SHALEM ALAM | https://abushalem.site                          ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """)
    print("Starting server at http://localhost:5002")
    socketio.run(app, host='0.0.0.0', port=5002, debug=False)
