"""
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                              ║
║   MDIntel PRO v2.0 - Ultimate OSINT Web Interface                                            ║
║   The Most Powerful Open Source Intelligence Framework                                       ║
║                                                                                              ║
║   Copyright © 2026 MD ABU SHALEM ALAM                                                        ║
║   Website: https://abushalem.site                                                            ║
║   GitHub: https://github.com/MD-HACKER07                                                     ║
║                                                                                              ║
║   ALL RIGHTS RESERVED - UNAUTHORIZED COPYING STRICTLY PROHIBITED                             ║
║                                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
"""

__author__ = "MD ABU SHALEM ALAM"
__website__ = "https://abushalem.site"
__version__ = "2.0.0"

from flask import Flask, render_template, jsonify, request, send_file, Response, stream_with_context
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import time
import json
import os
import hashlib
import threading
import queue
from datetime import datetime, timedelta
from functools import wraps
from concurrent.futures import ThreadPoolExecutor, as_completed

from md_intel import MDIntel, IntelType, ThreatLevel, Validators

app = Flask(__name__)
app.config['SECRET_KEY'] = 'mdintel_pro_v2_secret_2026_phantom_elite'
app.config['JSON_SORT_KEYS'] = False
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max upload
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Global instances
intel = None
scan_queue = queue.Queue()
active_scans = {}
scan_results = {}

def get_intel():
    """Get or create MDIntel instance"""
    global intel
    if intel is None:
        intel = MDIntel({'timeout': 20, 'retries': 3})
    return intel

def api_response(success: bool, data: dict = None, error: str = None, code: int = 200):
    """Standard API response"""
    resp = {'success': success, 'timestamp': time.time(), 'version': __version__}
    if data: resp.update(data)
    if error: resp['error'] = error
    return jsonify(resp), code

def require_json(f):
    """Decorator to require JSON body"""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not request.is_json:
            return api_response(False, error='JSON body required', code=400)
        return f(*args, **kwargs)
    return decorated

# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ROUTES
# ═══════════════════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/info')
def api_info():
    """API information and capabilities"""
    return api_response(True, {
        'name': 'MDIntel PRO',
        'version': __version__,
        'author': __author__,
        'website': __website__,
        'capabilities': {
            'domain_intel': ['DNS', 'WHOIS', 'SSL', 'Subdomains', 'Technology'],
            'ip_intel': ['GeoIP', 'ASN', 'Ports', 'Reverse DNS', 'Tor/VPN'],
            'email_intel': ['Validation', 'MX', 'Breaches', 'Social'],
            'phone_intel': ['Carrier', 'Location', 'Line Type', 'Risk'],
            'username_search': '30+ platforms',
            'url_analysis': ['Redirects', 'Threats', 'SSL'],
            'hash_lookup': ['MD5', 'SHA1', 'SHA256', 'SHA512'],
        },
        'endpoints': {
            'investigate': 'POST /api/investigate',
            'domain': 'GET /api/domain/<domain>',
            'ip': 'GET /api/ip/<ip>',
            'email': 'GET /api/email/<email>',
            'phone': 'GET /api/phone/<phone>',
            'username': 'GET /api/username/<username>',
            'url': 'POST /api/url',
            'hash': 'POST /api/hash',
            'bulk': 'POST /api/bulk',
            'history': 'GET /api/history',
            'stats': 'GET /api/stats',
            'export': 'GET /api/export',
        }
    })

@app.route('/api/investigate', methods=['POST'])
@require_json
def investigate():
    """Universal investigation endpoint"""
    data = request.json
    query = data.get('query', '').strip()
    intel_type = data.get('type')
    
    if not query:
        return api_response(False, error='No query provided', code=400)
    
    i = get_intel()
    itype = None
    if intel_type:
        try:
            itype = IntelType[intel_type.upper()]
        except:
            pass
    
    try:
        result = i.investigate(query, itype)
        return jsonify({
            'success': True,
            'query': result.query,
            'type': result.intel_type.value,
            'data': result.data,
            'sources': result.sources,
            'threat_level': result.threat_level.value,
            'confidence': result.confidence,
            'timestamp': result.timestamp
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

# ═══════════════════════════════════════════════════════════════════════════════
# SPECIFIC INTEL ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route('/api/domain/<domain>')
def domain_intel(domain):
    """Domain intelligence"""
    try:
        result = get_intel().investigate(domain, IntelType.DOMAIN)
        return jsonify({'success': True, 'data': result.data, 'threat_level': result.threat_level.value})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/ip/<ip>')
def ip_intel(ip):
    """IP address intelligence"""
    try:
        result = get_intel().investigate(ip, IntelType.IP_ADDRESS)
        return jsonify({'success': True, 'data': result.data, 'threat_level': result.threat_level.value})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/email/<email>')
def email_intel(email):
    """Email intelligence"""
    try:
        result = get_intel().investigate(email, IntelType.EMAIL)
        return jsonify({'success': True, 'data': result.data, 'threat_level': result.threat_level.value})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/phone/<phone>')
def phone_intel(phone):
    """Phone number intelligence - Enhanced"""
    try:
        result = get_intel().investigate(phone, IntelType.PHONE)
        return jsonify({
            'success': True,
            'data': result.data,
            'threat_level': result.threat_level.value,
            'lookup_type': 'phone_intelligence',
            'features': ['carrier', 'location', 'line_type', 'risk_assessment', 'social_profiles']
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/username/<username>')
def username_intel(username):
    """Username search across platforms"""
    try:
        result = get_intel().investigate(username, IntelType.USERNAME)
        data = result.data
        found_count = len([p for p, d in data.get('profiles', {}).items() if d.get('exists')])
        return jsonify({
            'success': True,
            'data': data,
            'found_on': found_count,
            'total_checked': len(data.get('profiles', {})),
            'threat_level': result.threat_level.value
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/url', methods=['POST'])
@require_json
def url_intel():
    """URL analysis"""
    url = request.json.get('url', '').strip()
    if not url:
        return api_response(False, error='No URL provided', code=400)
    try:
        result = get_intel().investigate(url, IntelType.URL)
        return jsonify({'success': True, 'data': result.data, 'threat_level': result.threat_level.value})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/hash', methods=['POST'])
@require_json
def hash_intel():
    """Hash lookup"""
    hash_str = request.json.get('hash', '').strip()
    if not hash_str:
        return api_response(False, error='No hash provided', code=400)
    try:
        result = get_intel().investigate(hash_str, IntelType.HASH)
        return jsonify({'success': True, 'data': result.data, 'threat_level': result.threat_level.value})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/hash/calculate', methods=['POST'])
@require_json
def calculate_hash():
    """Calculate hashes for text or file"""
    text = request.json.get('text', '')
    if not text:
        return api_response(False, error='No text provided', code=400)
    
    data = text.encode('utf-8')
    hashes = {
        'MD5': hashlib.md5(data).hexdigest(),
        'SHA1': hashlib.sha1(data).hexdigest(),
        'SHA256': hashlib.sha256(data).hexdigest(),
        'SHA512': hashlib.sha512(data).hexdigest(),
        'SHA3_256': hashlib.sha3_256(data).hexdigest(),
    }
    return jsonify({'success': True, 'hashes': hashes, 'input_length': len(text)})

# ═══════════════════════════════════════════════════════════════════════════════
# ADVANCED INTELLIGENCE ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route('/api/social/<username>')
def social_deep_scan(username):
    """Deep social media analysis"""
    try:
        i = get_intel()
        result = i.social_deep.analyze(username)
        return jsonify({
            'success': True,
            'data': result,
            'profiles_found': len(result.get('profiles_found', [])),
            'influence_score': result.get('influence_score', 0)
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/document', methods=['POST'])
@require_json
def document_intel():
    """Document metadata analysis"""
    url = request.json.get('url', '').strip()
    if not url:
        return api_response(False, error='No document URL provided', code=400)
    try:
        i = get_intel()
        result = i.document_intel.analyze_url(url)
        return jsonify({'success': True, 'data': result})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/network/<target>')
def network_recon(target):
    """Network reconnaissance and port scanning"""
    try:
        i = get_intel()
        result = i.network_recon.scan(target)
        return jsonify({
            'success': True,
            'data': result,
            'open_ports_count': len(result.get('open_ports', [])),
            'scan_time': result.get('scan_time', 0)
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/threat', methods=['POST'])
@require_json
def threat_intel():
    """Threat intelligence - IOC analysis"""
    ioc = request.json.get('ioc', '').strip()
    ioc_type = request.json.get('type', 'auto')
    if not ioc:
        return api_response(False, error='No IOC provided', code=400)
    try:
        i = get_intel()
        if Validators.is_valid_hash(ioc)[0]:
            result = i.threat_intel.analyze_hash(ioc)
        else:
            result = i.threat_intel.analyze_ioc(ioc, ioc_type)
        return jsonify({'success': True, 'data': result})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/crypto/<address>')
def crypto_intel(address):
    """Cryptocurrency address analysis"""
    try:
        i = get_intel()
        result = i.investigate(address, IntelType.CRYPTO_ADDRESS)
        return jsonify({
            'success': True,
            'data': result.data,
            'threat_level': result.threat_level.value
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/geolocation/<ip>')
def geolocation_intel(ip):
    """Advanced geolocation for IP"""
    try:
        i = get_intel()
        result = i.geolocation.locate_ip(ip)
        return jsonify({
            'success': True,
            'data': result,
            'map_url': result.get('map_url')
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/image', methods=['POST'])
@require_json
def image_intel():
    """Image OSINT - EXIF analysis"""
    url = request.json.get('url', '').strip()
    if not url:
        return api_response(False, error='No image URL provided', code=400)
    try:
        i = get_intel()
        result = i.investigate(url, IntelType.IMAGE)
        return jsonify({
            'success': True,
            'data': result.data,
            'has_gps': bool(result.data.get('gps_coordinates'))
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

# ═══════════════════════════════════════════════════════════════════════════════
# BULK OPERATIONS & ADVANCED FEATURES
# ═══════════════════════════════════════════════════════════════════════════════

@app.route('/api/bulk', methods=['POST'])
@require_json
def bulk_investigate():
    """Bulk investigation - multiple targets at once"""
    data = request.json
    queries = data.get('queries', [])
    intel_type = data.get('type')
    
    if not queries or not isinstance(queries, list):
        return api_response(False, error='Provide queries as array', code=400)
    
    if len(queries) > 50:
        return api_response(False, error='Maximum 50 queries per request', code=400)
    
    i = get_intel()
    itype = None
    if intel_type:
        try:
            itype = IntelType[intel_type.upper()]
        except:
            pass
    
    results = []
    errors = []
    
    def process_query(q):
        try:
            result = i.investigate(q.strip(), itype)
            return {'query': q, 'success': True, 'type': result.intel_type.value, 
                    'data': result.data, 'threat_level': result.threat_level.value}
        except Exception as e:
            return {'query': q, 'success': False, 'error': str(e)}
    
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(process_query, q): q for q in queries}
        for future in as_completed(futures):
            result = future.result()
            if result['success']:
                results.append(result)
            else:
                errors.append(result)
    
    return jsonify({
        'success': True,
        'total': len(queries),
        'successful': len(results),
        'failed': len(errors),
        'results': results,
        'errors': errors
    })

@app.route('/api/compare', methods=['POST'])
@require_json
def compare_targets():
    """Compare two targets"""
    data = request.json
    target1 = data.get('target1', '').strip()
    target2 = data.get('target2', '').strip()
    
    if not target1 or not target2:
        return api_response(False, error='Provide both targets', code=400)
    
    i = get_intel()
    try:
        result1 = i.investigate(target1)
        result2 = i.investigate(target2)
        
        return jsonify({
            'success': True,
            'comparison': {
                'target1': {'query': target1, 'type': result1.intel_type.value, 
                           'threat_level': result1.threat_level.value, 'data': result1.data},
                'target2': {'query': target2, 'type': result2.intel_type.value,
                           'threat_level': result2.threat_level.value, 'data': result2.data},
                'same_type': result1.intel_type == result2.intel_type,
            }
        })
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/detect-type', methods=['POST'])
@require_json
def detect_type():
    """Auto-detect query type"""
    query = request.json.get('query', '').strip()
    if not query:
        return api_response(False, error='No query provided', code=400)
    
    detected = Validators.detect_intel_type(query)
    return jsonify({'success': True, 'query': query, 'detected_type': detected.value})

@app.route('/api/validate', methods=['POST'])
@require_json
def validate_input():
    """Validate various input types"""
    data = request.json
    value = data.get('value', '').strip()
    check_type = data.get('type', 'auto')
    
    if not value:
        return api_response(False, error='No value provided', code=400)
    
    validations = {
        'email': Validators.is_valid_email(value),
        'domain': Validators.is_valid_domain(value),
        'ip': Validators.is_valid_ip(value),
        'url': Validators.is_valid_url(value),
        'phone': Validators.is_valid_phone(value),
        'hash': Validators.is_valid_hash(value)[0],
    }
    
    detected = Validators.detect_intel_type(value)
    
    return jsonify({
        'success': True,
        'value': value,
        'detected_type': detected.value,
        'validations': validations
    })

# ═══════════════════════════════════════════════════════════════════════════════
# HISTORY, STATS & EXPORT
# ═══════════════════════════════════════════════════════════════════════════════

@app.route('/api/history')
def get_history():
    """Get search history"""
    limit = min(int(request.args.get('limit', 50)), 500)
    intel_type = request.args.get('type')
    
    i = get_intel()
    history = i.database.get_search_history(limit=limit)
    
    if intel_type:
        history = [h for h in history if h.get('intel_type') == intel_type.upper()]
    
    return jsonify({
        'success': True,
        'history': history,
        'count': len(history),
        'limit': limit
    })

@app.route('/api/history/clear', methods=['POST'])
def clear_history():
    """Clear search history"""
    i = get_intel()
    try:
        cursor = i.database.conn.cursor()
        cursor.execute('DELETE FROM search_history')
        i.database.conn.commit()
        return jsonify({'success': True, 'message': 'History cleared'})
    except Exception as e:
        return api_response(False, error=str(e), code=500)

@app.route('/api/stats')
def get_stats():
    """Get comprehensive statistics"""
    i = get_intel()
    db_stats = i.database.get_stats()
    
    return jsonify({
        'success': True,
        'version': __version__,
        'author': __author__,
        'database': db_stats,
        'uptime': time.time(),
        'capabilities': {
            'intel_types': [t.value for t in IntelType],
            'threat_levels': [t.value for t in ThreatLevel],
        }
    })

@app.route('/api/export')
def export_data():
    """Export all data as JSON"""
    i = get_intel()
    format_type = request.args.get('format', 'json')
    
    data = {
        'export_info': {
            'tool': 'MDIntel PRO',
            'version': __version__,
            'author': __author__,
            'website': __website__,
            'exported_at': datetime.now().isoformat(),
        },
        'statistics': i.database.get_stats(),
        'results': i.database.get_results(limit=10000),
        'history': i.database.get_search_history(limit=10000),
    }
    
    if format_type == 'json':
        return Response(
            json.dumps(data, indent=2, default=str),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment;filename=mdintel_export_{int(time.time())}.json'}
        )
    
    return api_response(False, error='Unsupported format. Use: json', code=400)

@app.route('/api/report', methods=['POST'])
@require_json
def generate_report():
    """Generate investigation report"""
    data = request.json
    query = data.get('query', '').strip()
    
    if not query:
        return api_response(False, error='No query provided', code=400)
    
    i = get_intel()
    try:
        result = i.investigate(query)
        
        report = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    MDIntel PRO - Investigation Report                        ║
║                    © 2026 MD ABU SHALEM ALAM                                 ║
║                    https://abushalem.site                                    ║
╚══════════════════════════════════════════════════════════════════════════════╝

INVESTIGATION DETAILS
═════════════════════
Target: {result.query}
Type: {result.intel_type.value}
Timestamp: {datetime.fromtimestamp(result.timestamp).strftime('%Y-%m-%d %H:%M:%S UTC')}
Threat Level: {result.threat_level.value}
Confidence: {result.confidence * 100:.1f}%
Sources: {', '.join(result.sources)}

INTELLIGENCE DATA
═════════════════
{json.dumps(result.data, indent=2, default=str)}

═══════════════════════════════════════════════════════════════════════════════
Generated by MDIntel PRO v{__version__}
© 2026 MD ABU SHALEM ALAM | https://abushalem.site
═══════════════════════════════════════════════════════════════════════════════
"""
        return Response(
            report,
            mimetype='text/plain',
            headers={'Content-Disposition': f'attachment;filename=mdintel_report_{query.replace(".", "_")}_{int(time.time())}.txt'}
        )
    except Exception as e:
        return api_response(False, error=str(e), code=500)

# ═══════════════════════════════════════════════════════════════════════════════
# WEBSOCKET REAL-TIME EVENTS
# ═══════════════════════════════════════════════════════════════════════════════

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    emit('connected', {
        'status': 'connected',
        'version': __version__,
        'message': 'MDIntel PRO WebSocket connected',
        'timestamp': time.time()
    })

@socketio.on('investigate')
def handle_investigate(data):
    """Real-time investigation with progress updates"""
    query = data.get('query', '').strip()
    intel_type = data.get('type')
    
    if not query:
        emit('error', {'message': 'No query provided'})
        return
    
    emit('progress', {'status': 'starting', 'message': f'Starting investigation: {query}', 'percent': 5})
    
    i = get_intel()
    itype = None
    if intel_type:
        try:
            itype = IntelType[intel_type.upper()]
        except:
            pass
    
    try:
        emit('progress', {'status': 'gathering', 'message': 'Gathering intelligence...', 'percent': 30})
        result = i.investigate(query, itype)
        
        emit('progress', {'status': 'analyzing', 'message': 'Analyzing data...', 'percent': 70})
        time.sleep(0.2)  # Brief pause for UX
        
        emit('progress', {'status': 'complete', 'message': 'Investigation complete', 'percent': 100})
        emit('result', {
            'success': True,
            'query': result.query,
            'type': result.intel_type.value,
            'data': result.data,
            'threat_level': result.threat_level.value,
            'sources': result.sources,
            'timestamp': result.timestamp
        })
    except Exception as e:
        emit('error', {'message': str(e)})

@socketio.on('bulk_investigate')
def handle_bulk_investigate(data):
    """Real-time bulk investigation"""
    queries = data.get('queries', [])
    
    if not queries:
        emit('error', {'message': 'No queries provided'})
        return
    
    i = get_intel()
    total = len(queries)
    
    for idx, query in enumerate(queries):
        emit('bulk_progress', {
            'current': idx + 1,
            'total': total,
            'query': query,
            'percent': int((idx + 1) / total * 100)
        })
        
        try:
            result = i.investigate(query.strip())
            emit('bulk_result', {
                'query': query,
                'success': True,
                'type': result.intel_type.value,
                'threat_level': result.threat_level.value
            })
        except Exception as e:
            emit('bulk_result', {
                'query': query,
                'success': False,
                'error': str(e)
            })
    
    emit('bulk_complete', {'total': total, 'message': 'Bulk investigation complete'})

@socketio.on('disconnect')
def handle_disconnect():
    pass

# ═══════════════════════════════════════════════════════════════════════════════
# ERROR HANDLERS
# ═══════════════════════════════════════════════════════════════════════════════

@app.errorhandler(400)
def bad_request(e):
    return api_response(False, error='Bad request', code=400)

@app.errorhandler(404)
def not_found(e):
    return api_response(False, error='Endpoint not found', code=404)

@app.errorhandler(405)
def method_not_allowed(e):
    return api_response(False, error='Method not allowed', code=405)

@app.errorhandler(500)
def server_error(e):
    return api_response(False, error='Internal server error', code=500)

# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    banner = """
\033[96m
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                              ║
║   ███╗   ███╗██████╗ ██╗███╗   ██╗████████╗███████╗██╗         ██████╗ ██████╗  ██████╗      ║
║   ████╗ ████║██╔══██╗██║████╗  ██║╚══██╔══╝██╔════╝██║         ██╔══██╗██╔══██╗██╔═══██╗     ║
║   ██╔████╔██║██║  ██║██║██╔██╗ ██║   ██║   █████╗  ██║         ██████╔╝██████╔╝██║   ██║     ║
║   ██║╚██╔╝██║██║  ██║██║██║╚██╗██║   ██║   ██╔══╝  ██║         ██╔═══╝ ██╔══██╗██║   ██║     ║
║   ██║ ╚═╝ ██║██████╔╝██║██║ ╚████║   ██║   ███████╗███████╗    ██║     ██║  ██║╚██████╔╝     ║
║   ╚═╝     ╚═╝╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝      ║
║                                                                                              ║
║\033[93m                    ⚡ Ultimate OSINT Framework v2.0 ⚡                                     \033[96m║
║                                                                                              ║
║\033[95m   © 2026 MD ABU SHALEM ALAM | https://abushalem.site | github.com/MD-HACKER07             \033[96m║
║                                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
\033[0m"""
    print(banner)
    print("\033[92m🚀 Starting MDIntel PRO v2.0 Web Server...\033[0m")
    print("\033[96m🌐 Web Interface: http://localhost:5002\033[0m")
    print("\033[96m📡 API Endpoint:  http://localhost:5002/api/\033[0m")
    print("\033[93m⚠️  For educational and authorized use only!\033[0m")
    print("\033[90m─" * 70 + "\033[0m\n")
    
    socketio.run(app, host='0.0.0.0', port=5002, debug=False, allow_unsafe_werkzeug=True)
