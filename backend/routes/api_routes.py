import os
import time
import json
import logging
from datetime import datetime
from flask import Blueprint, jsonify, request, send_from_directory, Response
import pandas as pd
from backend.pfsense import PfSenseClient


logger = logging.getLogger('DDoSDetector')

def register_api_routes(app, detector, config, pfsense):
    api_bp = Blueprint('api_routes', __name__)


    def format_timestamp(ts):
        return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')

    @app.route('/')
    @app.route('/dashboard/')
    def serve_index():
        return send_from_directory(app.static_folder, 'index.html')

    @app.route('/favicon.ico')
    def serve_favicon():
        return send_from_directory(app.static_folder, 'favicon.ico')

    @app.errorhandler(404)
    def not_found(e):
        if not request.path.startswith('/api/'):
            return send_from_directory(app.static_folder, 'index.html')
        return jsonify({'error': 'Not found'}), 404

    @app.after_request
    def add_header(response):
        """Disable caching for HTML files to prevent stale dashboard"""
        if request.path == '/' or request.path.endswith('.html'):
            response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '-1'
        return response


    @api_bp.route('/config', methods=['GET', 'POST'])
    def handle_config():
        if request.method == 'GET':
            return jsonify({
                'interface': config.interface,
                'window_size': config.window_size,
                'data_retention_minutes': config.data_retention_minutes,
                'dashboard_update_interval': config.dashboard_update_interval,
                'timestamp_display_duration': getattr(config, 'timestamp_display_duration', 60)
            })
        elif request.method == 'POST':
            try:
                data = request.get_json()
                if 'window_size' in data:
                    config.window_size = float(data['window_size'])
                if 'data_retention_minutes' in data:
                    config.data_retention_minutes = int(data['data_retention_minutes'])
                if 'dashboard_update_interval' in data:
                    config.dashboard_update_interval = int(data['dashboard_update_interval'])
                
                if 'threshold' in data:
                    new_threshold = float(data['threshold'])
                    detector.prob_threshold = new_threshold
                    
                if 'whitelist' in data:
                    pass
                
                if 'autoBlock' in data:
                    detector.auto_block = bool(data['autoBlock'])

                return jsonify({'status': 'success'})
            except Exception as e:
                logger.error(f"Error updating config: {e}", exc_info=True)
                return jsonify({'status': 'error', 'message': str(e)}), 500

    @api_bp.route('/blocked-ips', methods=['GET'])
    def get_blocked_ips():
        return jsonify({'ips': list(detector.blocked_ips)})

    @api_bp.route('/block', methods=['POST'])
    @api_bp.route('/unblock', methods=['POST'])
    def manage_blocking():
        try:
            data = request.get_json()
            ip = data.get('ip')
            if not ip:
                return jsonify({'status': 'error', 'message': 'IP address required'}), 400
            
            path = request.path
            if 'unblock' in path:
                if ip in detector.blocked_ips:
                    detector._unblock_ip(ip) 
                    if ip in detector.blocked_ips:
                        detector.blocked_ips.remove(ip)
                    return jsonify({'status': 'success', 'message': f'Unblocked IP {ip}'})
                return jsonify({'status': 'error', 'message': f'IP {ip} not blocked'}), 404
            else:
                is_private = (ip.startswith('192.168.') or 
                             ip.startswith('10.') or 
                             ip.startswith('127.') or
                             ip.startswith('172.'))
                
                if is_private or ip == detector.local_ip:
                    logger.info(f"Skipping block for whitelisted/local IP: {ip}")
                    return jsonify({'status': 'info', 'message': f'Skipped blocking whitelisted/local IP {ip}'})

                detector.blocked_ips.add(ip)
                detector._block_ip(ip)
                # Sync with pfSense
                try:
                    pfsense.block_ip(ip)
                except Exception as e:
                    logger.error(f"Failed to sync block with pfSense for {ip}: {e}")
                return jsonify({'status': 'success', 'message': f'Blocked IP {ip} and synced with pfSense'})

                
        except Exception as e:
            logger.error(f"Error in manage_blocking: {e}", exc_info=True)
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @api_bp.route('/combined_data', methods=['GET'])
    def get_combined_data():
        """Aggregated Dashboard Metrics."""
        try:
            recent_data = detector.get_recent_data(minutes=10)
            alerts = detector.get_alerts(count=100)
            attack_stats = detector.get_attack_stats()
            top_ips = detector.get_top_ips()

            total_traffic_sum = recent_data['flow bytes/s'].sum() if not (isinstance(recent_data, pd.DataFrame) and recent_data.empty) and 'flow bytes/s' in recent_data else 0
            total_traffic = f"{total_traffic_sum / 1_000_000:.1f}M"

            status = detector.current_status
            
            metrics = {
                'flow_bytes_s': recent_data['flow bytes/s'].mean() if not (isinstance(recent_data, pd.DataFrame) and recent_data.empty) else 0,
                'flow_packets_s': recent_data['flow packets/s'].mean() if not (isinstance(recent_data, pd.DataFrame) and recent_data.empty) else 0,
                'unique_sources': len(recent_data['source ip'].unique()) if not (isinstance(recent_data, pd.DataFrame) and recent_data.empty) and 'source ip' in recent_data else 0
            }

            response_data = {
                'dashboard': {
                    'totalTraffic': total_traffic,
                    'ddosAlerts': len(alerts),
                    'detectedAttacks': attack_stats['total_attacks'],
                    'activeAttacks': len([a for a in alerts if (time.time() - float(datetime.strptime(a['time'], '%Y-%m-%d %H:%M:%S').timestamp())) < 60]) if alerts else 0,
                    'networkTraffic': {'labels': [], 'bytes': [], 'alerts': [], 'attackPoints': []},
                    'attackersByCountry': [],
                    'recentAlerts': alerts[::-1][:8],
                    'ipList': [{'sourceIp': ip['ip'], 'connections': ip['count'], 'isAttack': ip['ip'] in detector.blocked_ips} for ip in top_ips]
                },
                'status': status,
                'metrics': metrics
            }
            return jsonify(response_data)
        except Exception as e:
            logger.error(f"Error in combined_data: {e}", exc_info=True)
            return jsonify({'error': str(e)}), 500

    @api_bp.route('/logs', methods=['GET'])
    def get_logs():
        """Retrieve all current traffic logs."""
        try:
            df = detector.traffic_data.tail(1000)
            logs = []
            for _, row in df.iterrows():
                logs.append({
                    'timestamp': format_timestamp(row['timestamp']),
                    'src_ip': row.get('source ip', ''),
                    'dst_ip': row.get('dest ip', ''),
                    'src_port': int(row.get('src_port', 0)),
                    'dst_port': int(row.get('dst_port', 0)),
                    'protocol_name': row.get('protocol_name', 'Other'),
                    'is_attack': bool(row.get('is_attack', False)),
                    'probability': float(row.get('probability', 0.0))
                })
            return jsonify({'logs': logs})
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    @api_bp.route('/pfsense/data', methods=['GET'])
    def get_pfsense_data():
        """Retrieve live metrics from pfSense."""
        try:
            data = pfsense.get_all_data()
            if not data or not data.get('system'):
                # Try to relogin if data is missing
                pfsense.login()
                data = pfsense.get_all_data()
            return jsonify(data)
        except Exception as e:
            logger.error(f"Error fetching pfSense data: {e}")
            return jsonify({'error': str(e)}), 500

    @api_bp.route('/pfsense/logs', methods=['GET'])
    def get_pfsense_logs():
        """Retrieve recent firewall logs."""
        try:
            logs = pfsense.get_firewall_logs(20)
            return jsonify({'logs': logs})
        except Exception as e:
            logger.error(f"Error fetching pfSense logs: {e}")
            return jsonify({'error': str(e)}), 500

    app.register_blueprint(api_bp, url_prefix='/api')


