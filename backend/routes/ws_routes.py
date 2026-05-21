import json
import time
import datetime
import logging
from flask_sock import Sock
import numpy as np
import pandas as pd

logger = logging.getLogger('DDoSDetector.WebSockets')

class NpEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, (np.integer, np.int64)): return int(obj)
        if isinstance(obj, (np.floating, np.float64)): return float(obj)
        if hasattr(obj, 'tolist'): return obj.tolist()
        return super(NpEncoder, self).default(obj)

def _proto_name_ws(proto):
    try:
        num = int(proto)
    except (ValueError, TypeError):
        return str(proto)
    return {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(num, 'Other')

def register_ws_routes(app, sock, detector):
    
    @sock.route('/api/ws')
    def socket_handler(ws):
        logger.info("[WS] Client connected")
        
        while True:
            try:
                recent_data = detector.get_recent_data(minutes=5)
                alerts = detector.get_alerts(count=20)
                stats = detector.get_attack_stats()
                
                attack_flows = []
                if not (isinstance(recent_data, pd.DataFrame) and recent_data.empty):
                    cols = recent_data.columns
                    src_col = 'src_ip' if 'src_ip' in cols else ('source ip' if 'source ip' in cols else None)
                    dst_col = 'dst_ip' if 'dst_ip' in cols else ('destination ip' if 'destination ip' in cols else None)
                    
                    if src_col:
                        last_flows = recent_data.tail(100)
                        for _, row in last_flows.iterrows():
                            raw_ts = row['timestamp'] if 'timestamp' in cols else time.time()
                            if isinstance(raw_ts, (int, float)):
                                ts_str = datetime.datetime.fromtimestamp(raw_ts).strftime('%Y-%m-%d %H:%M:%S')
                            else:
                                ts_str = str(raw_ts)
                                
                            attack_flows.append({
                                'timestamp': ts_str,
                                'src_ip': row[src_col],
                                'dst_ip': row[dst_col] if dst_col else 'Unknown',
                                'probability': float(row['probability']) if 'probability' in cols else 0.0,
                                'label': row['label'] if 'label' in cols else ('DDoS' if row.get('is_attack') else 'BENIGN'),
                                'protocol_name': row.get('protocol_name', 'Other'),
                                'is_ddos': bool(row.get('is_attack', False))
                            })

                formatted_events = []
                for a in alerts[::-1][:20]:
                    formatted_events.append({
                        'time': a.get('time', ''),
                        'timestamp': a.get('timestamp', a.get('time', '')),
                        'src_ip': a.get('src_ip', a.get('source_ip', 'Unknown')),
                        'dst_ip': a.get('dst_ip', 'Internal'),
                        'dst_port': a.get('dst_port', 0),
                        'attack_type': a.get('label', 'DDoS'),
                        'probability': a.get('probability', 1.0)
                    })

                total_count = len(detector.traffic_data)
                ddos_count = len(detector.traffic_data[detector.traffic_data['is_attack'] == True])
                normal_count = total_count - ddos_count
                
                if not (isinstance(recent_data, pd.DataFrame) and recent_data.empty):
                    pps_col = 'flow packets/s' if 'flow packets/s' in recent_data.columns else 'flow_pkts_s'
                    attack_rate = recent_data[pps_col].mean() if pps_col in recent_data.columns else 0.0
                else:
                    attack_rate = 0.0
                
                data = {
                    'status': detector.current_status,
                    'ddosEvents': formatted_events,
                    'activeAlerts': len(alerts),
                    'totalFlows': total_count,
                    'ddosFlows': ddos_count,
                    'normalFlows': normal_count,
                    'attackRate': float(attack_rate),
                    'blocked_ips': list(detector.blocked_ips),
                    'timestamp': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'flows': attack_flows
                }

                ws.send(json.dumps(data, cls=NpEncoder))
                time.sleep(1.2)
                
            except Exception as e:
                err_str = str(e)
                if any(code in err_str for code in ['1001', '1005', '1006', '1000']):
                    logger.info(f"[WS] Client disconnected")
                else:
                    logger.debug(f"[WS] Handler loop ended: {err_str}")
                break
                
        logger.info("[WS] Client connection handler terminated")
