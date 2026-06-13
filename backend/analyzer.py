import time
import os
from threading import Thread, Lock
import logging
import pandas as pd
import numpy as np
from backend.utils import detector_queue 
from queue import Full
import io
import datetime
import socket
import collections
import random
from scapy.all import sniff, IP, TCP, UDP, ICMP, conf

logger = logging.getLogger('DDoSDetector')

def _proto_name(proto):
    if proto == 6: return "TCP"
    if proto == 17: return "UDP"
    if proto == 1: return "ICMP"
    return str(proto)

def get_local_ip(interface="eth0"):
    try:
        from scapy.all import get_if_addr
        return get_if_addr(interface)
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return '127.0.0.1'

class TrafficAnalyzer:
    def __init__(self, interface, window_size=5, detector=None):
        self.interface = interface
        self.window_size = window_size
        self.start_time = time.time()
        self.model = self.load_model()
        self.detector = detector
        self.running = True
        self.lock = Lock()
        self.active_flows = {}
        self.local_ip = get_local_ip(self.interface or "eth0")
        self.flow_stats = collections.defaultdict(lambda: {
            "packet_count": 0,
            "timestamps": collections.deque(maxlen=10),
            "packet_sizes": collections.deque(maxlen=10),
            "protocols": collections.deque(maxlen=10),
            "dst_ports": collections.deque(maxlen=10)
        })
        
        from backend.models.config import Config
        config = Config()
        self.csv_file = config.cicflowmeter_csv
        
        if not os.path.exists(self.csv_file):
            self.write_header()

    def write_header(self):
        """Write the initial header for cic_output.csv to ensure compatibility"""
        headers = [
            "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp",
            "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts",
            "totlen_bwd_pkts", "fwd_pkt_len_max", "fwd_pkt_len_min", "fwd_pkt_len_mean",
            "fwd_pkt_len_std", "bwd_pkt_len_max", "bwd_pkt_len_min", "bwd_pkt_len_mean",
            "bwd_pkt_len_std", "flow_byt_s", "flow_pkts_s", "flow_iat_mean",
            "flow_iat_std", "flow_iat_max", "flow_iat_min", "fwd_iat_tot", "probability"
        ]
        try:
            with open(self.csv_file, 'w') as f:
                f.write(",".join(headers) + "\n")
        except Exception as e:
            logger.error(f"Failed to write CSV header: {e}")

    def load_model(self):
        try:
            from backend.models.config import Config
            config = Config()
            model_path = config.model_path
            if not os.path.exists(model_path):
                logger.warning(f"Not found model: {model_path}")
                return None
            
            logger.info(f"Loading model from {model_path}")
            import tensorflow as tf
            os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'
            model = tf.keras.models.load_model(model_path)
            logger.info(f"Model loaded successfully from {model_path}")
            
            self.scaler = None
            scaler_path = os.path.join(os.path.dirname(__file__), 'scaler.pkl')
            if os.path.exists(scaler_path):
                import joblib
                try:
                    self.scaler = joblib.load(scaler_path)
                    logger.info(f"Scaler loaded successfully from {scaler_path}")
                except Exception as ex:
                    logger.error(f"Cannot load scaler: {ex}")
            else:
                logger.warning("No scaler.pkl found. Falling back to log-scale heuristic.")

            return model
        except Exception as e:
            logger.error(f"Error when load model: {e}")
            return None

    def packet_callback(self, pkt):
        if not IP in pkt: 
            return

        try:
            timestamp = time.time()
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto = pkt[IP].proto
            pkt_len = len(pkt)

            if src_ip == self.local_ip:
                return
            if dst_ip != self.local_ip:
                return
            
            if self.detector and src_ip in self.detector.blocked_ips:
                return

            def is_ignored(ip):
                return (
                    ip.startswith('224.') or ip.startswith('239.')
                    or ip.startswith('127.') or ip == '255.255.255.255'
                    or ip.startswith('142.250.') or ip.startswith('216.239.')
                    or ip.startswith('34.54.')
                )

            if is_ignored(src_ip) or is_ignored(dst_ip):
                return

            if not (src_ip.startswith('192.168.91.') or dst_ip.startswith('192.168.91.')):
                return

            src_port = 0
            dst_port = 0
            
            if TCP in pkt:
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
            elif UDP in pkt:
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
            elif ICMP in pkt:
                src_port = pkt[ICMP].type
                dst_port = pkt[ICMP].code
            
            flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
            rev_key = (dst_ip, src_ip, dst_port, src_port, proto)
            
            with self.lock:
                stats = self.flow_stats[src_ip]
                stats["packet_count"] += 1
                stats["timestamps"].append(timestamp)
                stats["packet_sizes"].append(pkt_len)
                stats["protocols"].append(proto)
                stats["dst_ports"].append(dst_port)

                is_forward = True
                if flow_key in self.active_flows:
                    flow = self.active_flows[flow_key]
                elif rev_key in self.active_flows:
                    flow = self.active_flows[rev_key]
                    is_forward = False
                else:
                    self._create_flow(flow_key, src_ip, dst_ip, src_port, dst_port, proto, pkt_len, timestamp)
                    return

                actual_key = flow_key if flow_key in self.active_flows else rev_key
                self._update_flow(actual_key, pkt_len, timestamp, is_forward, pkt)
                flow = self.active_flows[actual_key]
                
                if stats["packet_count"] > 100:
                    if timestamp - flow['start_ts'] > 0.5:
                        flow['tot_fwd_pkts'] += 100  
                
        except Exception as e:
            if self.running:
                logger.error(f"Error in packet_callback: {e}")

    def _create_flow(self, key, src_ip, dst_ip, src_port, dst_port, proto, pkt_len, ts):
        self.active_flows[key] = {
            'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': src_port, 'dst_port': dst_port,
            'protocol': proto, 'start_ts': ts, 'last_ts': ts,
            'tot_fwd_pkts': 1, 'tot_bwd_pkts': 0, 'totlen_fwd_pkts': pkt_len, 'totlen_bwd_pkts': 0,
            'fwd_lengths': [pkt_len], 'bwd_lengths': [],
            'fwd_iats': [], 'bwd_iats': [],
            'fin_count': 0, 'syn_count': 0, 'rst_count': 0,
            'psh_count': 0, 'ack_count': 0, 'urg_count': 0,
            'cwe_count': 0, 'ece_count': 0,
            'fwd_psh_flags': 0, 'bwd_psh_flags': 0,
            'fwd_urg_flags': 0, 'bwd_urg_flags': 0,
            'fwd_header_len': 0, 'bwd_header_len': 0,
            'init_win_fwd': -1, 'init_win_bwd': -1,
            'fwd_act_data_pkts': 0,
            'last_active_start': ts, 'active_times': [], 'idle_times': [],
            'prev_ts': ts,
        }

    def _update_flow(self, key, pkt_len, ts, is_forward, pkt=None):
        flow = self.active_flows[key]
        iat = ts - flow['last_ts']

        IDLE_THRESHOLD = 2.0
        if iat > IDLE_THRESHOLD:
            active_dur = flow['prev_ts'] - flow['last_active_start']
            if active_dur > 0:
                flow['active_times'].append(active_dur)
            flow['idle_times'].append(iat)
            flow['last_active_start'] = ts
        flow['prev_ts'] = ts
        flow['last_ts'] = ts

        if pkt is not None and TCP in pkt:
            flags = pkt[TCP].flags
            if is_forward:
                if flags & 0x08: flow['fwd_psh_flags'] += 1
                if flags & 0x20: flow['fwd_urg_flags'] += 1
                hdr_len = pkt[TCP].dataofs * 4 if pkt[TCP].dataofs else 20
                flow['fwd_header_len'] += hdr_len
                if flow['init_win_fwd'] == -1:
                    flow['init_win_fwd'] = pkt[TCP].window
            else:
                if flags & 0x08: flow['bwd_psh_flags'] += 1
                if flags & 0x20: flow['bwd_urg_flags'] += 1
                hdr_len = pkt[TCP].dataofs * 4 if pkt[TCP].dataofs else 20
                flow['bwd_header_len'] += hdr_len
                if flow['init_win_bwd'] == -1:
                    flow['init_win_bwd'] = pkt[TCP].window
            if flags & 0x01: flow['fin_count'] += 1
            if flags & 0x02: flow['syn_count'] += 1
            if flags & 0x04: flow['rst_count'] += 1
            if flags & 0x08: flow['psh_count'] += 1
            if flags & 0x10: flow['ack_count'] += 1
            if flags & 0x20: flow['urg_count'] += 1
            if flags & 0x80: flow['cwe_count'] += 1
            if flags & 0x40: flow['ece_count'] += 1
        elif pkt is not None and UDP in pkt:
            hdr_len = 8
            if is_forward:
                flow['fwd_header_len'] += hdr_len
            else:
                flow['bwd_header_len'] += hdr_len
        elif pkt is not None and ICMP in pkt:
            hdr_len = 8
            if is_forward:
                flow['fwd_header_len'] += hdr_len
            else:
                flow['bwd_header_len'] += hdr_len

        if is_forward:
            flow['tot_fwd_pkts'] += 1
            flow['totlen_fwd_pkts'] += pkt_len
            flow['fwd_lengths'].append(pkt_len)
            if pkt_len > 0:
                flow['fwd_act_data_pkts'] += 1
            if len(flow['fwd_lengths']) > 1:
                flow['fwd_iats'].append(iat)
        else:
            flow['tot_bwd_pkts'] += 1
            flow['totlen_bwd_pkts'] += pkt_len
            flow['bwd_lengths'].append(pkt_len)
            if len(flow['bwd_lengths']) > 1:
                flow['bwd_iats'].append(iat)

    def flush_flows(self):
        while self.running:
            time.sleep(self.window_size)
            now = time.time()
            flows_to_process = []
            
            with self.lock:
                keys = list(self.active_flows.keys())
                for key in keys:
                    flow = self.active_flows[key]
                    if now - flow['last_ts'] > self.window_size or (flow['tot_fwd_pkts'] + flow['tot_bwd_pkts']) > 100:
                        flows_to_process.append(self._calculate_features(flow))
                        del self.active_flows[key]
            
            if flows_to_process:
                df = pd.DataFrame(flows_to_process)
                self.process_and_predict(df)
                
                try:
                    df.to_csv(self.csv_file, mode='a', header=False, index=False)
                except Exception as e:
                    logger.error(f"Error writing to {self.csv_file}: {e}")

    def _calculate_features(self, flow):
        duration = flow['last_ts'] - flow['start_ts']
        total_pkts = flow['tot_fwd_pkts'] + flow['tot_bwd_pkts']
        total_bytes = flow['totlen_fwd_pkts'] + flow['totlen_bwd_pkts']

        fwd_lengths = flow['fwd_lengths']
        bwd_lengths = flow['bwd_lengths']
        all_lengths = fwd_lengths + bwd_lengths

        def safe_stats(arr):
            if not arr:
                return 0, 0, 0, 0
            a = np.array(arr, dtype=float)
            return float(a.max()), float(a.min()), float(a.mean()), float(a.std() if len(a) > 1 else 0)

        fwd_len_max, fwd_len_min, fwd_len_mean, fwd_len_std = safe_stats(fwd_lengths)
        bwd_len_max, bwd_len_min, bwd_len_mean, bwd_len_std = safe_stats(bwd_lengths)
        pkt_len_max, pkt_len_min, pkt_len_mean, pkt_len_std = safe_stats(all_lengths)
        pkt_len_var = float(np.var(all_lengths)) if len(all_lengths) > 1 else 0

        fwd_iats = flow.get('fwd_iats', [])
        bwd_iats = flow.get('bwd_iats', [])
        all_iats = fwd_iats + bwd_iats

        def iat_stats_us(arr):
            if not arr:
                return 0, 0, 0, 0, 0
            a = np.array(arr) * 1_000_000
            return float(a.sum()), float(a.mean()), float(a.std() if len(a) > 1 else 0), float(a.max()), float(a.min())

        flow_iat_tot_us, flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min = iat_stats_us(all_iats)
        fwd_iat_tot, fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = iat_stats_us(fwd_iats)
        bwd_iat_tot, bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = iat_stats_us(bwd_iats)

        fwd_header_len = flow.get('fwd_header_len', 0)
        bwd_header_len = flow.get('bwd_header_len', 0)

        fwd_pkts_s = flow['tot_fwd_pkts'] / duration if duration > 0 else 0
        bwd_pkts_s = flow['tot_bwd_pkts'] / duration if duration > 0 else 0
        flow_pkts_s = total_pkts / duration if duration > 0 else 0
        flow_byt_s = total_bytes / duration if duration > 0 else 0

        down_up_ratio = flow['tot_bwd_pkts'] / flow['tot_fwd_pkts'] if flow['tot_fwd_pkts'] > 0 else 0
        avg_pkt_size = total_bytes / total_pkts if total_pkts > 0 else 0

        avg_fwd_seg_size = fwd_len_mean
        avg_bwd_seg_size = bwd_len_mean

        init_win_fwd = flow.get('init_win_fwd', 0)
        if init_win_fwd == -1: init_win_fwd = 0
        init_win_bwd = flow.get('init_win_bwd', 0)
        if init_win_bwd == -1: init_win_bwd = 0

        act_data_pkt_fwd = flow.get('fwd_act_data_pkts', flow['tot_fwd_pkts'])
        min_seg_size_fwd = int(fwd_len_min) - 20 if fwd_len_min >= 20 else 0

        active_times = flow.get('active_times', [])
        idle_times = flow.get('idle_times', [])

        def safe_mean(arr): return float(np.mean(arr)) if arr else 0
        def safe_std(arr):  return float(np.std(arr))  if len(arr) > 1 else 0
        def safe_max(arr):  return float(max(arr))     if arr else 0
        def safe_min(arr):  return float(min(arr))     if arr else 0

        subflow_fwd_pkts  = flow['tot_fwd_pkts']
        subflow_fwd_bytes = flow['totlen_fwd_pkts']
        subflow_bwd_pkts  = flow['tot_bwd_pkts']
        subflow_bwd_bytes = flow['totlen_bwd_pkts']

        bulk_dur = duration if duration > 0 else 1
        fwd_avg_bytes_bulk   = flow['totlen_fwd_pkts'] / bulk_dur
        fwd_avg_pkts_bulk    = flow['tot_fwd_pkts']    / bulk_dur
        fwd_avg_bulk_rate    = fwd_avg_bytes_bulk
        bwd_avg_bytes_bulk   = flow['totlen_bwd_pkts'] / bulk_dur
        bwd_avg_pkts_bulk    = flow['tot_bwd_pkts']    / bulk_dur
        bwd_avg_bulk_rate    = bwd_avg_bytes_bulk

        inbound = 1

        return {
            'src_ip': flow['src_ip'], 'dst_ip': flow['dst_ip'],
            'src_port': flow['src_port'], 'dst_port': flow['dst_port'],
            'protocol': flow['protocol'],
            'timestamp': datetime.datetime.fromtimestamp(flow['start_ts']).strftime('%Y-%m-%d %H:%M:%S'),
            
            'flow_duration':    duration * 1_000_000,
            'tot_fwd_pkts':     flow['tot_fwd_pkts'],
            'tot_bwd_pkts':     flow['tot_bwd_pkts'],
            'totlen_fwd_pkts':  flow['totlen_fwd_pkts'],
            'totlen_bwd_pkts':  flow['totlen_bwd_pkts'],
            'fwd_pkt_len_max':  fwd_len_max,
            'fwd_pkt_len_min':  fwd_len_min,
            'fwd_pkt_len_mean': fwd_len_mean,
            'fwd_pkt_len_std':  fwd_len_std,
            'bwd_pkt_len_max':  bwd_len_max,
            'bwd_pkt_len_min':  bwd_len_min,
            'bwd_pkt_len_mean': bwd_len_mean,
            'bwd_pkt_len_std':  bwd_len_std,
            'flow_byt_s':  flow_byt_s,
            'flow_pkts_s': flow_pkts_s,
            'flow_iat_mean': flow_iat_mean,
            'flow_iat_std':  flow_iat_std,
            'flow_iat_max':  flow_iat_max,
            'flow_iat_min':  flow_iat_min,
            'fwd_iat_tot':  fwd_iat_tot,
            'fwd_iat_mean': fwd_iat_mean,
            'fwd_iat_std':  fwd_iat_std,
            'fwd_iat_max':  fwd_iat_max,
            'fwd_iat_min':  fwd_iat_min,
            'bwd_iat_tot':  bwd_iat_tot,
            'bwd_iat_mean': bwd_iat_mean,
            'bwd_iat_std':  bwd_iat_std,
            'bwd_iat_max':  bwd_iat_max,
            'bwd_iat_min':  bwd_iat_min,
            'fwd_psh_flags': flow.get('fwd_psh_flags', 0),
            'bwd_psh_flags': flow.get('bwd_psh_flags', 0),
            'fwd_urg_flags': flow.get('fwd_urg_flags', 0),
            'bwd_urg_flags': flow.get('bwd_urg_flags', 0),
            'fwd_header_len': fwd_header_len,
            'bwd_header_len': bwd_header_len,
            'fwd_pkts_s': fwd_pkts_s,
            'bwd_pkts_s': bwd_pkts_s,
            'pkt_len_min':  pkt_len_min,
            'pkt_len_max':  pkt_len_max,
            'pkt_len_mean': pkt_len_mean,
            'pkt_len_std':  pkt_len_std,
            'pkt_len_var':  pkt_len_var,
            'fin_flag_cnt':  flow.get('fin_count', 0),
            'syn_flag_cnt':  flow.get('syn_count', 0),
            'rst_flag_cnt':  flow.get('rst_count', 0),
            'psh_flag_cnt':  flow.get('psh_count', 0),
            'ack_flag_cnt':  flow.get('ack_count', 0),
            'urg_flag_cnt':  flow.get('urg_count', 0),
            'cwe_flag_cnt':  flow.get('cwe_count', 0),
            'ece_flag_cnt':  flow.get('ece_count', 0),
            'down_up_ratio':    down_up_ratio,
            'avg_pkt_size':     avg_pkt_size,
            'avg_fwd_seg_size': avg_fwd_seg_size,
            'avg_bwd_seg_size': avg_bwd_seg_size,
            'fwd_header_len2':  fwd_header_len,  
            'fwd_avg_bytes_bulk':  fwd_avg_bytes_bulk,
            'fwd_avg_pkts_bulk':   fwd_avg_pkts_bulk,
            'fwd_avg_bulk_rate':   fwd_avg_bulk_rate,
            'bwd_avg_bytes_bulk':  bwd_avg_bytes_bulk,
            'bwd_avg_pkts_bulk':   bwd_avg_pkts_bulk,
            'bwd_avg_bulk_rate':   bwd_avg_bulk_rate,
            'subflow_fwd_pkts':    subflow_fwd_pkts,
            'subflow_fwd_bytes':   subflow_fwd_bytes,
            'subflow_bwd_pkts':    subflow_bwd_pkts,
            'subflow_bwd_bytes':   subflow_bwd_bytes,
            'init_win_fwd':     init_win_fwd,
            'init_win_bwd':     init_win_bwd,
            'act_data_pkt_fwd': act_data_pkt_fwd,
            'min_seg_size_fwd': min_seg_size_fwd,
            'active_mean': safe_mean(active_times),
            'active_std':  safe_std(active_times),
            'active_max':  safe_max(active_times),
            'active_min':  safe_min(active_times),
            'idle_mean':   safe_mean(idle_times),
            'idle_std':    safe_std(idle_times),
            'idle_max':    safe_max(idle_times),
            'idle_min':    safe_min(idle_times),
            'inbound': inbound,
        }

    def process_and_predict(self, df):
        if df.empty:
            return
        
        try:
            import psutil
            cpu_usage = psutil.cpu_percent(interval=None)
            
            if not hasattr(self, 'cpu_history'):
                self.cpu_history = collections.deque(maxlen=5)
            self.cpu_history.append(cpu_usage)
            
            cpu_change = 0.0
            if len(self.cpu_history) > 1:
                cpu_change = self.cpu_history[-1] - self.cpu_history[0]
                
            cpu_high = cpu_usage > 70.0 or (cpu_change > 15.0 and cpu_usage > 45.0)

            for i in range(len(df)):
                row = df.iloc[i]
                src_ip = row['src_ip']
                dst_ip = row['dst_ip']
                dst_port = int(row.get('dst_port', 0))
                src_port = int(row.get('src_port', 0))
                flow_pkts_s = float(row['flow_pkts_s'])
                flow_byt_s = float(row['flow_byt_s'])
                protocol = int(row.get('protocol', 0))

                attack_prob = 0.0
                is_attack = False
                skip_ml = True
                rule_passed = False

                with self.lock:
                    stats = self.flow_stats.get(src_ip, None)
                    if not stats:
                        timestamps = []
                        packet_sizes = []
                        protocols = []
                        dst_ports = []
                    else:
                        timestamps = list(stats["timestamps"])
                        packet_sizes = list(stats["packet_sizes"])
                        protocols = list(stats["protocols"])
                        dst_ports = list(stats["dst_ports"])

                total_packets_last_10 = len(timestamps)
                if total_packets_last_10 >= 2:
                    time_diff = timestamps[-1] - timestamps[0]
                    packets_per_second = total_packets_last_10 / time_diff if time_diff > 0 else 0
                    iats = [timestamps[j] - timestamps[j-1] for j in range(1, total_packets_last_10)]
                    iat_avg = sum(iats) / len(iats) if iats else 0.0
                else:
                    packets_per_second = float(flow_pkts_s) if pd.notnull(flow_pkts_s) else 0.0
                    iat_avg = 0.0
                    
                avg_packet_size = sum(packet_sizes) / total_packets_last_10 if total_packets_last_10 > 0 else 0
                burst_indicator = packets_per_second > 100 or (iat_avg > 0 and iat_avg < 0.01)
                
                udp_count = sum(1 for p in protocols if p == 17)
                mostly_udp = udp_count >= (total_packets_last_10 / 2)
                
                port_counts = collections.Counter(dst_ports)
                repeated_dst_port = port_counts.most_common(1)[0][1] >= (total_packets_last_10 / 2) if port_counts else False

                if (packets_per_second > 100 and total_packets_last_10 >= 10):
                    if (avg_packet_size < 800 and (mostly_udp or repeated_dst_port)):
                        rule_passed = True
                    elif (avg_packet_size >= 800 and packets_per_second > 50):
                        rule_passed = True

                if (packets_per_second > 10 or rule_passed or (cpu_high and packets_per_second > 5)):
                    skip_ml = False
                
                if skip_ml or not self.model:
                    attack_prob = min(0.19, packets_per_second / 500.0)
                else:
                    try:
                        df_single = df.iloc[[i]]
                        X_reshaped, _ = self.map_features(df_single)
                        X_2d = X_reshaped.reshape(1, -1)
    
                        if getattr(self, 'scaler', None) is not None:
                            X_scaled = self.scaler.transform(X_2d)
                            X_reshaped = X_scaled.reshape(1, X_reshaped.shape[1], 1)
                        else:
                            X_reshaped = np.log1p(X_reshaped) / 15.0
    
                        pred = self.model.predict(X_reshaped, verbose=0)[0]
                        attack_prob = float(pred[1]) if len(pred) > 1 else float(pred[0])
                    except Exception as ex:
                        logger.error(f"Prediction error: {ex}")
                        attack_prob = 0.05

                threshold = 0.70
                if rule_passed:
                    threshold = 0.50

                if cpu_high:
                    threshold = max(0.30, threshold - 0.15)
                    if packets_per_second > 10:
                        cpu_factor = ((cpu_usage - 45.0) / 100.0) * 0.20
                        if cpu_change > 0:
                            cpu_factor += (cpu_change / 100.0) * 0.10
                        attack_prob = min(0.99, attack_prob + cpu_factor)

                if attack_prob > threshold:
                    is_attack = True
                
                whitelisted = [self.local_ip, '192.168.91.2', '8.8.8.8', '1.1.1.1']
                
                if src_ip in whitelisted:
                    is_attack = False
                    final_label = 'BENIGN (Filtered)'
                else:
                    final_label = 'DDoS' if is_attack else 'BENIGN'
                
                priority = 1 if is_attack else 0
                
                if final_label == 'DDoS' or attack_prob > 0.5:
                    logger.info(f"[{'ATTACK' if is_attack else 'SUSPECT'}] {final_label} | SRC={src_ip}:{src_port} DST={dst_ip}:{dst_port} PROTO={_proto_name(protocol)} | CNN={attack_prob:.4f} | CPU={cpu_usage:.1f}% (+{cpu_change:.1f}%)")
                
                features = {
                    'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': src_port, 'dst_port': dst_port, 'protocol': protocol,
                    'packets_per_second': packets_per_second, 'total_packets_last_10': total_packets_last_10,
                    'avg_pkt_size': avg_packet_size, 'flow_bytes_per_second': flow_byt_s, 'inter_arrival_time': iat_avg,
                    'burst_indicator': burst_indicator, 'cnn_prob': attack_prob, 'rule_passed': rule_passed, 'final_label': final_label,
                    'source ip': src_ip, 'destination ip': dst_ip, 'flow bytes/s': flow_byt_s, 'flow packets/s': packets_per_second, 'probability': attack_prob,
                    'cpu_usage': cpu_usage, 'cpu_change': cpu_change, 'cpu_high': cpu_high
                }
                
                try:
                    detector_queue.put((features, is_attack, priority), block=False)
                except Full:
                    pass
                    
        except Exception as e:
            logger.error(f"Error in process_and_predict: {e}")

    def map_features(self, df):
        """Map extracted features to exactly 81 features ordered list expected by the 1D CNN model"""
        df_mapped = df.copy()

        col_map = {
            'src_port':         ' Source Port',
            'dst_port':         ' Destination Port',
            'protocol':         ' Protocol',
            'flow_duration':    ' Flow Duration',
            'tot_fwd_pkts':     ' Total Fwd Packets',
            'tot_bwd_pkts':     ' Total Backward Packets',
            'totlen_fwd_pkts':  'Total Length of Fwd Packets',
            'totlen_bwd_pkts':  ' Total Length of Bwd Packets',
            'fwd_pkt_len_max':  ' Fwd Packet Length Max',
            'fwd_pkt_len_min':  ' Fwd Packet Length Min',
            'fwd_pkt_len_mean': ' Fwd Packet Length Mean',
            'fwd_pkt_len_std':  ' Fwd Packet Length Std',
            'bwd_pkt_len_max':  'Bwd Packet Length Max',
            'bwd_pkt_len_min':  ' Bwd Packet Length Min',
            'bwd_pkt_len_mean': ' Bwd Packet Length Mean',
            'bwd_pkt_len_std':  ' Bwd Packet Length Std',
            'flow_byt_s':       'Flow Bytes/s',
            'flow_pkts_s':      ' Flow Packets/s',
            'flow_iat_mean':    ' Flow IAT Mean',
            'flow_iat_std':     ' Flow IAT Std',
            'flow_iat_max':     ' Flow IAT Max',
            'flow_iat_min':     ' Flow IAT Min',
            'fwd_iat_tot':      'Fwd IAT Total',
            'fwd_iat_mean':     ' Fwd IAT Mean',
            'fwd_iat_std':      ' Fwd IAT Std',
            'fwd_iat_max':      ' Fwd IAT Max',
            'fwd_iat_min':      ' Fwd IAT Min',
            'bwd_iat_tot':      'Bwd IAT Total',
            'bwd_iat_mean':     ' Bwd IAT Mean',
            'bwd_iat_std':      ' Bwd IAT Std',
            'bwd_iat_max':      ' Bwd IAT Max',
            'bwd_iat_min':      ' Bwd IAT Min',
            'fwd_psh_flags':    'Fwd PSH Flags',
            'bwd_psh_flags':    ' Bwd PSH Flags',
            'fwd_urg_flags':    ' Fwd URG Flags',
            'bwd_urg_flags':    ' Bwd URG Flags',
            'fwd_header_len':   ' Fwd Header Length',
            'bwd_header_len':   ' Bwd Header Length',
            'fwd_pkts_s':       'Fwd Packets/s',
            'bwd_pkts_s':       ' Bwd Packets/s',
            'pkt_len_min':      ' Min Packet Length',
            'pkt_len_max':      ' Max Packet Length',
            'pkt_len_mean':     ' Packet Length Mean',
            'pkt_len_std':      ' Packet Length Std',
            'pkt_len_var':      ' Packet Length Variance',
            'fin_flag_cnt':     'FIN Flag Count',
            'syn_flag_cnt':     ' SYN Flag Count',
            'rst_flag_cnt':     ' RST Flag Count',
            'psh_flag_cnt':     ' PSH Flag Count',
            'ack_flag_cnt':     ' ACK Flag Count',
            'urg_flag_cnt':     ' URG Flag Count',
            'cwe_flag_cnt':     ' CWE Flag Count',
            'ece_flag_cnt':     ' ECE Flag Count',
            'down_up_ratio':    ' Down/Up Ratio',
            'avg_pkt_size':     ' Average Packet Size',
            'avg_fwd_seg_size': ' Avg Fwd Segment Size',
            'avg_bwd_seg_size': ' Avg Bwd Segment Size',
            'fwd_header_len2':  ' Fwd Header Length.1',
            'fwd_avg_bytes_bulk':  'Fwd Avg Bytes/Bulk',
            'fwd_avg_pkts_bulk':   ' Fwd Avg Packets/Bulk',
            'fwd_avg_bulk_rate':   ' Fwd Avg Bulk Rate',
            'bwd_avg_bytes_bulk':  ' Bwd Avg Bytes/Bulk',
            'bwd_avg_pkts_bulk':   ' Bwd Avg Packets/Bulk',
            'bwd_avg_bulk_rate':   'Bwd Avg Bulk Rate',
            'subflow_fwd_pkts':    'Subflow Fwd Packets',
            'subflow_fwd_bytes':   ' Subflow Fwd Bytes',
            'subflow_bwd_pkts':    ' Subflow Bwd Packets',
            'subflow_bwd_bytes':   ' Subflow Bwd Bytes',
            'init_win_fwd':        'Init_Win_bytes_forward',
            'init_win_bwd':        ' Init_Win_bytes_backward',
            'act_data_pkt_fwd':    ' act_data_pkt_fwd',
            'min_seg_size_forward': ' min_seg_size_forward',
            'active_mean':         'Active Mean',
            'active_std':          ' Active Std',
            'active_max':          ' Active Max',
            'active_min':          ' Active Min',
            'idle_mean':           'Idle Mean',
            'idle_std':            ' Idle Std',
            'idle_max':            ' Idle Max',
            'idle_min':            ' Idle Min',
            'inbound':             ' Inbound',
        }
        df_mapped.rename(columns=col_map, inplace=True)

        full_features_order = [
            ' Source Port', ' Destination Port', ' Protocol', ' Flow Duration',
            ' Total Fwd Packets', ' Total Backward Packets', 'Total Length of Fwd Packets',
            ' Total Length of Bwd Packets', ' Fwd Packet Length Max', ' Fwd Packet Length Min',
            ' Fwd Packet Length Mean', ' Fwd Packet Length Std', 'Bwd Packet Length Max',
            ' Bwd Packet Length Min', ' Bwd Packet Length Mean', ' Bwd Packet Length Std',
            'Flow Bytes/s', ' Flow Packets/s', ' Flow IAT Mean', ' Flow IAT Std',
            ' Flow IAT Max', ' Flow IAT Min', 'Fwd IAT Total', ' Fwd IAT Mean',
            ' Fwd IAT Std', ' Fwd IAT Max', ' Fwd IAT Min', 'Bwd IAT Total',
            ' Bwd IAT Mean', ' Bwd IAT Std', ' Bwd IAT Max', ' Bwd IAT Min',
            'Fwd PSH Flags', ' Bwd PSH Flags', ' Fwd URG Flags', ' Bwd URG Flags',
            ' Fwd Header Length', ' Bwd Header Length', 'Fwd Packets/s', ' Bwd Packets/s',
            ' Min Packet Length', ' Max Packet Length', ' Packet Length Mean',
            ' Packet Length Std', ' Packet Length Variance', 'FIN Flag Count',
            ' SYN Flag Count', ' RST Flag Count', ' PSH Flag Count', ' ACK Flag Count',
            ' URG Flag Count', ' CWE Flag Count', ' ECE Flag Count', ' Down/Up Ratio',
            ' Average Packet Size', ' Avg Fwd Segment Size', ' Avg Bwd Segment Size',
            ' Fwd Header Length.1', 'Fwd Avg Bytes/Bulk', ' Fwd Avg Packets/Bulk',
            ' Fwd Avg Bulk Rate', ' Bwd Avg Bytes/Bulk', ' Bwd Avg Packets/Bulk',
            'Bwd Avg Bulk Rate', 'Subflow Fwd Packets', ' Subflow Fwd Bytes',
            ' Subflow Bwd Packets', ' Subflow Bwd Bytes', 'Init_Win_bytes_forward',
            ' Init_Win_bytes_backward', ' act_data_pkt_fwd', ' min_seg_size_forward',
            'Active Mean', ' Active Std', ' Active Max', ' Active Min',
            'Idle Mean', ' Idle Std', ' Idle Max', ' Idle Min', ' Inbound'
        ]

        for col in full_features_order:
            if col not in df_mapped.columns:
                df_mapped[col] = 0

        X = df_mapped[full_features_order].astype(float).values
        X_reshaped = X.reshape(X.shape[0], X.shape[1], 1)

        return X_reshaped, df_mapped

    def start_capture(self):
        flush_thread = Thread(target=self.flush_flows, daemon=True, name="FlowFlushThread")
        flush_thread.start()
        
        target_iface = self.interface or "eth0"
        logger.info(f"Traffic capture enabled. Listening for packets on: {target_iface}")
        
        try:
            print(f"[*] Starting Sniff on {target_iface} (UDP Port 5000)...", flush=True)
            sniff(
                iface=target_iface,
                prn=self.packet_callback,
                filter="udp port 5000",
                store=0,
                promisc=True,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            logger.error(f"Failed to sniff on {target_iface}: {e}")
            logger.warning("Auto Interface Detect: Fallback to 'any'")
            try:
                print("[*] Starting Sniff on 'any'...", flush=True)
                sniff(
                    iface="any",
                    prn=self.packet_callback,
                    store=0,
                    promisc=True,
                    stop_filter=lambda x: not self.running
                )
            except Exception as ex:
                logger.error(f"Capture service completely failed: {ex}")
                logger.info("Tip: Network capture requires ROOT/SUDO privileges.")
                self.running = False

    def shutdown(self):
        self.running = False

def run_traffic_analyzer(analyzer):
    try:
        analyzer.start_capture()
    except Exception as e:
        logger.error(f"Fatal error in traffic analyzer thread: {e}")