import pandas as pd
import time
from threading import Lock
import logging
import socket
import threading
import re
import datetime
import subprocess, os
from collections import defaultdict
from backend.utils import soc_logger

logger = logging.getLogger('DDoSDetector')

DDOS_PROB_THRESHOLD = 0.70
ALERT_COOLDOWN_SECS = 30
RATE_ALERT_THRESHOLD = 50
RATE_WINDOW_SECS = 5

def _is_ignored_ip(ip: str) -> bool:
    """Trả True nếu IP là multicast, loopback hoặc broadcast → bỏ qua."""
    if not ip:
        return True
    return (
        ip.startswith('224.')
        or ip.startswith('239.')
        or ip.startswith('127.')
        or ip == '255.255.255.255'
        or ip.startswith('142.250.')
        or ip.startswith('216.239.')
        or ip.startswith('34.54.')
        or ip.startswith('ff0')
    )


class DDoSDetector:
    def __init__(self):
        self.traffic_data = pd.DataFrame({
            'timestamp': [], 'flow id': [], 'source ip': [], 'destination ip': [],
            'src_ip': [], 'dst_ip': [], 'src_port': [], 'dst_port': [],
            'protocol': [], 'probability': [], 'is_ddos': [],
            'flow bytes/s': [], 'flow packets/s': [], 'fwd header length': [],
            'bwd header length': [], 'fwd header length.1': [],
            'init_win_bytes_forward': [], 'init_win_bytes_backward': [],
            'min_seg_size_forward': [], 'simillarhttp': [], 'is_attack': []
        })
        self.alerts = []
        self.current_status = "Normal"
        self.blocked_ips = set()
        self.attack_stats = {'total_attacks': 0, 'blocked_ips': 0, 'last_attack': None}
        self.data_lock = Lock()
        self.temp_data = []
        self.running = True
        self.local_ip = self._get_local_ip()
        self.last_attack_time = None
        self.attack_grace_period = 10
        
        self.prob_threshold = DDOS_PROB_THRESHOLD
        self.auto_block = True
        self.pfsense_sync_callback = None

        self._rate_tracker = defaultdict(list)
        self._alert_last_seen = {}
        self._strike_tracker = defaultdict(list)


    def _get_local_ip(self):
        """Lấy local IP (thử tìm eth0 hoặc cổng LAN)."""
        try:
            from scapy.all import get_if_addr
            return get_if_addr("eth0")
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

    def _is_whitelisted(self, ip: str) -> bool:
        """Trả True nếu IP là local hoặc nằm trong dải cần bỏ qua."""
        if _is_ignored_ip(ip):
            return True
        if not ip.startswith('192.168.91.'):
            return True
        return (
            ip == self.local_ip or ip == "192.168.91.161"
        )


    def add_sample(self, flow_data, is_attack):
        try:
            src_ip = flow_data.get('source ip', flow_data.get('src_ip', ''))
            dst_ip = flow_data.get('destination ip', flow_data.get('dst_ip', ''))

            if _is_ignored_ip(src_ip) or _is_ignored_ip(dst_ip):
                logger.debug(f"Ignored multicast/loopback: {src_ip} → {dst_ip}")
                return

            required_fields = ['source ip', 'destination ip', 'flow bytes/s', 'flow packets/s']
            for field in required_fields:
                if field not in flow_data:
                    flow_data.setdefault('source ip', src_ip)
                    flow_data.setdefault('destination ip', dst_ip)
                    flow_data.setdefault('flow bytes/s', 0.0)
                    flow_data.setdefault('flow packets/s', 0.0)

            cnn_prob = float(flow_data.get('cnn_prob', flow_data.get('probability', 0.0)))
            rule_passed = bool(flow_data.get('rule_passed', False))
            final_label = flow_data.get('final_label', 'BENIGN' if not is_attack else 'DDoS')

            now = time.time()
            flow_data['timestamp'] = now
            flow_data['is_attack'] = bool(is_attack)
            flow_data['is_ddos'] = bool(is_attack)
            flow_data['label'] = final_label
            flow_data['src_ip'] = src_ip
            flow_data['dst_ip'] = dst_ip
            flow_data['probability'] = cnn_prob
            flow_data['rule_passed'] = rule_passed

            proto_raw = flow_data.get('protocol', 0)
            flow_data['protocol_name'] = _proto_name(proto_raw)

            with self.data_lock:
                self.temp_data.append(flow_data)
                if len(self.temp_data) >= 100 or is_attack:
                    self._update_traffic_data()

            self._check_rate(src_ip, dst_ip, flow_data)

            is_suspect = is_attack or (cnn_prob > 0.5 and rule_passed)
            
            if is_suspect:
                with self.data_lock:
                    self._strike_tracker[src_ip].append(now)
                    self._strike_tracker[src_ip] = [t for t in self._strike_tracker[src_ip] if now - t <= 5]
                    strikes = len(self._strike_tracker[src_ip])

                # Fallback heuristic: 1000+ packets/sec is definitely a flood
                if float(flow_data.get('flow packets/s', 0)) > 1000:
                    is_attack = True
                    flow_data['probability'] = 1.0
                    flow_data['label'] = 'DDoS (Flood)'

                if strikes >= 3 or is_attack:
                    self._handle_attack(flow_data)
            else:
                self._check_normal_status()

            soc_logger.log_flow(flow_data)

        except Exception as e:
            logger.error(f"Error in add_sample: {e}", exc_info=True)


    def _check_rate(self, src_ip, dst_ip, flow_data):
        """Rate-based detection: nếu > RATE_ALERT_THRESHOLD flows/RATE_WINDOW_SECS từ 1 IP → alert."""
        now = time.time()
        window_start = now - RATE_WINDOW_SECS
        with self.data_lock:
            self._rate_tracker[src_ip].append(now)
            self._rate_tracker[src_ip] = [t for t in self._rate_tracker[src_ip] if t > window_start]
            count = len(self._rate_tracker[src_ip])

        if count > RATE_ALERT_THRESHOLD:
            logger.warning(f"Rate alert: {src_ip} sent {count} flows in {RATE_WINDOW_SECS}s")
            synthetic = dict(flow_data)
            synthetic['probability'] = 1.0
            synthetic['is_attack'] = True
            synthetic['is_ddos'] = True
            synthetic['label'] = 'DDoS'
            self._handle_attack(synthetic)

    def _update_traffic_data(self):
        try:
            if not self.temp_data:
                return

            new_data = pd.DataFrame(self.temp_data).copy()

            for col in self.traffic_data.columns:
                if col not in new_data.columns:
                    new_data[col] = None

            existing_cols = [c for c in self.traffic_data.columns if c in new_data.columns]
            extra_cols = [c for c in new_data.columns if c not in self.traffic_data.columns]
            new_data = new_data[existing_cols + extra_cols]

            self.traffic_data = pd.concat([self.traffic_data, new_data], ignore_index=True)
            num_added = len(self.temp_data)
            self.temp_data = []

            cutoff = time.time() - (10 * 60)
            self.traffic_data = self.traffic_data[self.traffic_data['timestamp'] > cutoff]

            logger.info(f"Updated traffic_data: +{num_added} rows. Total: {len(self.traffic_data)}")
        except Exception as e:
            logger.error(f"Error in _update_traffic_data: {e}", exc_info=True)

    def _handle_attack(self, flow_data):
        """Tạo hoặc cập nhật alert cho cuộc tấn công."""
        with self.data_lock:
            source_ip = flow_data.get('source ip', flow_data.get('src_ip', ''))
            dst_ip = flow_data.get('destination ip', flow_data.get('dst_ip', ''))

            if self._is_whitelisted(source_ip):
                logger.info(f"Skipping whitelisted IP: {source_ip}")
                return

            now = time.time()
            timestamp_str = format_timestamp(now)

            last_seen = self._alert_last_seen.get(source_ip, 0)
            if now - last_seen < ALERT_COOLDOWN_SECS:
                for existing in reversed(self.alerts):
                    if existing.get('src_ip') == source_ip:
                        existing['count'] = existing.get('count', 1) + 1
                        existing['time'] = timestamp_str
                        existing['timestamp'] = timestamp_str
                        logger.debug(f"Merged alert for {source_ip} (count={existing['count']})")
                        return

            self._alert_last_seen[source_ip] = now

            alert_message = (
                f"DDoS Attack Detected! Source IP: {source_ip}, "
                f"Flow bytes/s: {float(flow_data.get('flow bytes/s', 0)):.2f}, "
                f"Packets/s: {float(flow_data.get('flow packets/s', 0)):.2f}"
            )
            mitigation = f"Suggested: Block traffic from {source_ip}"

            alert = {
                'time': timestamp_str,
                'timestamp': timestamp_str,
                'source_ip': source_ip,
                'src_ip': source_ip,
                'dst_ip': dst_ip,
                'dst_port': int(flow_data.get('dst_port', flow_data.get('dst port', 0))),
                'probability': float(flow_data.get('probability', 1.0)),
                'label': 'DDoS',
                'count': 1,
                'message': alert_message,
                'mitigation': mitigation
            }
            self.alerts.append(alert)

            if len(self.alerts) > 200:
                self.alerts = self.alerts[-200:]

            self.current_status = "Under Attack"
            self.last_attack_time = now
            self.attack_stats['total_attacks'] += 1
            self.attack_stats['last_attack'] = timestamp_str

            if (
                source_ip not in self.blocked_ips
                and (self.auto_block or float(flow_data.get('flow packets/s', 0)) > 1000)
            ):
                self.blocked_ips.add(source_ip)
                self.attack_stats['blocked_ips'] = len(self.blocked_ips)
                
                # Use unified sync callback for pfSense blocking
                if self.pfsense_sync_callback:
                    try:
                        success = self.pfsense_sync_callback(source_ip)
                        if success:
                            logger.info(f"Auto-blocked {source_ip} on pfSense via sync callback")
                            alert['mitigation'] = f'Auto-Blocked traffic from {source_ip} (pfSense)'
                        else:
                            logger.error(f"Failed to block {source_ip} on pfSense")
                            alert['mitigation'] = f'FAILED to block {source_ip}'
                    except Exception as e:
                        logger.error(f"Auto-sync block to pfSense failed: {e}")

                alert['mitigation'] = f'Auto-Blocked traffic from {source_ip} (pfSense)'
                logger.warning(f"AUTO-BLOCKED IP: {source_ip}")

            logger.warning(
                f"Attack: Src={source_ip} Dst={dst_ip} "
                f"Bytes/s={float(flow_data.get('flow bytes/s', 0)):.2f} "
                f"Pkt/s={float(flow_data.get('flow packets/s', 0)):.2f} "
                f"prob={float(flow_data.get('probability', 1.0)):.2f} "
                f"total_alerts={len(self.alerts)}"
            )

    def _block_ip(self, ip):
        """Deprecated: Local blocking logic should be integrated elsewhere if needed."""
        pass

    def _unblock_ip(self, ip):
        """Deprecated: Local unblocking logic should be integrated elsewhere if needed."""
        pass

    def _check_normal_status(self):
        with self.data_lock:
            if self.last_attack_time is not None:
                if time.time() - self.last_attack_time > self.attack_grace_period:
                    self.current_status = "Normal"
            elif len(self.alerts) == 0:
                self.current_status = "Normal"


    def get_recent_data(self, minutes=5):
        try:
            with self.data_lock:
                if self.temp_data:
                    self._update_traffic_data()
                cutoff = time.time() - (minutes * 60)
                recent = self.traffic_data[self.traffic_data['timestamp'] > cutoff]
                if 'is_attack' not in recent.columns or recent.empty:
                    return pd.DataFrame(columns=self.traffic_data.columns)
                return recent.copy()
        except Exception as e:
            logger.error(f"Error in get_recent_data: {e}", exc_info=True)
            return pd.DataFrame()

    def get_alerts(self, count=100):
        with self.data_lock:
            alerts_to_copy = self.alerts[-count:] if count else self.alerts
            return [a.copy() for a in alerts_to_copy]

    def get_ip_attack_counts(self):
        with self.data_lock:
            ip_counts = {}
            for alert in self.alerts:
                ip = alert.get('src_ip') or self.extract_ip_from_message(alert.get('message', ''))
                if ip:
                    ip_counts[ip] = ip_counts.get(ip, 0) + alert.get('count', 1)
            return ip_counts

    def extract_ip_from_message(self, message):
        ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        match = re.search(ip_pattern, message)
        return match.group(0) if match else None

    def get_attack_stats(self):
        with self.data_lock:
            stats = self.attack_stats.copy()
            stats['blocked_ips_list'] = list(self.blocked_ips)
            return stats

    def get_top_ips(self, count=5):
        try:
            ip_counts = self.get_ip_attack_counts()
            sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:count]
            return [{'ip': ip, 'count': cnt} for ip, cnt in sorted_ips]
        except Exception as e:
            logger.error(f"Error in get_top_ips: {e}", exc_info=True)
            return []

    def get_feature_importance(self):
        try:
            features = ['Flow Duration', 'Total Fwd Packets', 'Total Backward Packets', 'Flow Bytes/s', 'Flow Packets/s']
            return features, {f: 0 for f in features}
        except Exception as e:
            logger.error(f"Error getting feature importance: {e}", exc_info=True)
            return [], {}

    def shutdown(self):
        self.running = False



def _proto_name(proto) -> str:
    """Chuyển protocol number → tên chuẩn."""
    try:
        num = int(proto)
    except (ValueError, TypeError):
        s = str(proto).upper()
        if s in ('TCP', 'UDP', 'ICMP'):
            return s
        return 'Other'
    return {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(num, 'Other')


def format_timestamp(ts):
    return datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')