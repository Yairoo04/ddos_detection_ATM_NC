import logging
from queue import Queue, Empty
import argparse
import sys
import psutil
import socket

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler('logs/ddos_detector.log')
    ]
)
logger = logging.getLogger('DDoSDetector')

detector_queue = Queue(maxsize=1000)

def detector_updater(queue, detector):
    """Thread xử lý dữ liệu từ queue và cập nhật detector"""
    while detector.running:
        try:
            features, is_attack, priority = queue.get(timeout=0.1)
            if not isinstance(features, dict):
                logger.error(f"Invalid features format: {features}")
                continue
            detector.add_sample(features, is_attack)
            queue.task_done()
        except Empty:
            continue
        except Exception as e:
            logger.error(f"Error in detector_updater: {e}", exc_info=True)

def signal_handler(sig, frame):
    """Xử lý tín hiệu để dừng ứng dụng an toàn"""
    logger.info("Shutting down application...")
    sys.exit(0)

def get_default_interface():
    """Tự động lấy interface mạng chính (không phải loopback)"""
    for name, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                return name
    return "eth0" 

def parse_args():
    """Xử lý tham số dòng lệnh"""
    parser = argparse.ArgumentParser(description='DDoS Detection System')
    parser.add_argument('-i', '--interface', help='Network interface to capture packets', default=get_default_interface())
    parser.add_argument('-w', '--window', type=float, help='Time window size for traffic analysis (seconds)', default=1.0)
    parser.add_argument('-r', '--retention', type=int, help='Data retention time (minutes)', default=10)
    parser.add_argument('-u', '--update', type=int, help='Dashboard update interval (seconds)', default=1)
    parser.add_argument('-m', '--model', help='Path to ML model file', default="backend/models/model_cnn.h5")
    parser.add_argument('-p', '--port', type=int, help='Web server port', default=5000)
    parser.add_argument('-d', '--debug', action='store_true', help='Enable debug mode')
    
    args = parser.parse_args()
    
    if args.debug:
        logger.setLevel(logging.DEBUG)
    
    return args

import time
class SOCLogger:
    def __init__(self, logger):
        self.logger = logger
        self._last_cpu = 0.0
        self._last_mem = 0.0
        self._last_update = 0.0

    def get_system_metrics(self):
        now = time.time()
        if now - self._last_update > 1.0:
            try:
                self._last_cpu = psutil.cpu_percent()
                self._last_mem = psutil.virtual_memory().percent
            except Exception:
                pass
            self._last_update = now
        return self._last_cpu, self._last_mem

    def log_flow(self, flow_data: dict):
        cpu, mem = self.get_system_metrics()
        
        src_ip = flow_data.get("src_ip", "")
        dst_ip = flow_data.get("dst_ip", "")
        src_port = flow_data.get("src_port", 0)
        dst_port = flow_data.get("dst_port", 0)
        
        proto_raw = flow_data.get("protocol", "Other")
        if isinstance(proto_raw, int):
            proto_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
            proto = proto_map.get(proto_raw, str(proto_raw))
        else:
            proto = str(proto_raw)

        pps = flow_data.get("packets_per_second", 0.0)
        pkts = flow_data.get("total_packets_last_10", 0)
        avg_size = flow_data.get("avg_pkt_size", 0.0)
        bps = flow_data.get("flow_bytes_per_second", 0.0)
        
        iat = flow_data.get("inter_arrival_time", 0.0)
        burst = flow_data.get("burst_indicator", False)
        
        cnn = flow_data.get("cnn_prob", 0.0)
        rule_passed = flow_data.get("rule_passed", False)
        is_attack = flow_data.get("is_attack", False)
        
        if is_attack:
            log_str = (
                f"[ALERT] DDoS DETECTED | "
                f"SRC={src_ip}:{src_port} DST={dst_ip}:{dst_port} PROTO={proto} | "
                f"PPS={pps:.1f} PKTS={pkts} AVG_SIZE={avg_size:.0f}B BYTES/s={bps:.0f} | "
                f"IAT={iat:.4f}s BURST={burst} | "
                f"CPU={cpu:.1f}% MEM={mem:.1f}% | "
                f"CNN={cnn:.4f}"
            )
            self.logger.critical(log_str)
        elif rule_passed:
            log_str = (
                f"[RULE] passed -> Suspicious | "
                f"SRC={src_ip}:{src_port} DST={dst_ip}:{dst_port} PROTO={proto} | "
                f"PPS={pps:.1f} PKTS={pkts} AVG_SIZE={avg_size:.0f}B BYTES/s={bps:.0f} | "
                f"IAT={iat:.4f}s BURST={burst} | "
                f"CPU={cpu:.1f}% MEM={mem:.1f}% | "
                f"CNN={cnn:.4f}"
            )
            self.logger.warning(log_str)
        else:
            log_str = (
                f"BENIGN | "
                f"SRC={src_ip}:{src_port} DST={dst_ip}:{dst_port} PROTO={proto} | "
                f"PPS={pps:.1f} PKTS={pkts} AVG_SIZE={avg_size:.0f}B BYTES/s={bps:.0f} | "
                f"IAT={iat:.4f}s BURST={burst} | "
                f"CPU={cpu:.1f}% MEM={mem:.1f}% | "
                f"CNN={cnn:.4f}"
            )
            self.logger.info(log_str)

soc_logger = SOCLogger(logger)
