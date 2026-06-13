try:
    from gevent import monkey
    monkey.patch_all()
except ImportError:
    pass

import sys
import os
import signal
import logging
from threading import Thread
import subprocess

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from flask_cors import CORS
from flask_sock import Sock

from backend.detector import DDoSDetector
from backend.analyzer import TrafficAnalyzer, run_traffic_analyzer
from backend.models.config import Config
from backend.pfsense import PfSenseClient
from backend.routes.api_routes import register_api_routes
from backend.routes.ws_routes import register_ws_routes
from backend.utils import detector_updater, detector_queue

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('DDoSDetector.Main')

config = Config()
pfsense = PfSenseClient(
    host=config.pfsense_host,
    username=config.pfsense_username,
    password=config.pfsense_password,
    wan_if=config.pfsense_wan_interface,
    lan_if=config.pfsense_lan_interface
)
detector = DDoSDetector()
# Link detector to pfsense auto-block
detector.pfsense_sync_callback = pfsense.block_ip

analyzer = TrafficAnalyzer(interface=config.interface, detector=detector)

app = Flask(__name__, 
            static_folder="../dist_web", 
            static_url_path="",
            template_folder="../templates")
CORS(app)
sock = Sock(app)

register_api_routes(app, detector, config, pfsense)
register_ws_routes(app, sock, detector)

def signal_handler(sig, frame):
    logger.info("Shutting down application...")
    detector.shutdown()
    analyzer.shutdown()
    sys.exit(0)

def build_frontend():
    """Build the React frontend using Vite, only if source files changed."""
    import hashlib
    import glob

    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    dist_dir = os.path.join(root_dir, 'dist_web')
    hash_file = os.path.join(root_dir, '.build_hash')

    if not os.path.exists(os.path.join(root_dir, 'package.json')):
        logger.warning("package.json not found, skipping frontend build.")
        return

    # Tính hash của toàn bộ file trong src/ + vite.config.js
    def compute_src_hash():
        hasher = hashlib.md5()
        tracked_patterns = [
            os.path.join(root_dir, 'src', '**', '*'),
            os.path.join(root_dir, 'vite.config.*'),
            os.path.join(root_dir, 'index.html'),
        ]
        files = []
        for pattern in tracked_patterns:
            files.extend(glob.glob(pattern, recursive=True))
        for fpath in sorted(files):
            if os.path.isfile(fpath):
                hasher.update(fpath.encode())
                with open(fpath, 'rb') as f:
                    hasher.update(f.read())
        return hasher.hexdigest()

    current_hash = compute_src_hash()

    # Đọc hash cũ
    old_hash = None
    if os.path.exists(hash_file):
        with open(hash_file, 'r') as f:
            old_hash = f.read().strip()

    # Nếu hash không đổi VÀ dist_web đã tồn tại => Bỏ qua build
    if current_hash == old_hash and os.path.exists(dist_dir):
        logger.info("Frontend source unchanged. Skipping build (using cached dist).")
        return

    logger.info("Frontend source changed or first run. Building...")
    try:
        if not os.path.exists(os.path.join(root_dir, 'node_modules')):
            logger.info("node_modules not found, running npm install...")
            subprocess.run(['npm', 'install'], cwd=root_dir, check=True)

        subprocess.run(['npm', 'run', 'build'], cwd=root_dir, check=True)
        logger.info("Frontend built successfully.")

        # Lưu hash mới sau khi build thành công
        with open(hash_file, 'w') as f:
            f.write(current_hash)

    except subprocess.CalledProcessError as e:
        logger.error(f"Frontend build failed: {e}")
    except Exception as e:
        logger.error(f"Unexpected error during build: {e}")

if __name__ == '__main__':
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    build_frontend()

    Thread(target=run_traffic_analyzer, args=(analyzer,), daemon=True, name="AnalyzerThread").start()
    Thread(target=detector_updater, args=(detector_queue, detector), daemon=True, name="UpdaterThread").start()

    logger.info(f"Starting legacy API server on {config.host}:{config.port}")
    app.run(
        debug=config.debug,
        host=config.host,
        port=config.port,
        threaded=True,
        use_reloader=False 
    )