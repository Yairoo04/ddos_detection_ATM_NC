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
from backend.routes.api_routes import register_api_routes
from backend.routes.ws_routes import register_ws_routes
from backend.utils import detector_updater, detector_queue

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('DDoSDetector.Main')

config = Config()
detector = DDoSDetector()
analyzer = TrafficAnalyzer(interface=config.interface, detector=detector)

app = Flask(__name__, 
            static_folder="../dist_web", 
            static_url_path="",
            template_folder="../templates")
CORS(app)
sock = Sock(app)

register_api_routes(app, detector, config)
register_ws_routes(app, sock, detector)

def signal_handler(sig, frame):
    logger.info("Shutting down application...")
    detector.shutdown()
    analyzer.shutdown()
    sys.exit(0)

def build_frontend():
    """Build the React frontend using Vite"""
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    if not os.path.exists(os.path.join(root_dir, 'package.json')):
        logger.warning("package.json not found, skipping frontend build.")
        return

    logger.info("Building frontend (npm run build)...")
    try:
        if not os.path.exists(os.path.join(root_dir, 'node_modules')):
            logger.info("node_modules not found, running npm install...")
            subprocess.run(['npm', 'install'], cwd=root_dir, check=True)

        subprocess.run(['npm', 'run', 'build'], cwd=root_dir, check=True)
        logger.info("Frontend built successfully.")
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