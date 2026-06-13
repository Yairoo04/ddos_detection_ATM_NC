import requests
import re
import json
import logging
import time
import paramiko
from urllib.parse import urljoin

logger = logging.getLogger('PfSenseClient')

class PfSenseClient:
    def __init__(self, host, username, password, wan_if='wan', lan_if='lan'):
        self.host_ip = host.replace('https://', '').replace('http://', '').split('/')[0]
        self.base_url = f"https://{self.host_ip}"
        self.username = username
        self.password = password
        self.wan_if = wan_if
        self.lan_if = lan_if
        self.session = requests.Session()
        self.session.verify = False 
        self.logged_in = False
        
        # Disable warnings
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def login(self):
        try:
            response = self.session.get(f"{self.base_url}/index.php", timeout=5)
            match = re.search(r'var CSRF_MAGIC = "(.*?)";', response.text)
            if not match:
                match = re.search(r'name=\'__csrf_magic\' value="(.*?)"', response.text)
            csrf_token = match.group(1) if match else None
            
            login_data = {
                '__csrf_magic': csrf_token,
                'loginusr': self.username,
                'loginpwd': self.password,
                'login': 'Login'
            }
            response = self.session.post(f"{self.base_url}/index.php", data=login_data, timeout=5)
            if "Dashboard" in response.text or "Logout" in response.text:
                self.logged_in = True
                return True
        except Exception as e:
            logger.error(f"Login error: {e}")
        return False

    def block_ip(self, ip):
        retries = 3
        for i in range(retries):
            try:
                ssh = paramiko.SSHClient()
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                ssh.connect(
                    self.host_ip, 
                    username=self.username, 
                    password=self.password, 
                    timeout=15, 
                    banner_timeout=30
                )
                
                command = f"pfctl -t DDoS_Blocked_IPs -T add {ip} && pfctl -k {ip}"
                stdin, stdout, stderr = ssh.exec_command(command)
                error = stderr.read().decode()
                if error:
                    logger.warning(f"SSH Command warning/error: {error.strip()}")
                
                ssh.close()
                logger.info(f"Successfully pushed block for {ip} to pfSense table 'DDoS_Blocked_IPs'")
                return True
            except Exception as e:
                logger.warning(f"SSH attempt {i+1} failed for {ip}: {e}")
                if i == retries - 1:
                    logger.error(f"Final SSH effort failed for {ip}: {e}")
                time.sleep(2)
        return False

    def get_system_stats(self):
        if not self.logged_in and not self.login(): return None
        try:
            response = self.session.get(f"{self.base_url}/getstats.php", timeout=5)
            stats = response.text.split('|')
            if len(stats) >= 4:
                return {
                    'uptime': stats[0],
                    'load_avg': stats[1],
                    'cpu_usage': stats[2],
                    'mem_usage': stats[3],
                }
        except: pass
        return None

    def get_interface_stats(self, interface='wan'):
        if not self.logged_in and not self.login(): return None
        try:
            response = self.session.get(f"{self.base_url}/ifstats.php?if={interface}", timeout=5)
            data = response.text.split('|')
            if len(data) >= 3:
                return {'interface': interface, 'in': int(data[1]), 'out': int(data[2]), 'timestamp': float(data[0])}
        except: pass
        return None

    def get_firewall_logs(self, count=10):
        if not self.logged_in and not self.login(): return []
        try:
            response = self.session.get(f"{self.base_url}/status_logs_filter.php", timeout=5)
            ips = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', response.text)
            blocks = []
            for i in range(0, len(ips)-1, 2):
                blocks.append({'src': ips[i], 'dst': ips[i+1], 'action': 'block'})
                if len(blocks) >= count: break
            return blocks
        except: pass
        return []

    def get_all_data(self):
        return {
            'system': self.get_system_stats(),
            'wan': self.get_interface_stats(self.wan_if),
            'lan': self.get_interface_stats(self.lan_if),
            'recent_blocks': self.get_firewall_logs(10)
        }
