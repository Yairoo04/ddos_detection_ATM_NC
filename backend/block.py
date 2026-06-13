import paramiko
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))


def block_ip_pfsense(host, username, password, interface, ip_to_block):
    try:
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        ssh_client.connect(hostname=host, username=username, password=password)

        command = f"pfctl -t DDoS_Blocked_IPs -T add {ip_to_block} && pfctl -k {ip_to_block}"

        stdin, stdout, stderr = ssh_client.exec_command(command)

        output = stdout.read().decode()
        error = stderr.read().decode()

        if output:
            print("Result:", output)
        if error:
            print("Error:", error)

        ssh_client.close()
        print(f"Blocked IP {ip_to_block} on interface {interface} successfully.")

    except Exception as e:
        print(f"Error when execute: {str(e)}")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        sys.exit(1)

    from backend.models.config import Config
    config = Config()
    
    ip_to_block = sys.argv[1] 
    block_ip_pfsense(
        config.pfsense_host,
        config.pfsense_username,
        config.pfsense_password,
        config.pfsense_wan_interface,
        ip_to_block
    )

