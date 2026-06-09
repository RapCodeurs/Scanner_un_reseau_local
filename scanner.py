import nmap # type: ignore
import json
import os
from datetime import datetime

# -----------------------------
# CONFIGURATION
# -----------------------------

NETWORK = "172.30.123.0/20"
KNOWN_DEVICES_FILE = "known_devices.json"
REPORT_FOLDER = "reports"
REPORT_FILE = os.path.join(REPORT_FOLDER, "report.html")

# -----------------------------
# CHARGER LES APPAREILS CONNUS
# -----------------------------

try:
    with open(KNOWN_DEVICES_FILE, "r") as f:
        known_devices = json.load(f)
except FileNotFoundError:
    known_devices = {}

# -----------------------------
# INITIALISATION NMAP
# -----------------------------

print("[+] Initialisation du scanner...")

scanner = nmap.PortScanner()

print(f"[+] Scan du réseau {NETWORK}")

scanner.scan(
    hosts=NETWORK,
    arguments="-T4 -F"
)

# -----------------------------
# PREPARATION DU RAPPORT
# -----------------------------

os.makedirs(REPORT_FOLDER, exist_ok=True)

html = f"""
    <html>
    <head>
    <title>Home Network Scanner Report</title>
    <style>
    body {{
        font-family: Arial, sans-serif;
        margin: 20px;
    }}

    table {{
        border-collapse: collapse;
        width: 100%;
    }}

    th, td {{
        border: 1px solid black;
        padding: 8px;
    }}

    th {{
        background-color: #eeeeee;
    }}

    .alert {{
        color: red;
        font-weight: bold;
    }}

    .ok {{
        color: green;
    }}
    </style>
    </head>
    <body>

    <h1>Home Network Scanner Report</h1>

    <p>Date : {datetime.now()}</p>

    <table>
    <tr>
    <th>IP</th>
    <th>Statut</th>
    <th>Ports ouverts</th>
    </tr>
"""

# -----------------------------
# ANALYSE DES HOTES
# -----------------------------

for host in scanner.all_hosts():

    open_ports = []

    if "tcp" in scanner[host]:

        for port in scanner[host]["tcp"]:

            if scanner[host]["tcp"][port]["state"] == "open":
                open_ports.append(str(port))

    ports_string = ", ".join(open_ports)

    if host in known_devices:

        status = (
            f"<span class='ok'>Connu ({known_devices[host]})</span>"
        )

    else:

        status = (
            "<span class='alert'>APPAREIL INCONNU</span>"
        )

        print(f"[ALERTE] Appareil inconnu détecté : {host}")

    print(f"IP : {host}")
    print(f"Ports ouverts : {ports_string}")
    print("-" * 40)

    html += f"""
    <tr>
        <td>{host}</td>
        <td>{status}</td>
        <td>{ports_string}</td>
    </tr>
    """

# -----------------------------
# FERMETURE RAPPORT
# -----------------------------

html += """
</table>

</body>
</html>
"""

with open(REPORT_FILE, "w", encoding="utf-8") as f:
    f.write(html)

print()
print("[+] Scan terminé")
print(f"[+] Rapport généré : {REPORT_FILE}")
