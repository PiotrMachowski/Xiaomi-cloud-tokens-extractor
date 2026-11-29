"""Enable local LAN control on a Xiaomi device through the Xiaomi Cloud API.

Some devices (for example gateways and hubs) ship with LAN control switched off, so local
integrations such as Home Assistant cannot reach them. This sends the device the
`set_ps cfg_lan_ctrl 1` command through the cloud, using the same login as token_extractor.

    python enable_lan.py --did 123456789 --country de

Find the device ID (did) and server region in the output of token_extractor.py.
"""

import argparse
import json
import sys

parser = argparse.ArgumentParser(description="Enable LAN control on a Xiaomi device via the cloud.")
parser.add_argument("--did", required=True, help="device ID, as printed by token_extractor.py")
parser.add_argument("--country", default="de", help="Xiaomi Cloud server region (default: de)")
parser.add_argument("--disable", action="store_true", help="switch LAN control off instead")
cli = parser.parse_args()

# token_extractor parses sys.argv when imported; give it none of ours.
sys.argv = sys.argv[:1]
sys.path.insert(0, ".")
import token_extractor  # noqa: E402

if cli.country not in token_extractor.SERVERS:
    parser.error(f"--country must be one of {', '.join(token_extractor.SERVERS)}")

# token_extractor reads its settings from a module-level `args`.
token_extractor.args = argparse.Namespace(
    username=None,
    password=None,
    interactive=True,
    non_interactive=False,
    mode="P",
    host=None,
    log_level="CRITICAL",
)

from token_extractor import PasswordXiaomiCloudConnector  # noqa: E402

cloud = PasswordXiaomiCloudConnector()
if not cloud.login():
    sys.exit("Login failed.")

url = cloud.get_api_url(cli.country) + "/home/rpc/" + cli.did
value = "0" if cli.disable else "1"
params = {"data": json.dumps({"method": "set_ps", "params": ["cfg_lan_ctrl", value], "id": 1})}
print(cloud.execute_api_call_encrypted(url, params))
