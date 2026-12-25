import json, time, getpass, platform, winreg, requests
from datetime import datetime, timezone
from pycognito import Cognito

with open("amplify_outputs.json") as f:
    cfg = json.load(f)

user = Cognito(cfg["auth"]["user_pool_id"], cfg["auth"]["user_pool_client_id"],
               username=input("Email: "))
user.authenticate(password=getpass.getpass())

ROOT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
QUERY = """mutation($input: CreateCameraEventInput!) {
  createCameraEvent(input: $input) { id appName device usedAt owner createdAt updatedAt }
}"""

def active(path=ROOT):
    found = set()
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
        try:
            if winreg.QueryValueEx(key, "LastUsedTimeStop")[0] == 0:
                found.add(path.split("\\")[-1].split("#")[-1])
        except FileNotFoundError:
            pass
        for i in range(winreg.QueryInfoKey(key)[0]):
            found |= active(path + "\\" + winreg.EnumKey(key, i))
    return found

print("Watching the camera. Press Ctrl + C to stop.")
previous = set()
while True:
    current = active()
    for app in current - previous:
        print("Camera in use by:", app)
        user.check_token()
        event = {"appName": app, "device": platform.node(),
                 "usedAt": datetime.now(timezone.utc).isoformat()}
        r = requests.post(cfg["data"]["url"], timeout=10,
                          headers={"Authorization": user.id_token},
                          json={"query": QUERY, "variables": {"input": event}})
        print(r.json())
    previous = current
    time.sleep(3)