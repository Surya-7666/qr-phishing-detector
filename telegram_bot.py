import os
import time
import requests
from app import process_qr_image_bytes

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
BASE_URL = f"https://api.telegram.org/bot{BOT_TOKEN}"


def send_message(chat_id: int, text: str):
    requests.post(f"{BASE_URL}/sendMessage", json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}, timeout=10)


def download_telegram_file(file_id: str) -> bytes:
    info = requests.get(f"{BASE_URL}/getFile", params={"file_id": file_id}, timeout=10).json()
    file_path = info["result"]["file_path"]
    file_url = f"https://api.telegram.org/file/bot{BOT_TOKEN}/{file_path}"
    return requests.get(file_url, timeout=15).content


def run_bot():
    if not BOT_TOKEN:
        print("Set TELEGRAM_BOT_TOKEN first! Example in PowerShell:")
        print('$env:TELEGRAM_BOT_TOKEN="YOUR_BOTFATHER_TOKEN"; python telegram_bot.py')
        return

    print("QR Shield Telegram Bot is running... Send or forward any QR photo!")
    offset = None
    while True:
        try:
            resp = requests.get(f"{BASE_URL}/getUpdates", params={"timeout": 25, "offset": offset}, timeout=30).json()
            for update in resp.get("result", []):
                offset = update["update_id"] + 1
                msg = update.get("message", {})
                chat_id = msg.get("chat", {}).get("id")
                if not chat_id:
                    continue

                if "photo" in msg:
                    largest_photo = msg["photo"][-1]["file_id"]
                    img_bytes = download_telegram_file(largest_photo)
                    res = process_qr_image_bytes(img_bytes)

                    if not res.get("success"):
                        send_message(chat_id, f"❌ {res.get('error')}")
                        continue

                    icon = "🚨" if res["risk_level"] == "DANGEROUS" else "⚠️" if res["risk_level"] == "SUSPICIOUS" else "✅"
                    findings_text = "\n".join(f"• {f}" for f in res["findings"])
                    reply = (
                        f"{icon} *QR SHIELD VERDICT: {res['risk_level']} ({res['risk_score']}/100)*\n"
                        f"*Type:* `{res['payload_type']}`\n"
                        f"*Decoded:* `{res['raw_data']}`\n\n"
                        f"*Findings:*\n{findings_text}"
                    )
                    send_message(chat_id, reply)
                else:
                    send_message(chat_id, "Send or forward any QR code image to inspect it for phishing or UPI fraud.")
        except Exception as e:
            print("Polling error:", e)
            time.sleep(3)


if __name__ == "__main__":
    run_bot()