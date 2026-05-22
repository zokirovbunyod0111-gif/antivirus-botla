import os
import time
import requests
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

API_TOKEN = '8944690228:AAEweDN7IU2NbAkgZD16aSU1GXtWbu2X1aA'
VIRUSTOTAL_KEY = '9816d4bd0effaf4a95d8066b604af40031d9728ba37efc4f33215c667f8d45e3'
BASE_URL = f"https://api.telegram.org/bot{API_TOKEN}"

# Kengaytirilgan so'kinishlar bazasi
BAD_WORDS = [
    'suka', 'gandon', 'jalab', 'qotoq', 'qotog', 'qo`tak', 'qotak', 'am', 'skay', 'sikay', 'sikey', 'siki', 'xuy', 'blat', 'blyat', 
    'blya', 'gandor', 'kot', 'kotlar', 'dalbayob', 'dalbayop', 'dolbayob', 'onangni', 'onangizni', 'otangni', 'opangni', 'singlingni', 
    'hezi', 'xezalak', 'shlyuxa', 'shlyuha', 'amni', 'gandoni', 'skaman', 'sikaman', 'sokaman', 'so`kaman', 'chort', 'lox', 'gandonlar',
    'сука', 'гандон', 'жалаб', 'коток', 'котог', 'кутак', 'ам', 'сикай', 'сикей', 'сики', 'хуй', 'блат', 'блят', 'бля', 
    'далбаёб', 'далбаёп', 'долбаёб', 'онангни', 'онангизни', 'отангни', 'опангни', 'синглингни', 'хези', 'хезалак', 'шлюха',
    '18+', 'porno', 'seks', 'sex', 'порно', 'секс', 'sikish', 'сикиш', 'amlar', 'axloqsiz', 'intim', 'orgazm', 'gey'
]

class SafeServer(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(b"Bot is running actively!")

def run_web_server():
    port = int(os.environ.get("PORT", 10000))
    server = HTTPServer(("0.0.0.0", port), SafeServer)
    server.serve_forever()

def get_updates(offset=None):
    try:
        url = f"{BASE_URL}/getUpdates?timeout=60"
        if offset: url += f"&offset={offset}"
        response = requests.get(url, timeout=65)
        if response.status_code == 200:
            try: return response.json()
            except ValueError: return None
    except: pass
    return None

def delete_message(chat_id, message_id):
    try: requests.post(f"{BASE_URL}/deleteMessage", json={"chat_id": chat_id, "message_id": message_id}, timeout=5)
    except: pass

def send_message(chat_id, text, reply_to_message_id=None):
    try:
        payload = {"chat_id": chat_id, "text": text, "parse_mode": "Markdown", "disable_web_page_preview": True}
        if reply_to_message_id: payload["reply_to_message_id"] = reply_to_message_id
        requests.post(f"{BASE_URL}/sendMessage", json=payload, timeout=10)
    except: pass

def is_admin_or_owner(chat_id, user_id):
    if chat_id > 0: return True
    try:
        res = requests.post(f"{BASE_URL}/getChatMember", json={"chat_id": chat_id, "user_id": user_id}, timeout=5).json()
        if res.get('ok'): return res['result']['status'] in ['administrator', 'creator']
    except: pass
    return False

def check_text_for_bad_words(text):
    if not text: return False
    text_cleaned = "".join(text.split()).lower().replace("`", "").replace("'", "").replace("’", "").replace("ʻ", "")
    for word in BAD_WORDS:
        if word in text_cleaned or word in text.lower(): return True
    return False

def process_link_analysis(chat_id, message_id, url_to_check, user_id, is_group):
    try:
        res = requests.post("https://www.virustotal.com/api/v3/urls", data={"url": url_to_check}, headers={"accept": "application/json", "x-apikey": VIRUSTOTAL_KEY, "content-type": "application/x-www-form-urlencoded"}, timeout=15)
        if res.status_code == 200:
            analysis_id = res.json()['data']['id']
            time.sleep(4)
            result_res = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers={"x-apikey": VIRUSTOTAL_KEY}, timeout=15)
            if result_res.status_code == 200:
                malicious = result_res.json()['data']['attributes']['stats']['malicious']
                if is_group and malicious > 0:
                    delete_message(chat_id, message_id)
                    send_message(chat_id, f"⚠️ [Foydalanuvchi](tg://user?id={user_id}) yuborgan havola ichida **Zararli viruslar** aniqlandi va xabar o'chirildi! ❌")
                elif not is_group:
                    report = f"🌐 **Havola Skriningi Yakunlandi**\n━━━━━━━━━━━━━━━━━━━━\n🔗 **URL:** {url_to_check}\n\n🔴 Zararli: *{malicious}*\n━━━━━━━━━━━━━━━━━━━━\n"
                    report += "❌ **DIQQAT:** Havola xavfli!" if malicious > 0 else "✅ Tizim xavf aniqlamadi."
                    send_message(chat_id, report, message_id)
    except: pass

def process_file_analysis(chat_id, message_id, file_id, file_name, user_id, is_group):
    try:
        file_info = requests.get(f"{BASE_URL}/getFile?file_id={file_id}", timeout=10).json()
        if not file_info.get('ok'): return
        file_path = file_info['result']['file_path']
        file_response = requests.get(f"https://api.telegram.org/file/bot{API_TOKEN}/{file_path}", timeout=30)
        res = requests.post("https://www.virustotal.com/api/v3/files", headers={"accept": "application/json", "x-apikey": VIRUSTOTAL_KEY}, files={"file": (file_name, file_response.content)}, timeout=30)
        if res.status_code == 200:
            analysis_id = res.json()['data']['id']
            for _ in range(15):
                time.sleep(5)
                result_res = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers={"x-apikey": VIRUSTOTAL_KEY}, timeout=15)
                if result_res.status_code == 200:
                    data = result_res.json()['data']['attributes']
                    if data['status'] == "completed":
                        malicious = data['stats']['malicious']
                        if is_group and malicious > 0:
                            delete_message(chat_id, message_id)
                            send_message(chat_id, f"🚨 **DIQQAT!** [Foydalanuvchi](tg://user?id={user_id}) guruhga zararli dastur (`{file_name}`) yubordi! Fayl avtomatik o'chirildi! 🛡️")
                        elif not is_group:
                            report = f"📦 **Fayl Tahlili Yakunlandi**\n━━━━━━━━━━━━━━━━━━━━\n🗂️ **Nomi:** `{file_name}`\n\n🔴 Zararli: *{malicious}*\n━━━━━━━━━━━━━━━━━━━━\n"
                            report += "🚨 **XAVFLI!** Uni o'rnatmang!" if malicious > 0 else "🛡️ **TOZA.** Fayl xavfsiz."
                            send_message(chat_id, report, message_id)
                        return
    except: pass

def main_bot():
    last_update_id = None
    while True:
        try:
            updates = get_updates(last_update_id)
            if updates and "result" in updates:
                for update in updates["result"]:
                    last_update_id = update["update_id"] + 1
                    if "message" in update:
                        message = update["message"]
                        chat_id, message_id = message["chat"]["id"], message["message_id"]
                        user_id = message["from"]["id"]
                        is_group = chat_id < 0
                        
                        # 1. So'kinish va 18+ matnlarni o'chirish (Hamma uchun)
                        if "text" in message and check_text_for_bad_words(message["text"]):
                            delete_message(chat_id, message_id)
                            send_message(chat_id, f"🤬 [Foydalanuvchi](tg://user?id={user_id}) guruhda so'kingani yoki taqiqlangan so'z ishlatgani uchun xabari o'chirildi!")
                            continue
                        
                        # 2. Reklama linklari va Fayllarni boshqarish
                        user_is_admin = is_admin_or_owner(chat_id, user_id)
                        if "text" in message:
                            text = message["text"]
                            if not user_is_admin and ('http://' in text or 'https://' in text or 't.me/' in text or '.uz' in text or '.com' in text):
                                delete_message(chat_id, message_id)
                                send_message(chat_id, f"🚫 [Foydalanuvchi](tg://user?id={user_id}), guruhga havola (link) tashlash taqiqlangan!")
                                links = [word for word in text.split() if word.startswith(('http://', 'https://'))]
                                if links: threading.Thread(target=process_link_analysis, args=(chat_id, message_id, links[0], user_id, is_group)).start()
                                continue
                            
                            # Lichkadagi start buyrug'i
                            if text in ['/start', '/help'] and not is_group:
                                start_text = (
                                    "🛡️ **Antivirus Bot** — qurilmangizni viruslar va zararli fayllardan himoya qiluvchi aqlli bot.\n\n"
                                    "Fayllarni tezkor tekshiradi, xavfli dasturlarni aniqlaydi va xavfsizlik bo‘yicha tavsiyalar beradi.\n\n"
                                    "📂 **Fayl skanerlash**\n"
                                    "⚡ **Tezkor tekshiruv**\n"
                                    "🔒 **Kuchli himoya**\n"
                                    "🤖 **24/7 avtomatik nazorat**\n\n"
                                    "Qurilmangiz xavfsizligi — bizning ustuvor vazifamiz!"
                                )
                                send_message(chat_id, start_text, message_id)
                            elif not is_group and text.startswith(('http://', 'https://')):
                                send_message(chat_id, "🔍 Havola tahlil qilinmoqda...", message_id)
                                threading.Thread(target=process_link_analysis, args=(chat_id, message_id, text, user_id, is_group)).start()
                        
                        if "document" in message:
                            doc = message["document"]
                            file_name = doc.get("file_name", "fayl").lower()
                            if is_group and not user_is_admin:
                                delete_message(chat_id, message_id)
                                send_message(chat_id, f"🚷 [Foydalanuvchi](tg://user?id={user_id}), guruhga fayl yuborish taqiqlangan!")
                                threading.Thread(target=process_file_analysis, args=(chat_id, message_id, doc["file_id"], file_name, user_id, is_group)).start()
                            elif not is_group:
                                if doc.get("file_size", 0) > 33554432:
                                    send_message(chat_id, "⚠️ Maksimal hajm: **32 MB**.", message_id)
                                    continue
                                send_message(chat_id, f"📥 **{file_name}** qabul qilindi. Skanerlanmoqda...", message_id)
                                threading.Thread(target=process_file_analysis, args=(chat_id, message_id, doc["file_id"], file_name, user_id, is_group)).start()
                                
            time.sleep(0.5)
        except: time.sleep(5)

if __name__ == '__main__':
    threading.Thread(target=run_web_server, daemon=True).start()
    main_bot()