import logging
import asyncio
import hashlib
import requests
from aiogram import Bot, Dispatcher, F
from aiogram.types import Message

# Log ayarları
logging.basicConfig(level=logging.INFO)

# --- YAPILANDIRMA ---
BOT_TOKEN = "8671319630:AAEbwoud-yKWf-iHKgdNyu8pSHVE82Otj3s"
VT_API_KEY = "6d4b20989a260dd689769514b268d68c82a15c34e2b9edff603caee0025b6393"

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()

# Dosyanın SHA256 özetini (hash) hesaplayan fonksiyon
# VirusTotal'e dosyayı doğrudan yüklemek yerine önce bu hash'i sorgularız, böylece limitleri harcamayız.
def get_file_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

# VirusTotal API v3 üzerinden sorgulama yapan fonksiyon
def check_virustotal(file_path):
    file_hash = get_file_sha256(file_path)
    headers = {"x-apikey": VT_API_KEY}
    
    # Adım 1: Önce dosyanın hash'ini sorgula (Daha önce taranmış mı?)
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    response = requests.get(url, headers=headers)
    
    if response.status_code == 200:
        # Dosya daha önce taranmış, raporu dön
        return parse_vt_report(response.json())
        
    elif response.status_code == 404:
        # Dosya ilk defa görülüyor, karşıya yükleyip taratmamız gerek
        upload_url = "https://www.virustotal.com/api/v3/files"
        with open(file_path, "rb") as f:
            files = {"file": (file_path, f)}
            upload_resp = requests.post(upload_url, headers=headers, files=files)
            
        if upload_resp.status_code == 200:
            return "📥 Dosya Analiz Ediliyor.. bu dosyayı tekrar atarak sonucu görebilirsiniz."
        else:
            return "❌ Dosya yüklenirken bir API hatası oluştu."
    else:
        return f"❌ VirusTotal API Hatası: {response.status_code}"

# Gelen JSON verisini anlaşılır bir metne döken yardımcı fonksiyon
def parse_vt_report(json_data):
    try:
        stats = json_data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        
        # Sonuç mesajını biçimlendir
        text = "🔍 **VirusTotal Analiz Sonuçları:**\n\n"
        text += f"🔴 Zararlı (Malicious): {malicious}\n"
        text += f"🟡 Şüpheli (Suspicious): {suspicious}\n"
        text += f"🟢 Güvenli (Harmless): {harmless}\n"
        text += f"⚪ Tespit Edilemeyen: {undetected}\n\n"
        
        if malicious > 0:
            text += "⚠️ **UYARI:** Bu dosya anti-virüs şirketleri tarafından **zararlı/RAT** olarak etiketlenmiş! Dikkatli olun."
        else:
            text += "✅ **TEMİZ:** Mevcut taramalara göre dosya güvenli görünüyor."
            
        return text
    except KeyError:
        return "❌ Rapor verileri işlenirken bir hata oluştu."

# /start komutu
@dp.message(F.text == "/start")
async def start_cmd(message: Message):
    await message.answer("👋 Merhaba! Botumuza Hoşgeldin.. \n\nKontrol etmemi istediğin herhangi bir uygulamayı (.exe, .apk vb.) veya dosyayı bana gönderebilirsin!")

# Herhangi bir belge/dosya geldiğinde tetiklenen handler
@dp.message(F.document)
async def handle_document(message: Message):
    status_msg = await message.answer("📥 Dosya indiriliyor, lütfen bekleyin...")
    
    # Telegram sunucularından dosyayı çekelim
    file_id = message.document.file_id
    file_name = message.document.file_name
    file = await bot.get_file(file_id)
    
    # Geçici olarak kaydet
    local_path = f"downloads/{file_name}"
    import os
    os.makedirs("downloads", exist_ok=True)
    
    await bot.download_file(file.file_path, local_path)
    await status_msg.edit_text("⚡ VirusTotal üzerinde analiz ediliyor...")
    
    # Virustotal kontrolünü (senkron olduğu için) executor ile çalıştırıyoruz ki bot donmasın
    loop = asyncio.get_event_loop()
    result_text = await loop.run_in_executor(None, check_virustotal, local_path)
    
    # Geçici dosyayı temizle
    if os.path.exists(local_path):
        os.remove(local_path)
        
    await status_msg.edit_text(result_text, parse_mode="Markdown")

async def main():
    await dp.start_polling(bot)

if __name__ == "__main__":
    asyncio.run(main())
  
