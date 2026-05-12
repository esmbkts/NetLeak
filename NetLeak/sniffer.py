from scapy.all import sniff, IP, TCP, UDP, Raw
import joblib
import pandas as pd
from colorama import Fore, Style, init

# Renklendirmeyi başlat
init(autoreset=True)

print(Fore.CYAN + "--- NetLeak AI Security System Başlatılıyor ---")

# 1. Modeli ve Vektörleyiciyi Yükle
try:
    print(Fore.YELLOW + "[*] Model dosyaları yükleniyor...")
    model = joblib.load('netleak_model.pkl')
    vectorizer = joblib.load('netleak_vectorizer.pkl')
    print(Fore.GREEN + "[+] Model başarıyla yüklendi!")
except FileNotFoundError:
    print(Fore.RED + "[!] HATA: .pkl dosyaları bulunamadı! Lütfen aynı klasörde olduklarından emin olun.")
    exit()

# 2. Paket Analiz Fonksiyonu
def process_packet(packet):
    # Sadece içinde veri (Payload) olan paketlerle ilgileniyoruz
    if packet.haslayer(Raw):
        try:
            # Paketin içindeki byte verisini string'e çevirmeyi dene
            payload_bytes = packet[Raw].load
            payload_text = payload_bytes.decode('utf-8', errors='ignore')

            # Eğer veri çok kısaysa veya boşsa atla (Gürültüyü azaltır)
            if len(payload_text.strip()) < 5:
                return

            # --- AI ANALİZİ ---
            # 1. Vektörle
            vec_input = vectorizer.transform([payload_text])
            # 2. Tahmin Et
            prediction = model.predict(vec_input)[0]

            # --- SONUÇ EKRANI ---
            src_ip = packet[IP].src if packet.haslayer(IP) else "?"
            
            if prediction == 1:
                # SIZINTI (KIRMIZI ALARM)
                print(Fore.RED + f"\n[!!!] SIZINTI TESPİT EDİLDİ [!!!]")
                print(Fore.RED + f"Kaynak: {src_ip}")
                print(Fore.RED + f"İçerik: {payload_text[:100]}...") # İlk 100 karakteri göster
                print(Style.RESET_ALL + "-"*50)
            else:
                # GÜVENLİ (YEŞİL - İstersen bunu kapatabilirsin, ekran çok akmasın diye)
                # print(Fore.GREEN + f"[OK] Güvenli Paket: {payload_text[:30]}...")
                pass # Güvenli paketleri ekrana basmıyorum, sadece sızıntıları görelim.

        except Exception as e:
            pass # Okunamayan paketleri geç

# 3. Dinlemeyi Başlat
print(Fore.CYAN + "[*] Ağ trafiği dinleniyor... (Durdurmak için Ctrl+C)")
# 'iface' parametresini boş bırakırsan varsayılan kartı dinler. 
# Windows'ta bazen Scapy arayüzü bulamazsa manuel belirtmek gerekebilir.

# Sadece 80. portu (HTTP) dinle. 
# Böylece arkadaki Spotify/Google (HTTPS-443) trafiği ekrana düşmez, sadece bizim test scripti düşer.
sniff(filter="tcp port 80", prn=process_packet, store=0)