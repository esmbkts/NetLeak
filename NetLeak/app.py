# --- BU KODU KOPYALA ---
import eventlet
eventlet.monkey_patch() # BU SATIR ÇOK ÖNEMLİ (Arka planı senkronize eder)

from flask import Flask, render_template_string
from flask_socketio import SocketIO
from scapy.all import sniff, IP, Raw
import joblib
import datetime
import logging

# Logları temizle
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__)
# async_mode='eventlet' diyerek asenkron çalışmayı zorluyoruz
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# Modeli Yükle
try:
    model = joblib.load('netleak_model.pkl')
    vectorizer = joblib.load('netleak_vectorizer.pkl')
    print("✅ Model ve Vektörleyici Yüklendi.")
except:
    print("❌ HATA: Model dosyaları bulunamadı!")

# --- HTML ŞABLONU ---
HTML_TEMPLATE = """
{% raw %}
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>NetLeak AI Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/vue@2.6.14/dist/vue.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.0.1/socket.io.js"></script>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        .list-enter-active, .list-leave-active { transition: all 0.5s; }
        .list-enter, .list-leave-to { opacity: 0; transform: translateX(-20px); }
        /* Scrollbar düzeni */
        ::-webkit-scrollbar { width: 8px; }
        ::-webkit-scrollbar-track { background: #2d3748; }
        ::-webkit-scrollbar-thumb { background: #4a5568; border-radius: 4px; }
        ::-webkit-scrollbar-thumb:hover { background: #718096; }
    </style>
</head>
<body class="bg-gray-900 text-white font-mono h-screen overflow-hidden">

<div id="app" class="container mx-auto p-5 h-full flex flex-col">
    <header class="mb-6 border-b border-gray-700 pb-4 flex justify-between items-center">
        <div>
            <h1 class="text-3xl font-bold text-blue-400">NetLeak <span class="text-sm text-gray-400">AI Powered DLP System</span></h1>
            <p class="text-gray-500 text-sm mt-1">Real-time Network Traffic Analysis</p>
        </div>
        <div class="text-right">
            <span class="inline-block px-3 py-1 rounded bg-green-900 text-green-300 text-xs font-bold animate-pulse">SYSTEM ACTIVE</span>
            <div class="text-xs text-gray-500 mt-1">Listening on Port 80</div>
        </div>
    </header>

    <div class="grid grid-cols-3 gap-4 mb-6">
        <div class="bg-gray-800 p-4 rounded border-l-4 border-blue-500 shadow-lg">
            <h3 class="text-gray-400 text-xs uppercase tracking-wider">Total Packets Scanned</h3>
            <p class="text-3xl font-bold mt-1">[[ totalPackets ]]</p>
        </div>
        <div class="bg-gray-800 p-4 rounded border-l-4 border-red-500 shadow-lg">
            <h3 class="text-gray-400 text-xs uppercase tracking-wider">Threats Detected</h3>
            <p class="text-3xl font-bold text-red-400 mt-1">[[ leaks.length ]]</p>
        </div>
        <div class="bg-gray-800 p-4 rounded border-l-4 border-yellow-500 shadow-lg">
            <h3 class="text-gray-400 text-xs uppercase tracking-wider">Last Activity</h3>
            <p class="text-lg mt-2 text-yellow-100">[[ lastTime ]]</p>
        </div>
    </div>

    <div class="bg-gray-800 rounded shadow-lg flex-grow flex flex-col overflow-hidden border border-gray-700">
        <div class="bg-gray-750 px-4 py-3 border-b border-gray-600 flex justify-between items-center bg-gray-700">
            <h2 class="font-bold text-red-400 flex items-center">
                <span class="text-xl mr-2">⚠️</span> Detected Leaks (Live Feed)
            </h2>
            <button @click="leaks = []" class="text-xs bg-gray-600 hover:bg-gray-500 px-3 py-1 rounded transition">Clear Logs</button>
        </div>
        
        <div class="overflow-auto flex-grow">
            <table class="w-full text-left text-sm">
                <thead class="bg-gray-900 text-gray-400 sticky top-0 shadow">
                    <tr>
                        <th class="p-3 w-32">Time</th>
                        <th class="p-3 w-40">Source IP</th>
                        <th class="p-3">Payload Preview</th>
                        <th class="p-3 w-24">Risk</th>
                    </tr>
                </thead>
                <tbody name="list" is="transition-group">
                    <tr v-for="(leak, index) in leaks" :key="index" class="border-b border-gray-700 hover:bg-gray-750 transition duration-200">
                        <td class="p-3 text-gray-400 font-mono">[[ leak.time ]]</td>
                        <td class="p-3 text-yellow-300 font-mono">[[ leak.src ]]</td>
                        <td class="p-3 font-mono text-red-300 break-all text-xs">[[ leak.payload ]]</td>
                        <td class="p-3"><span class="bg-red-900 text-red-200 text-xs px-2 py-1 rounded font-bold border border-red-700">CRITICAL</span></td>
                    </tr>
                </tbody>
            </table>
            
            <div v-if="leaks.length === 0" class="h-full flex flex-col items-center justify-center text-gray-600 space-y-2">
                <svg class="w-12 h-12 opacity-20" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
                <p>Scanning network... No threats detected yet.</p>
            </div>
        </div>
    </div>
</div>

<script>
    // Transports ayarını ekledik, daha hızlı bağlanır
    var socket = io({transports: ['websocket', 'polling']});
    
    new Vue({
        el: '#app',
        delimiters: ['[[', ']]'],
        data: {
            totalPackets: 0,
            leaks: [],
            lastTime: '-'
        },
        created() {
            console.log("Vue App Started, connecting socket...");
            
            socket.on('connect', () => {
                console.log("Socket Connected!");
            });

            socket.on('new_leak', (data) => {
                console.log("New Leak Received:", data);
                this.leaks.unshift(data);
                this.lastTime = data.time;
            });

            socket.on('packet_count', (data) => {
                this.totalPackets = data.count;
            });
        }
    });
</script>
</body>
</html>
{% endraw %}
"""

# --- BACKEND İŞLERİ ---
packet_counter = 0

def process_packet(packet):
    global packet_counter
    packet_counter += 1
    
    # Websocket'i yormamak için her 5 pakette bir güncelle
    if packet_counter % 5 == 0:
        socketio.emit('packet_count', {'count': packet_counter})
        eventlet.sleep(0) # Diğer işlemlere nefes aldır

    if packet.haslayer(Raw):
        try:
            payload = packet[Raw].load.decode('utf-8', errors='ignore')
            if len(payload.strip()) < 5: return

            # AI Tahmini
            vec = vectorizer.transform([payload])
            pred = model.predict(vec)[0]

            if pred == 1:
                src_ip = packet[IP].src if packet.haslayer(IP) else "?"
                now = datetime.datetime.now().strftime("%H:%M:%S")
                
                print(f"[!] SIZINTI ARAYÜZE GÖNDERİLİYOR: {payload[:20]}...") 
                
                socketio.emit('new_leak', {
                    'time': now,
                    'src': src_ip,
                    'payload': payload[:120] # Ekrana sığması için kırptık
                })
                eventlet.sleep(0)

        except Exception:
            pass

def start_sniffer():
    print("🚀 Sniffer Background Task Başlatıldı...")
    # Scapy'nin kendi loop'unu kullanıyoruz, socketio context içinde çalışacak
    sniff(filter="tcp port 80", prn=process_packet, store=0)

# --- ROUTE ---
@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

# --- BAŞLATMA ---
if __name__ == '__main__':
    # Threading yerine SocketIO'nun kendi background task yöneticisini kullanıyoruz
    socketio.start_background_task(start_sniffer)
    
    print("🌐 Web Sunucusu Başlatılıyor: http://127.0.0.1:5000")
    socketio.run(app, debug=False, port=5000)