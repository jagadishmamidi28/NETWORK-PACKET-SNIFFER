# file: packet_sniffer_web.py
from scapy.all import sniff
from flask import Flask, render_template_string

app = Flask(__name__)
packets = []

def packet_callback(packet):
    packets.append(packet.summary())
    if len(packets) > 20:  # keep last 20 packets
        packets.pop(0)

@app.route("/")
def index():
    return render_template_string("""
    <h1>Live Packets</h1>
    <ul>
    {% for p in packets %}
      <li>{{ p }}</li>
    {% endfor %}
    </ul>
    <meta http-equiv="refresh" content="2">
    """, packets=packets)

if __name__ == "__main__":
    import threading
    # Start sniffing in a separate thread
    threading.Thread(target=lambda: sniff(iface="eth0", prn=packet_callback, store=False), daemon=True).start()
    app.run(host="0.0.0.0", port=5000)
