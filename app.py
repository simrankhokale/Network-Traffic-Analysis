import streamlit as st
import pandas as pd
import plotly.express as px

st.set_page_config(page_title="Network Traffic Analyzer", page_icon="🌐", layout="wide")
st.title("🌐 Network Traffic Analyzer")
st.caption("Explore authorised PCAP/PCAPNG captures and summarize packet metadata.")
st.info("Use only captures you own or are authorised to inspect. This is a learning tool, not a production intrusion-detection system.")

uploaded = st.file_uploader("Upload a .pcap or .pcapng file", type=["pcap", "pcapng"])
if uploaded is None:
    st.markdown("""
    ### Getting started
    1. Capture traffic with Wireshark on a network/device you are allowed to monitor.
    2. Save the capture as `.pcap` or `.pcapng`.
    3. Upload it above to inspect protocol counts, packet sizes, and IP conversations.
    """)
    st.stop()

try:
    from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP
except ImportError:
    st.error("Scapy is missing. Run: python -m pip install -r requirements.txt")
    st.stop()

try:
    packets = rdpcap(uploaded)
except Exception as exc:
    st.error(f"Could not read capture: {exc}")
    st.stop()

rows = []
for number, packet in enumerate(packets, 1):
    src = dst = "N/A"
    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src, dst = packet[IPv6].src, packet[IPv6].dst

    sport = dport = None
    if TCP in packet:
        protocol, sport, dport = "TCP", int(packet[TCP].sport), int(packet[TCP].dport)
    elif UDP in packet:
        protocol, sport, dport = "UDP", int(packet[UDP].sport), int(packet[UDP].dport)
    elif ICMP in packet:
        protocol = "ICMP"
    elif ARP in packet:
        protocol = "ARP"
    else:
        protocol = packet.lastlayer().name

    rows.append({
        "packet_no": number, "timestamp": float(packet.time),
        "source_ip": src, "destination_ip": dst, "protocol": protocol,
        "source_port": sport, "destination_port": dport, "length_bytes": len(packet)
    })

df = pd.DataFrame(rows)
if df.empty:
    st.warning("No packets found in this capture.")
    st.stop()

df["time_readable"] = pd.to_datetime(df["timestamp"], unit="s", errors="coerce")
a, b, c, d = st.columns(4)
a.metric("Packets", f"{len(df):,}")
b.metric("Protocols", df["protocol"].nunique())
c.metric("Capture size", f"{df['length_bytes'].sum()/1024:.1f} KB")
c4 = df.loc[df.source_ip != "N/A", "source_ip"].nunique()
d.metric("Unique source IPs", c4)

left, right = st.columns(2)
with left:
    st.subheader("Protocol distribution")
    counts = df["protocol"].value_counts().rename_axis("protocol").reset_index(name="packets")
    st.plotly_chart(px.pie(counts, names="protocol", values="packets", hole=0.35), use_container_width=True)
with right:
    st.subheader("Packet size distribution")
    st.plotly_chart(px.histogram(df, x="length_bytes", nbins=25), use_container_width=True)

left, right = st.columns(2)
with left:
    st.subheader("Top source IPs")
    sources = df[df.source_ip != "N/A"]["source_ip"].value_counts().head(10).rename_axis("IP").reset_index(name="packets")
    if not sources.empty:
        st.plotly_chart(px.bar(sources, x="IP", y="packets"), use_container_width=True)
with right:
    st.subheader("Top destination IPs")
    destinations = df[df.destination_ip != "N/A"]["destination_ip"].value_counts().head(10).rename_axis("IP").reset_index(name="packets")
    if not destinations.empty:
        st.plotly_chart(px.bar(destinations, x="IP", y="packets"), use_container_width=True)

st.subheader("Filter packet records")
options = ["All"] + sorted(df.protocol.unique().tolist())
choice = st.selectbox("Protocol", options)
view = df if choice == "All" else df[df.protocol == choice]
st.dataframe(view[["packet_no", "time_readable", "source_ip", "destination_ip", "protocol",
                   "source_port", "destination_port", "length_bytes"]], use_container_width=True, hide_index=True)

st.subheader("Basic investigation prompts")
st.caption("These are traffic-volume heuristics for further review, not proof of malicious activity.")
prompts = []
for ip, count in df[df.source_ip != "N/A"].source_ip.value_counts().items():
    if count >= max(100, int(len(df) * 0.25)):
        prompts.append({"Observation": "High packet volume from one source", "Value": ip, "Packets": int(count)})
if prompts:
    st.dataframe(pd.DataFrame(prompts), use_container_width=True, hide_index=True)
else:
    st.write("No source IP crossed the simple review threshold.")

st.download_button("Download parsed packet details (CSV)",
                   df.to_csv(index=False).encode("utf-8"),
                   "network_traffic_analysis.csv", "text/csv")
