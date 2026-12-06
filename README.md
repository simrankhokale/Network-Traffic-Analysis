# Network Traffic Analyzer

A Python dashboard for analysing authorised packet-capture files (`.pcap` / `.pcapng`). It parses packet metadata, summarizes protocols and IP addresses, filters packet records, and exports results to CSV.

## Features
- Upload PCAP or PCAPNG files
- Count packets and protocols
- Visualize protocol and packet-size distributions
- Identify top source and destination IP addresses
- Filter packet records by protocol
- Flag unusually high packet volume from one source for further review
- Export parsed packet metadata to CSV

## Technology
Python, Scapy, Pandas, Streamlit, Plotly.

## Run on Windows (PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Upload a `.pcap` or `.pcapng` file in the dashboard. To create one, open Wireshark, capture a short session on a network/device you are authorised to monitor, and save the capture.

## Limitations and responsible use
- Analyses packet metadata and basic protocol layers; it does not decrypt TLS traffic.
- Traffic-volume indicators are simple heuristics, not proof of malicious activity.
- It is not a replacement for Wireshark or a production intrusion-detection system.
- Packet captures may contain sensitive information. Do not upload private captures to a public repository.

## Resume description
**Network Traffic Analyzer | Python, Scapy, Pandas, Streamlit, Plotly**
- Built a dashboard to parse authorised PCAP/PCAPNG files and summarize traffic by protocol, packet size, and IP address.
- Implemented protocol filtering, basic traffic-volume indicators, and CSV export for further analysis.
