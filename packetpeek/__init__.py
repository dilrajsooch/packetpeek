"""PacketPeek: an offline PCAP triage analyzer.

PacketPeek reads a standard libpcap capture file, decodes Ethernet II / IPv4 /
TCP / UDP headers using only the Python standard library, and flags suspicious
network behaviour with explainable reason codes, severities and a summary grade.

It performs ZERO network calls and is fully deterministic.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
