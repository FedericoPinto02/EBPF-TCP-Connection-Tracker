#!/usr/bin/env python3
from scapy.all import *
import sys
import time


IFACE = "veth1_"
IP_CLIENT = "10.0.0.1"
IP_SERVER = "10.0.0.2"

MAC_CLIENT = "12:ab:18:01:d2:9a" 
MAC_SERVER = "a6:f2:df:f2:d4:32"

PORT_CLIENT = 12345
PORT_SERVER = 5201

# Port
PORT_TCP_STD = 12345
PORT_TCP_SIM = 12346
PORT_UDP     = 12347
SERVER_PORT  = 5201  

def print_header(title):
    print(f"\n{'-'*60}")
    print(f" TEST: {title}")
    print(f"{'-'*60}")

def add_padding(packet):
    
    padding_needed = 60 - len(packet)
    if padding_needed > 0:
        return packet / Raw(b'\x00' * padding_needed)
    return packet

# --- TEST 1: TCP STANDARD (Handshake + Data + FIN) ---
def test_tcp_standard():
    print_header("1. TCP Standard Lifecycle (Handshake -> Data -> FIN)")
    
    
    print("[>] Sending SYN...")
    syn = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_STD, dport=SERVER_PORT, flags='S', seq=1000)
    syn_ack = srp1(syn, iface=IFACE, timeout=2, verbose=0)
    
    if not syn_ack:
        print("[!] FAIL: No SYN-ACK received. (Check server in ns2?)")
        return

    print("[<] Received SYN-ACK. Connection is NEW/ESTABLISHED.")
    
    
    seq_c = syn_ack[TCP].ack
    seq_s = syn_ack[TCP].seq + 1
    ack = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_STD, dport=SERVER_PORT, flags='A', seq=seq_c, ack=seq_s)
    sendp(ack, iface=IFACE, verbose=0)
    print("[>] Sent ACK. Connection ESTABLISHED.")

   
    print("[>] Sending Data...")
    payload = "Hello eBPF!"
    data = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_STD, dport=SERVER_PORT, flags='PA', seq=seq_c, ack=seq_s) / payload
    data_ack = srp1(data, iface=IFACE, timeout=2, verbose=0)
    
    if data_ack:
        print(f"[<] Received ACK for data. Seq updated.")
        seq_c += len(payload)
        seq_s = data_ack[TCP].seq
    else:
        print("[!] Warning: No ACK for data (server might be silent), proceeding...")
        seq_c += len(payload)

    print("[>] Sending FIN (Client Close)...")
    fin = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_STD, dport=SERVER_PORT, flags='FA', seq=seq_c, ack=seq_s)
    fin_ack = srp1(fin, iface=IFACE, timeout=2, verbose=0)
    

# --- TEST 2: UDP FLOW ---
def test_udp_flow():
    print_header("2. UDP Flow Test")
    
    print("[>] Sending UDP Packet 1 (New Flow)...")
    udp_1 = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / UDP(sport=PORT_UDP, dport=SERVER_PORT) / "UDP Test 1"
    sendp(udp_1, iface=IFACE, verbose=0)
    
    print("[>] Sending UDP Packet 2 (Existing Flow)...")
    time.sleep(0.5)
    udp_2 = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / UDP(sport=PORT_UDP, dport=SERVER_PORT) / "UDP Test 2"
    sendp(udp_2, iface=IFACE, verbose=0)
    

# --- TEST 3: SIMULTANEOUS CLOSE  ---
def test_simultaneous_close():
    print_header("3. TCP Simultaneous Close (Spoofed Server)")
    
    print("[>] Setting up connection...")
    syn = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_SIM, dport=SERVER_PORT, flags='S', seq=5000)
    res = srp1(syn, iface=IFACE, timeout=1, verbose=0)
    if not res: 
        print("[!] Prerequisite failed: No SYN-ACK."); return
    
    c_seq = res[TCP].ack
    s_seq = res[TCP].seq + 1
    sendp(Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_SIM, dport=SERVER_PORT, flags='A', seq=c_seq, ack=s_seq), iface=IFACE, verbose=0)
    
    # Simultaneous Close 
    print("[>]  Simultaneous Close...")
    
    # 1. Client send FIN
    fin_c = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_SIM, dport=SERVER_PORT, flags='FA', seq=c_seq, ack=s_seq)
    sendp(fin_c, iface=IFACE, verbose=0)
    print("    -> Client FIN sent (State: FIN_WAIT_1)")
    
    fin_s = Ether(src=MAC_SERVER, dst=MAC_CLIENT) / IP(src=IP_SERVER, dst=IP_CLIENT) / TCP(sport=SERVER_PORT, dport=PORT_TCP_SIM, flags='F', seq=s_seq, ack=c_seq)
    sendp(fin_s, iface=IFACE, verbose=0)
    print("    -> Server FIN...")
    
    # 3. Final ACKs
    time.sleep(0.1)
    ack_final = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / IP(src=IP_CLIENT, dst=IP_SERVER) / TCP(sport=PORT_TCP_SIM, dport=SERVER_PORT, flags='A', seq=c_seq+1, ack=s_seq+1)
    sendp(ack_final, iface=IFACE, verbose=0)
    print("    -> Client Final ACK sent (State: TIME_WAIT)")

# --- TEST 4: INVALID PACKETS ---
def test_invalid_packets():
    print_header("4. Invalid Packet Test")
    
    print("[>] Sending Stray ACK (No handshake performed)...")
    pkt_invalid = Ether(src=MAC_CLIENT, dst=MAC_SERVER) / \
                  IP(src=IP_CLIENT, dst=IP_SERVER) / \
                  TCP(sport=9999, dport=SERVER_PORT, flags='A', seq=12345, ack=67890)
    
    
    response = srp1(pkt_invalid, iface=IFACE, timeout=1, verbose=0)
    
    if response:
        print(f"[!] FAIL: Received unexpected response: {response.summary()}")
        if response.haslayer(TCP) and response[TCP].flags.R:
             print("    (The packet bypassed XDP and reached the Kernel, which sent RST)")
    else:
        print("[*] SUCCESS: No response received (Timeout).")

if __name__ == "__main__":
    print("Starting Testbench...")
    test_tcp_standard()
    time.sleep(1)
    test_udp_flow()
    time.sleep(1)
    test_simultaneous_close()
    time.sleep(10)
    test_invalid_packets()
    print("\n[END] All tests executed.")