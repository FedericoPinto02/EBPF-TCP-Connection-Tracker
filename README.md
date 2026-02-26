# EBPF-TCP-Connection-Tracker

## Project Objectives
The main objective of this project is to develop a high-performance Connection Tracker for TCP and UDP protocols leveraging eBPF (Extended Berkeley Packet Filter) technology at the XDP (eXpress Data Path) layer. The goal is to seamlessly track the lifecycle and state of network connections directly within the kernel space, ensuring accurate packet parsing, proper timeout management, and efficient traffic forwarding between network interfaces.

## What Has Been Done
Through the implemented eBPF code (`conntrack.bpf.c`), the following features and capabilities have been successfully developed:
* **Packet Parsing:** Secure extraction and validation of Ethernet, IPv4, TCP, and UDP headers.
* **UDP Protocol Tracking:** Streamlined management of stateless connections by assigning `NEW` and `ESTABLISHED` states and updating their respective TTLs.
* **TCP State Machine:** Comprehensive implementation of the TCP state machine. The system correctly tracks and enforces state transitions including SYN_SENT, SYN_RECV, ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2, CLOSING, LAST_ACK, and TIME_WAIT.
* **Bidirectional Control (Forward/Reverse):** Accurate validation of traffic direction, TCP flags (SYN, ACK, FIN, RST), and sequence numbers (`seqN` and `ackN`) to prevent connection anomalies and spoofing.
* **BPF Maps Management:** Utilization of BPF maps to maintain concurrent connection states (`connections`) and aggregate analyzed traffic statistics (`metadata`), such as total packet and byte counts.
* **Packet Forwarding:** Redirection of valid packets between two specific network interfaces (`if_index_if1` and `if_index_if2`), while dropping malformed or invalid packets via `XDP_DROP`.

## References and Documentation
Below are the direct links to the main documents and folders within the repository:

* [📁 Project Folder](./058172-network-computing-labs-main/ebpf-labs/project_24-25/)
* [📄 Project Report](./058172-network-computing-labs-main/ebpf-labs/project_24-25/report_Pinto_10766381.pdf)
* [📑 Final Project Specifications](./Final_project_24-25.pdf)