class SignatureEngine:

    def __init__(self):
        self.ddos_threshold = 1000
        self.syn_threshold = 500
        self.udp_threshold = 800
        self.scan_threshold = 200
        self.bruteforce_threshold = 300

    def detect(self, row):

        packet_rate = row["packet_rate"]
        protocol = row["protocol"]
        flag = row["flag"]
        packet_size = row["packet_size"]
        flow_duration = row["flow_duration"]
        dst_port = row["dst_port"]

        # R1: DDoS Flood
        if packet_rate > self.ddos_threshold:
            return "DDOS_FLOOD"

        # R2: SYN Flood
        if flag == "SYN" and packet_rate > self.syn_threshold:
            return "SYN_FLOOD"

        # R3: UDP Flood
        if protocol == "UDP" and packet_rate > self.udp_threshold:
            return "UDP_FLOOD"

        # R4: Port Scan
        if packet_size < 100 and packet_rate > self.scan_threshold:
            return "PORT_SCAN"

        # R5: Network Probe
        if flow_duration < 1 and packet_rate > 150:
            return "NETWORK_PROBE"

        # R6: FTP Brute Force
        if dst_port == 21 and packet_rate > self.bruteforce_threshold:
            return "FTP_BRUTE_FORCE"

        # R7: SSH Brute Force
        if dst_port == 22 and packet_rate > self.bruteforce_threshold:
            return "SSH_BRUTE_FORCE"

        # R8: Telnet Attack
        if dst_port == 23:
            return "TELNET_ATTACK"

        return "NORMAL"
