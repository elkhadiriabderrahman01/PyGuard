
from scapy.all import sniff, IP, TCP, UDP, ICMP


class PacketCapture:
    """
    Captures IPv4 network packets using Scapy.

    This module observes and extracts packet information.
    It does not enforce firewall decisions at kernel level.
    """

    def __init__(self, interface, packet_callback, capture_filter="ip"):
        if not interface:
            raise ValueError("A network interface is required")

        if not callable(packet_callback):
            raise TypeError("packet_callback must be callable")

        self.interface = interface
        self.packet_callback = packet_callback
        self.capture_filter = capture_filter
        self.packet_count = 0

    @staticmethod
    def extract_packet(packet):
        """
        Convert a Scapy packet into the dictionary
        expected by FirewallEngine.
        """

        if IP not in packet:
            return None

        ip_layer = packet[IP]

        result = {
            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,
            "source_port": None,
            "destination_port": None,
            "protocol": "OTHER",
            "tcp_flags": ""
        }

        if TCP in packet:
            tcp_layer = packet[TCP]

            result.update({
                "protocol": "TCP",
                "source_port": int(tcp_layer.sport),
                "destination_port": int(tcp_layer.dport),
                "tcp_flags": str(tcp_layer.flags)
            })

        elif UDP in packet:
            udp_layer = packet[UDP]

            result.update({
                "protocol": "UDP",
                "source_port": int(udp_layer.sport),
                "destination_port": int(udp_layer.dport)
            })

        elif ICMP in packet:
            result["protocol"] = "ICMP"

        else:
            return None

        return result

    def _handle_packet(self, captured_packet):
        packet_data = self.extract_packet(captured_packet)

        if packet_data is None:
            return

        self.packet_count += 1

        self.packet_callback(packet_data)

    def start(self, count=0):
        """
        Start packet capture.

        count=0 means capture continuously until interrupted.
        """

        print("\n========== PYGUARD LIVE CAPTURE ==========")
        print(f"Interface: {self.interface}")
        print(f"Capture filter: {self.capture_filter}")
        print("Status: RUNNING")
        print("Press CTRL+C to stop.\n")

        try:
            sniff(
                iface=self.interface,
                filter=self.capture_filter,
                prn=self._handle_packet,
                store=False,
                count=count
            )

        except PermissionError:
            raise RuntimeError(
                "Permission denied. Run PyGuard with sudo."
            )

        except OSError as error:
            raise RuntimeError(
                f"Packet capture failed: {error}"
            ) from error

        finally:
            print(
                f"\nCapture stopped. "
                f"Processed packets: {self.packet_count}"
            )
