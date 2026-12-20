"""Synthetic packet metadata. No packets are transmitted."""


def packet(port=80, *, source_port=50000, flags="S", protocol="TCP"):
    return {
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": source_port,
        "destination_port": port,
        "protocol": protocol,
        "tcp_flags": flags if protocol == "TCP" else "",
    }


def reply(request, flags="SA"):
    return {
        **request,
        "source_ip": request["destination_ip"],
        "destination_ip": request["source_ip"],
        "source_port": request["destination_port"],
        "destination_port": request["source_port"],
        "tcp_flags": flags if request["protocol"] == "TCP" else "",
    }
