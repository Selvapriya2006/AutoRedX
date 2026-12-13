import socket


class ReconAgent:
    COMMON_PORTS = (21, 22, 23, 25, 80, 443, 445, 3389, 8080)

    def scan(self, target):
        try:
            import nmap

            scanner = nmap.PortScanner()
            scanner.scan(hosts=target, arguments="-F")
            results = []

            for host in scanner.all_hosts():
                for proto in scanner[host].all_protocols():
                    for port in scanner[host][proto]:
                        port_data = scanner[host][proto][port]
                        results.append({
                            "port": port,
                            "protocol": proto,
                            "state": port_data.get("state", "unknown"),
                            "service": port_data.get("name", "unknown"),
                        })

            if not results:
                return [{"error": "No hosts or open ports were discovered."}]
            return results

        except ImportError:
            return self._socket_scan(target)
        except Exception as nmap_error:
            socket_results = self._socket_scan(target)
            if socket_results and "error" not in socket_results[0]:
                socket_results.append({
                    "error": f"Nmap unavailable; socket fallback used. Nmap details: {nmap_error}",
                })
                return socket_results
            return [{"error": f"Reconnaissance failed: {nmap_error}"}]

    def _socket_scan(self, target):
        results = []

        try:
            ip_address = socket.gethostbyname(target)
        except socket.gaierror as error:
            return [{"error": f"Could not resolve target: {error}"}]

        for port in self.COMMON_PORTS:
            connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            connection.settimeout(0.35)
            try:
                if connection.connect_ex((ip_address, port)) == 0:
                    results.append({
                        "port": port,
                        "protocol": "tcp",
                        "state": "open",
                        "service": socket.getservbyport(port, "tcp"),
                    })
            except socket.error:
                continue
            finally:
                connection.close()

        if not results:
            return [{
                "error": "No open ports were detected on common TCP ports.",
                "target_ip": ip_address,
            }]
        return results
        