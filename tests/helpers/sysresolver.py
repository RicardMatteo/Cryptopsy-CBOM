"""Stand-in for the system resolver: records every name it is asked, answers only from a table."""
import ipaddress
import socket


def _is_ip(host) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class SystemResolver:
    def __init__(self, monkeypatch, table: dict[str, list[str]]):
        self.names: list[str] = []
        real = socket.getaddrinfo

        def getaddrinfo(host, port, *args, **kwargs):
            if _is_ip(host):  # an address given to connect(): no name is looked up
                return real(host, port, *args, **kwargs)
            self.names.append(host)
            if host not in table:
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
            return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     (ip, port or 0, 0, 0) if ":" in ip else (ip, port or 0)) for ip in table[host]]

        monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
