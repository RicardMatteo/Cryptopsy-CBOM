from cbom.net.dns import DnsAnswer, DnsStatus


def ok(*records: str) -> DnsAnswer:
    return DnsAnswer(DnsStatus.OK, tuple(records))


class FakeResolver:
    def __init__(self, table: dict[tuple[str, str], DnsAnswer]):
        self._table = table
        self.queries: list[tuple[str, str]] = []

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        self.queries.append((name, rdtype))
        return self._table.get((name, rdtype), DnsAnswer(DnsStatus.NXDOMAIN))
