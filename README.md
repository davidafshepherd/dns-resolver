# DNS Resolver

- [cmd/dns-resolver](cmd/dns-resolver) contains the entry point of the application.
- [internal/dns](internal/dns) contains the DNS resolver implementation:
  - [message.go](internal/dns/message.go) defines DNS messages, questions and resource records.
  - [encoder.go](internal/dns/encoder.go) encodes DNS queries into wire format.
  - [decoder.go](internal/dns/decoder.go) parses DNS responses from wire format.
  - [client.go](internal/dns/client.go) sends DNS queries over UDP and validates DNS responses.
  - [resolver.go](internal/dns/resolver.go) follows NS referrals, uses IPv4 glue records and handles CNAME records.
#
To resolve a domain name, run:

```bash
go run ./cmd/dns-resolver <domain_name>
```

The resolver starts at a root DNS server, follows referrals to authoritative name servers and prints the resolved IPv4 address. If a name server has no matching IPv4 glue record, the resolver attempts to resolve its hostname separately.

To run the tests, run:

```bash
go test ./...
```

This project implements a subset of the protocol described in [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035). It requires **Go 1.27.3 or later**.
