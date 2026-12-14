// Parity harness: encodes the same names and the same query as the Go
// implementation in dnstt/dns/golden_test.go and prints hex, one per line, in a
// fixed order. A shell script diffs this against the Go output.
//
// Run (Goose is whole-program: concat hydra_dns.goose minus its demo main with
// this file — scripts/parity.sh does it): scripts/parity.sh

fn hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn print_hex(label: const u8[:], data: const u8[:]) {
    var line: u8[>..] = [];
    var li = 0;
    while li < label.len as i32 {
        line.push(label[li]);
        li = li + 1;
    }
    line.push(124);  // '|'
    var i = 0;
    while i < data.len as i32 {
        let b = data[i];
        line.push(hex_digit(b >> 4));
        line.push(hex_digit(b & 15));
        i = i + 1;
    }
    print(line);
}

fn encode_one(name: const u8[:]) {
    let enc = hydra_dns_encode_name(name);
    print_hex(name, enc);
}

fn main() {
    encode_one("example.com");
    encode_one("example.com.");
    encode_one("a.b.c.d.e.f");
    encode_one("t.example.com");
    encode_one("x8f3kd9s2m.example.com");

    // 63-byte label + example.com
    var long: u8[>..] = [];
    var k = 0;
    while k < 63 {
        long.push(97);  // 'a'
        k = k + 1;
    }
    long.push(46);
    var tail = "example.com";
    var j = 0;
    while j < tail.len as i32 {
        long.push(tail[j]);
        j = j + 1;
    }
    encode_one(long);

    encode_one("UPPER.Case.MiXeD.com");
    encode_one("slowdns.fikystore.my.id");

    // The query vector: ID 0x1234, RD, one question, TXT, IN, no EDNS.
    let q = hydra_dns_build_query(0x1234, "example.com", 16, 0);
    print_hex("query", q);
}
