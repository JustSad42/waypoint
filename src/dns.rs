//! A small DNS forwarder. Windows sends it only the lookups for listed names, so their addresses are routed
//! before the program that asked even receives them. Everything read here is untrusted network input.
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Loopback address the forwarder listens on (port 53).
pub const LISTEN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 153);
const A: u16 = 1;
const AAAA: u16 = 28;
/// HTTPS records carry address hints that would skip the A and AAAA lookups.
const HTTPS: u16 = 65;
const TIMEOUT: Duration = Duration::from_secs(4);
const MAX_AT_ONCE: usize = 64;

pub struct Question {
    pub name: String,
    pub kind: u16,
    /// Where the question section ends.
    end: usize,
}

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// The single question of a query or an answer.
pub fn question(m: &[u8]) -> Option<Question> {
    if u16_at(m, 4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let len = usize::from(*m.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() > 253 {
            return None; // a question is never compressed
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(m.get(at..at + len)?.iter().map(|b| char::from(b.to_ascii_lowercase())));
        at += len;
    }
    let kind = u16_at(m, at)?;
    u16_at(m, at + 2)?;
    Some(Question { name, kind, end: at + 4 })
}

/// Skips a possibly compressed name; returns where it ends.
fn skip_name(m: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *m.get(at)?;
        match len {
            0 => return Some(at + 1),
            l if l & 0xC0 == 0xC0 => return m.get(at + 1).map(|_| at + 2),
            l if l & 0xC0 != 0 => return None,
            l => at += usize::from(l) + 1,
        }
    }
}

/// Every A and AAAA address in the answer section. Stops at the first thing that doesn't add up.
pub fn addresses(m: &[u8]) -> Vec<IpAddr> {
    let mut found = vec![];
    let (Some(q), Some(count)) = (question(m), u16_at(m, 6)) else { return found };
    let mut at = q.end;
    for _ in 0..count {
        let Some(head) = skip_name(m, at) else { break };
        let (Some(kind), Some(len)) = (u16_at(m, head), u16_at(m, head + 8)) else { break };
        let start = head + 10;
        let Some(data) = m.get(start..start + usize::from(len)) else { break };
        if kind == A {
            if let Ok(b) = <[u8; 4]>::try_from(data) {
                found.push(IpAddr::from(b));
            }
        } else if kind == AAAA {
            if let Ok(b) = <[u8; 16]>::try_from(data) {
                found.push(IpAddr::from(b));
            }
        }
        at = start + usize::from(len);
    }
    found
}

/// An answer to `query` with no records: "the name exists, there's nothing of this type" (or `code`).
pub fn empty_answer(query: &[u8], code: u8) -> Option<Vec<u8>> {
    let q = question(query)?;
    let mut out = query.get(..q.end)?.to_vec();
    out[2] = 0x80 | (query[2] & 0x79); // response; keep opcode and "recursion desired"
    out[3] = 0x80 | (code & 0x0F); // recursion available
    out[6..12].fill(0); // no answers, authority or additional records
    Some(out)
}

/// What the router of names wants done with a question.
pub enum Verdict {
    /// Not a listed name: only listed names are ever sent here by Windows.
    Refuse,
    /// Forward to `upstream`. `no_v6`: this name can't be reached over IPv6 on the wanted path.
    Forward { upstream: SocketAddr, no_v6: bool },
}

pub trait Router: Send + Sync {
    fn verdict(&self, name: &str) -> Verdict;
    /// Called before the answer is returned, so routes can be put in place first.
    fn learned(&self, name: &str, addresses: &[IpAddr]);
}

fn ask_udp(query: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind(if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.set_read_timeout(Some(TIMEOUT)).ok()?;
    socket.connect(upstream).ok()?; // only that server's packets are accepted
    socket.send(query).ok()?;
    let mut buf = vec![0; 65535];
    let n = socket.recv(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

fn ask_tcp(query: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&upstream, TIMEOUT).ok()?;
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(TIMEOUT)).ok()?;
    write_framed(&mut stream, query)?;
    read_framed(&mut stream)
}

fn read_framed(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0; 2];
    s.read_exact(&mut len).ok()?;
    let mut m = vec![0; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut m).ok()?;
    Some(m)
}

fn write_framed(s: &mut TcpStream, m: &[u8]) -> Option<()> {
    let len = u16::try_from(m.len()).ok()?;
    s.write_all(&[&len.to_be_bytes()[..], m].concat()).ok()
}

/// The whole life of one query.
pub fn answer(router: &dyn Router, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
    if query.len() < 12 || query[2] & 0x80 != 0 {
        return None;
    }
    let q = question(query)?;
    let Verdict::Forward { upstream, no_v6 } = router.verdict(&q.name) else { return empty_answer(query, 5) };
    if q.kind == HTTPS || (q.kind == AAAA && no_v6) {
        return empty_answer(query, 0);
    }
    let reply = if tcp { ask_tcp(query, upstream) } else { ask_udp(query, upstream) };
    let Some(reply) = reply else { return empty_answer(query, 2) }; // server failure
    // Believe addresses only in a reply to this very question.
    let same = reply.get(..2) == query.get(..2) && question(&reply).is_some_and(|r| r.name == q.name && r.kind == q.kind);
    if !same {
        return empty_answer(query, 2);
    }
    let found = addresses(&reply);
    if !found.is_empty() {
        router.learned(&q.name, &found);
    }
    Some(reply)
}

/// Listens on `LISTEN`:53 for the rest of the process's life. Sleeps until a query arrives.
pub fn serve(router: Arc<dyn Router>) -> std::io::Result<()> {
    let udp = UdpSocket::bind((LISTEN, 53))?;
    let tcp = TcpListener::bind((LISTEN, 53))?;
    let busy = Arc::new(AtomicUsize::new(0));
    // Runs `job` on its own thread, unless too many are already waiting on the network.
    fn spawn(busy: &Arc<AtomicUsize>, job: impl FnOnce() + Send + 'static) {
        if busy.fetch_add(1, Ordering::SeqCst) >= MAX_AT_ONCE {
            busy.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let done = busy.clone();
        let started = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
            job();
            done.fetch_sub(1, Ordering::SeqCst);
        });
        if started.is_err() {
            busy.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let (r, b) = (router.clone(), busy.clone());
    std::thread::spawn(move || {
        let mut buf = [0; 4096];
        loop {
            // An error here is usually Windows reporting that an earlier client went away: carry on.
            let Ok((n, from)) = udp.recv_from(&mut buf) else {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            };
            let (Ok(socket), query, router) = (udp.try_clone(), buf[..n].to_vec(), r.clone()) else { continue };
            spawn(&b, move || {
                if let Some(reply) = answer(&*router, &query, false) {
                    let _ = socket.send_to(&reply, from);
                }
            });
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let Ok(mut stream) = stream else { continue };
            let router = router.clone();
            spawn(&busy, move || {
                let _ = stream.set_read_timeout(Some(TIMEOUT));
                let _ = stream.set_write_timeout(Some(TIMEOUT));
                if let Some(reply) = read_framed(&mut stream).and_then(|q| answer(&*router, &q, true)) {
                    write_framed(&mut stream, &reply);
                }
            });
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut m = vec![0xAB, 0xCD, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend(label.bytes());
        }
        m.push(0);
        m.extend(kind.to_be_bytes());
        m.extend([0, 1]);
        m
    }

    /// A reply with a CNAME, an A and an AAAA record, using compressed names.
    fn reply(name: &str) -> Vec<u8> {
        let mut m = query(name, A);
        m[2] = 0x81;
        m[7] = 3;
        let mut record = |kind: u16, data: &[u8]| {
            m.extend([0xC0, 12]);
            m.extend(kind.to_be_bytes());
            m.extend([0, 1, 0, 0, 0, 60]);
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(data);
        };
        record(5, &[1, b'x', 0]);
        record(A, &[1, 2, 3, 4]);
        record(AAAA, &[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
        m
    }

    #[test]
    fn reads_questions_and_addresses() {
        let q = question(&query("Img.Example.com", AAAA)).unwrap();
        assert_eq!((q.name.as_str(), q.kind), ("img.example.com", AAAA));
        let found = addresses(&reply("a.com"));
        assert_eq!(found, ["1.2.3.4".parse::<IpAddr>().unwrap(), "2606:4700::1111".parse().unwrap()]);
    }

    #[test]
    fn broken_messages_never_panic() {
        let good = reply("example.com");
        for end in 0..good.len() {
            let cut = &good[..end];
            question(cut);
            addresses(cut);
            empty_answer(cut, 0);
        }
        // every single byte replaced by hostile values
        for at in 0..good.len() {
            for value in [0u8, 1, 63, 64, 0xC0, 0xFF] {
                let mut m = good.clone();
                m[at] = value;
                question(&m);
                addresses(&m);
                empty_answer(&m, 0);
            }
        }
    }

    #[test]
    fn empty_answers_echo_the_question() {
        let q = query("a.com", AAAA);
        let r = empty_answer(&q, 0).unwrap();
        assert_eq!((&r[..2], r[2] & 0x80, r[3] & 0x0F, u16_at(&r, 6)), (&q[..2], 0x80, 0, Some(0)));
        assert_eq!(&r[12..], &q[12..]);
    }

    struct Fake(Option<SocketAddr>, Mutex<Vec<IpAddr>>);
    impl Router for Fake {
        fn verdict(&self, name: &str) -> Verdict {
            match self.0 {
                Some(upstream) if name == "a.com" => Verdict::Forward { upstream, no_v6: true },
                _ => Verdict::Refuse,
            }
        }
        fn learned(&self, _: &str, a: &[IpAddr]) {
            self.1.lock().unwrap().extend(a);
        }
    }

    #[test]
    fn forwards_listed_names_and_learns_before_answering() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fake = Fake(Some(server.local_addr().unwrap()), Mutex::new(vec![]));
        let upstream = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (_, from) = server.recv_from(&mut buf).unwrap();
            server.send_to(&reply("a.com"), from).unwrap();
        });
        assert_eq!(answer(&fake, &query("a.com", A), false), Some(reply("a.com")));
        assert_eq!(fake.1.lock().unwrap().len(), 2);
        upstream.join().unwrap();
        // unlisted: refused; IPv6 and HTTPS records of a listed name: empty, without asking anyone
        assert_eq!(answer(&fake, &query("b.com", A), false).unwrap()[3] & 0x0F, 5);
        for kind in [AAAA, HTTPS] {
            let r = answer(&fake, &query("a.com", kind), false).unwrap();
            assert_eq!((r[3] & 0x0F, u16_at(&r, 6)), (0, Some(0)));
        }
        // a reply is not itself a query
        assert_eq!(answer(&fake, &reply("a.com"), false), None);
    }
}
