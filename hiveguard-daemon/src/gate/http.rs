//! The few bits of HTTP/1.1 nginx speaks to the gate over a unix socket.
//!
//! Written by hand because a strict parser would be a hole: a library answers
//! `400` to a `User-Agent` with a control character in it, and whatever nginx
//! does with that answer is wrong for somebody. Here every header nginx lets
//! through is read as it is.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// nginx's own limits are far lower; more is not a request from nginx.
const MAX_HEAD: u64 = 256 * 1024;

#[derive(Debug, Default)]
pub struct Request {
    /// Path of the request line: which question is asked. nginx may append the
    /// query of the client's URL; it is dropped.
    pub endpoint: String,
    headers: Vec<(String, String)>,
    /// Bytes of the body still to be read.
    left: u64,
}

impl Request {
    /// Value of a header (name in lower case), `""` when absent.
    pub fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|(n, _)| n == name).map_or("", |(_, v)| v)
    }

    pub fn body_left(&self) -> u64 {
        self.left
    }

    /// Append up to `max` bytes of the body to `buf`.
    pub async fn read_body<R: AsyncBufRead + Unpin>(
        &mut self,
        r: &mut R,
        max: usize,
        buf: &mut Vec<u8>,
    ) -> std::io::Result<()> {
        let want = self.left.min(max as u64);
        if r.take(want).read_to_end(buf).await? as u64 != want {
            return Err(invalid("body cut off"));
        }
        self.left -= want;
        Ok(())
    }

    /// Read what is left and forget it: nginx is still sending, and the next
    /// request comes after it.
    pub async fn drain<R: AsyncBufRead + Unpin>(&mut self, r: &mut R) -> std::io::Result<()> {
        if self.left > 0 {
            tokio::io::copy(&mut r.take(self.left), &mut tokio::io::sink()).await?;
            self.left = 0;
        }
        Ok(())
    }
}

fn invalid(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

/// Read the head of one request; `None` when the peer closed the connection.
pub async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> std::io::Result<Option<Request>> {
    let mut req = Request::default();
    let mut head = (&mut *r).take(MAX_HEAD);
    let mut line = Vec::new();
    let mut first = true;
    loop {
        line.clear();
        if head.read_until(b'\n', &mut line).await? == 0 {
            return if first { Ok(None) } else { Err(invalid("head cut off or too long")) };
        }
        if line.pop() != Some(b'\n') {
            return Err(invalid("head cut off or too long"));
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        let text = String::from_utf8_lossy(&line);
        if first {
            let target = text.split(' ').nth(1).ok_or_else(|| invalid("request line"))?;
            req.endpoint = target.split('?').next().unwrap_or("").to_string();
            first = false;
        } else if text.is_empty() {
            break;
        } else if let Some((n, v)) = text.split_once(':') {
            req.headers.push((n.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    req.left = match req.header("content-length") {
        "" => 0,
        n => n.parse().map_err(|_| invalid("content-length"))?,
    };
    Ok(Some(req))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(raw: &[u8], max: usize) -> std::io::Result<Vec<(Request, Vec<u8>)>> {
        let mut r = tokio::io::BufReader::new(raw);
        let mut out = Vec::new();
        while let Some(mut q) = read_head(&mut r).await? {
            let mut body = Vec::new();
            q.read_body(&mut r, max, &mut body).await?;
            q.drain(&mut r).await?;
            out.push((q, body));
        }
        Ok(out)
    }

    #[tokio::test]
    async fn keep_alive_bodies_and_odd_bytes() {
        let raw = b"POST /body?q=/url HTTP/1.1\r\nUser-Agent: a\x01\xff b\r\nContent-Length: 5\r\n\r\nhelloGET /url HTTP/1.1\r\nX-HG-URI: /a:b\r\n\r\n";
        let q = read(raw, 3).await.unwrap();
        assert_eq!(q.len(), 2);
        assert_eq!((q[0].0.endpoint.as_str(), &q[0].1[..]), ("/body", &b"hel"[..]));
        assert!(q[0].0.header("user-agent").starts_with("a\x01"));
        assert_eq!((q[1].0.endpoint.as_str(), q[1].0.header("x-hg-uri")), ("/url", "/a:b"));
    }

    #[tokio::test]
    async fn broken_requests_are_errors() {
        for raw in [&b"GET /url HTTP/1.1\r\nA: b"[..], b"POST /body HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc", b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n", b"\r\n\r\n"] {
            assert!(read(raw, 100).await.is_err(), "{}", String::from_utf8_lossy(raw));
        }
        let long = [b"GET / HTTP/1.1\r\nA: ".to_vec(), vec![b'a'; MAX_HEAD as usize]].concat();
        assert!(read(&long, 1).await.is_err());
    }
}
