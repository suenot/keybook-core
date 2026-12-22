//! A bucket of any S3-compatible storage (Cloudflare R2, Backblaze B2, AWS, MinIO): the four
//! requests backups need, signed with AWS Signature Version 4.
use crate::audit::clean;
use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::Duration;
use ureq::http;
use ureq::tls::{RootCerts, TlsConfig};

/// Longest answer read into memory. A vault is a few megabytes.
const MAX_ANSWER: u64 = 512 << 20;
const TIMEOUT: Duration = Duration::from_secs(300);
const CONNECT: Duration = Duration::from_secs(20);

/// Where a bucket is: the address its owner copies from the storage's own page,
/// "https://<account>.r2.cloudflarestorage.com/<bucket>".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    scheme: &'static str,
    /// With the port, when the address has one.
    host: String,
    pub bucket: String,
    /// Folders inside the bucket, with a slash at the end; empty for none.
    prefix: String,
}

impl Address {
    pub fn parse(text: &str) -> Result<Address> {
        let text = text.trim();
        let uri: http::Uri = text.parse().map_err(|_| anyhow!("this is not an address of a bucket; it looks like https://<storage>/<bucket>"))?;
        let host = uri.host().unwrap_or_default().to_ascii_lowercase();
        let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        let scheme = match uri.scheme_str() {
            Some("https") => "https",
            Some("http") if local => "http",
            _ => bail!("the address of a bucket starts with https://"),
        };
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) || uri.query().is_some() {
            bail!("give the address of the bucket only, without keys or parameters in it");
        }
        let port = uri.port_u16().map(|p| format!(":{p}")).unwrap_or_default();
        let mut parts: Vec<&str> = uri.path().split('/').filter(|p| !p.is_empty()).collect();
        // AWS shows a bucket as <bucket>.s3.<region>.amazonaws.com.
        let (host, bucket) = match host.split_once(".s3.") {
            Some((bucket, rest)) if rest.ends_with("amazonaws.com") => (format!("s3.{rest}"), bucket.to_string()),
            _ if parts.is_empty() => bail!("the address has no bucket name; it looks like https://<storage>/<bucket>"),
            _ => (host, parts.remove(0).to_string()),
        };
        let safe = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && s != "." && s != "..";
        if !safe(&bucket) || !parts.iter().all(|p| safe(p)) {
            bail!("the address of a bucket holds only letters, digits, dots, dashes and underscores");
        }
        let prefix = parts.iter().map(|p| format!("{p}/")).collect();
        Ok(Address { scheme, host: format!("{host}{port}"), bucket, prefix })
    }

    /// The region is a part of the signature. Most storages have it in their host name,
    /// s3.<region>.<provider>; the others take the AWS default.
    fn region(&self) -> &str {
        if self.host.ends_with(".r2.cloudflarestorage.com") {
            return "auto";
        }
        match self.host.split('.').collect::<Vec<_>>()[..] {
            ["s3", region, _, _, ..] => region,
            _ => "us-east-1",
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}/{}/{}", self.scheme, self.host, self.bucket, self.prefix)
    }
}

/// A key pair of the storage.
pub struct Keys {
    id: String,
    secret: SecretString,
}

impl Keys {
    /// The access key ID goes over the wire as it is, so anything that does not look like one is
    /// refused: a password picked by mistake must not leave this computer.
    pub fn new(id: &str, secret: SecretString) -> Result<Keys> {
        let id = id.trim();
        if id.is_empty() || id.len() > 128 || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
            bail!("this is not an access key ID of a storage");
        }
        let secret = SecretString::from(secret.expose_secret().trim().to_string());
        if secret.expose_secret().is_empty() {
            bail!("the secret access key is empty");
        }
        Ok(Keys { id: id.into(), secret })
    }
}

/// What gets signed. `headers`: lower-case names in alphabetical order; `query`: sorted, not yet
/// encoded.
struct Signing<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a [(&'a str, &'a str)],
    headers: &'a [(&'a str, &'a str)],
    body_hash: &'a str,
    /// "20130524T000000Z"
    time: &'a str,
    region: &'a str,
}

fn encoded(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn query_string(query: &[(&str, &str)]) -> String {
    query.iter().map(|(k, v)| format!("{}={}", encoded(k), encoded(v))).collect::<Vec<_>>().join("&")
}

fn mac(key: &[u8], text: &str) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(text.as_bytes());
    m.finalize().into_bytes().to_vec()
}

impl Signing<'_> {
    /// The Authorization header.
    fn authorization(&self, keys: &Keys) -> String {
        let headers: String = self.headers.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
        let names = self.headers.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
        let request = format!("{}\n{}\n{}\n{headers}\n{names}\n{}", self.method, self.path, query_string(self.query), self.body_hash);
        let day = &self.time[..8];
        let scope = format!("{day}/{}/s3/aws4_request", self.region);
        let text = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{}", self.time, hex::encode(Sha256::digest(request.as_bytes())));
        let first = SecretString::from(format!("AWS4{}", keys.secret.expose_secret()));
        let key = [day, self.region, "s3", "aws4_request"].iter().fold(first.expose_secret().as_bytes().to_vec(), |k, part| mac(&k, part));
        format!("AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={names},Signature={}", keys.id, hex::encode(mac(&key, &text)))
    }
}

/// The text of every `<tag>` in an answer. S3 answers are flat enough for this.
fn tagged(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let plain = |s: &str| s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&");
    xml.split(&open).skip(1).filter_map(|rest| rest.split_once(&close)).map(|(inside, _)| plain(inside)).collect()
}

pub struct Bucket {
    address: Address,
    keys: Keys,
    http: ureq::Agent,
}

impl Bucket {
    pub fn new(address: Address, keys: Keys) -> Bucket {
        let http = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // A redirect would need a new signature, and it means the address is wrong.
            .max_redirects(0)
            .timeout_global(Some(TIMEOUT))
            .timeout_connect(Some(CONNECT))
            .user_agent("KeyBook")
            // The certificates this computer trusts, so a storage of one's own works too.
            .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
            .build()
            .new_agent();
        Bucket { address, keys, http }
    }

    /// One signed request; the body of a good answer.
    fn send(&self, method: &str, name: Option<&str>, query: &[(&str, &str)], body: &[u8]) -> Result<Vec<u8>> {
        let a = &self.address;
        let path = match name {
            Some(n) => format!("/{}/{}{}", a.bucket, a.prefix, encoded(n)),
            None => format!("/{}", a.bucket),
        };
        let time = crate::backup::stamp(crate::model::now_us());
        let body_hash = hex::encode(Sha256::digest(body));
        let headers = [("host", a.host.as_str()), ("x-amz-content-sha256", &body_hash), ("x-amz-date", &time)];
        let authorization = Signing { method, path: &path, query, headers: &headers, body_hash: &body_hash, time: &time, region: a.region() }.authorization(&self.keys);
        let tail = if query.is_empty() { String::new() } else { format!("?{}", query_string(query)) };
        let mut r = http::Request::builder().method(method).uri(format!("{}://{}{path}{tail}", a.scheme, a.host)).header("authorization", authorization);
        for (k, v) in &headers[1..] {
            r = r.header(*k, *v);
        }
        let answer = if method == "PUT" {
            self.http.run(r.header("content-type", "application/octet-stream").body(body)?)
        } else {
            self.http.run(r.body(())?)
        };
        let mut answer = answer.map_err(|e| anyhow!("no answer from {}: {e}", a.host))?;
        let status = answer.status();
        let body = answer.body_mut().with_config().limit(MAX_ANSWER).read_to_vec().with_context(|| format!("{} stopped answering", a.host));
        if status.is_success() {
            return body;
        }
        let xml = String::from_utf8_lossy(&body.unwrap_or_default()).into_owned();
        let said = |tag: &str, max| tagged(&xml, tag).first().map(|t| clean(t, max)).filter(|t| !t.is_empty());
        let why = [said("Code", 60), said("Message", 160)].into_iter().flatten().collect::<Vec<_>>().join(": ");
        let why = if why.is_empty() && status.is_redirection() { "the bucket has another address".to_string() } else { why };
        bail!("{} answered {}{}{why}", a.host, status.as_u16(), if why.is_empty() { "" } else { " " })
    }

    pub fn put(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.send("PUT", Some(name), &[], bytes).map(|_| ())
    }

    pub fn get(&self, name: &str) -> Result<Vec<u8>> {
        self.send("GET", Some(name), &[], &[])
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        self.send("DELETE", Some(name), &[], &[]).map(|_| ())
    }

    /// Names in the bucket (inside the prefix of the address) that begin with `start`.
    pub fn names(&self, start: &str) -> Result<Vec<String>> {
        let prefix = format!("{}{start}", self.address.prefix);
        let mut names = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", prefix.as_str())];
            if let Some(token) = &next {
                query.insert(0, ("continuation-token", token));
            }
            let xml = String::from_utf8(self.send("GET", None, &query, &[])?).context("the list of the bucket is not text")?;
            names.extend(tagged(&xml, "Key").into_iter().filter_map(|k| k.strip_prefix(&self.address.prefix).map(str::to_string)));
            let more = tagged(&xml, "NextContinuationToken").pop();
            if more.is_none() || more == next {
                return Ok(names);
            }
            next = more;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn example_keys() -> Keys {
        Keys::new("AKIAIOSFODNN7EXAMPLE", SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string())).unwrap()
    }

    /// The examples of "Signature Calculations for the Authorization Header" in the AWS S3 API
    /// reference: same keys, time, bucket and requests, and the signatures printed there.
    fn example(method: &str, path: &str, query: &[(&str, &str)], more: &[(&str, &str)], body_hash: &str) -> String {
        let mut headers = vec![("host", "examplebucket.s3.amazonaws.com"), ("x-amz-content-sha256", body_hash), ("x-amz-date", "20130524T000000Z")];
        headers.extend(more);
        headers.sort();
        let s = Signing { method, path, query, headers: &headers, body_hash, time: "20130524T000000Z", region: "us-east-1" };
        s.authorization(&example_keys())
    }

    #[test]
    fn signatures_match_the_examples_of_aws() {
        let get = example("GET", "/test.txt", &[], &[("range", "bytes=0-9")], EMPTY);
        assert_eq!(
            get,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        let body = hex::encode(Sha256::digest(b"Welcome to Amazon S3."));
        let put = example("PUT", "/test%24file.text", &[], &[("date", "Fri, 24 May 2013 00:00:00 GMT"), ("x-amz-storage-class", "REDUCED_REDUNDANCY")], &body);
        assert!(put.ends_with("Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"), "{put}");
        let lifecycle = example("GET", "/", &[("lifecycle", "")], &[], EMPTY);
        assert!(lifecycle.ends_with("Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"), "{lifecycle}");
        let list = example("GET", "/", &[("max-keys", "2"), ("prefix", "J")], &[], EMPTY);
        assert!(list.ends_with("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"), "{list}");
    }

    #[test]
    fn the_address_is_the_one_the_storage_shows() {
        let a = Address::parse(" https://abc123.r2.cloudflarestorage.com/keybook-backups ").unwrap();
        assert_eq!((a.host.as_str(), a.bucket.as_str(), a.prefix.as_str(), a.region()), ("abc123.r2.cloudflarestorage.com", "keybook-backups", "", "auto"));
        let a = Address::parse("https://s3.eu-central-003.backblazeb2.com/b/mac/home/").unwrap();
        assert_eq!((a.prefix.as_str(), a.region()), ("mac/home/", "eu-central-003"));
        assert_eq!(a.to_string(), "https://s3.eu-central-003.backblazeb2.com/b/mac/home/");
        let a = Address::parse("https://my.copies.s3.eu-west-1.amazonaws.com/").unwrap();
        assert_eq!((a.host.as_str(), a.bucket.as_str(), a.region()), ("s3.eu-west-1.amazonaws.com", "my.copies", "eu-west-1"));
        let a = Address::parse("http://127.0.0.1:9000/b").unwrap();
        assert_eq!((a.host.as_str(), a.region()), ("127.0.0.1:9000", "us-east-1"));
    }

    #[test]
    fn a_wrong_address_is_refused() {
        for bad in ["", "keybook", "https://", "https://host.example", "https://host.example/", "http://host.example/b", "ftp://host.example/b", "https://id:key@host.example/b", "https://host.example/b?x=1", "https://host.example/b/../c", "https://host.example/b/a%2Fb"] {
            assert!(Address::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_password_is_not_an_access_key_id() {
        let secret = || SecretString::from("s".to_string());
        assert!(Keys::new("my pass word!", secret()).is_err() && Keys::new("", secret()).is_err());
        assert!(Keys::new("AKIAIOSFODNN7EXAMPLE", SecretString::from(" ".to_string())).is_err());
    }

    #[test]
    fn names_and_errors_are_read_from_the_answers() {
        let xml = "<ListBucketResult><Contents><Key>a&amp;b</Key></Contents><Contents><Key>c</Key></Contents></ListBucketResult>";
        assert_eq!(tagged(xml, "Key"), ["a&b", "c"]);
        assert!(tagged(xml, "NextContinuationToken").is_empty());
    }
}
