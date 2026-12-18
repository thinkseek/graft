//! RFC 4918 WebDAV PROPFIND response generation used by t5540. Other DAV
//! methods (MKCOL/PUT/MOVE/DELETE/LOCK/UNLOCK/OPTIONS) are handled in dispatch.

use std::path::Path;

use crate::httpmod::Request;
use crate::reply::{Reply, h};

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn write_entry(buf: &mut String, href: &str, is_dir: bool) {
    let res_type = if is_dir {
        "<D:resourcetype><D:collection/></D:resourcetype>"
    } else {
        "<D:resourcetype/>"
    };
    buf.push_str(&format!(
        "<D:response><D:href>{}</D:href><D:propstat><D:prop>{res_type}\
         <D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope>\
         <D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>\
         </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        xml_escape(href)
    ));
}

pub fn propfind(req: &Request, file_path: &Path) -> Reply {
    let info = match std::fs::metadata(file_path) {
        Ok(i) => i,
        Err(_) => return Reply::buf(404, vec![], Vec::new()),
    };

    let mut buf =
        String::from(r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#);

    let mut base_href = req.path.clone();
    if info.is_dir() && !base_href.ends_with('/') {
        base_href.push('/');
    }
    write_entry(&mut buf, &base_href, info.is_dir());

    if info.is_dir()
        && req.header("Depth").unwrap_or("") != "0"
        && let Ok(entries) = std::fs::read_dir(file_path)
    {
        for e in entries.flatten() {
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let mut child = format!("{}{}", base_href, e.file_name().to_string_lossy());
            if is_dir {
                child.push('/');
            }
            write_entry(&mut buf, &child, is_dir);
        }
    }

    buf.push_str("</D:multistatus>");
    Reply::buf(
        207,
        vec![h("Content-Type", r#"text/xml; charset="utf-8""#)],
        buf.into_bytes(),
    )
}
