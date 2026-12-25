use core::cell::Cell;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use super::{fill, relative, Grant, Kind, Place, Referrer};
use crate::folder;

/// A stand-in signer: a file's link is `E<base64url of its URL>`, a folder's `F<...>`, so a test can read back what
/// each link grants, and `signed` counts them.
fn stand_in(signed: &Cell<usize>) -> impl FnMut(Grant<'_>) -> String + '_ {
    move |grant| {
        signed.set(signed.get() + 1);
        match grant {
            Grant::File(file) => format!("E{}", URL_SAFE_NO_PAD.encode(file.as_str())),
            Grant::Folder(folder) => format!("F{}", URL_SAFE_NO_PAD.encode(folder.as_str())),
        }
    }
}

/// The link a manifest was asked through in these tests, and the folder it opens when it is a folder link.
const LINK: &str = "L0";

fn url(text: &str) -> url::Url {
    text.parse().unwrap()
}

/// The place of a manifest served from `truth` and asked for as `/s/L0<asked>`.
fn place(truth: &str, asked: &str) -> Place {
    Place::of(url(truth), &format!("/s/{LINK}{asked}"), None).unwrap()
}

/// The file a client fetches through Proteus when it resolves `written` at `at`, the way Proteus would open it:
/// `L0` through `folder`, a stand-in link by what it grants. `None` when it lands anywhere Proteus serves nothing.
fn fetched(at: &Place, folder: Option<&url::Url>, written: &str) -> Option<url::Url> {
    let client = at.client.join(&fill(written)).ok()?;
    if client.host_str() != Some("relay.invalid") {
        return None;
    }
    let (link, rest) = match client.path().strip_prefix("/s/")?.split_once('/') {
        Some((link, rest)) => (link, Some(rest)),
        None => (client.path().strip_prefix("/s/")?, None),
    };
    let decoded = |link: &str| String::from_utf8(URL_SAFE_NO_PAD.decode(link).ok()?).ok();
    if link == LINK {
        return folder::target(folder?, rest?, client.query());
    }
    if let Some(granted) = link.strip_prefix('F') {
        return folder::target(&url(&decoded(granted)?), rest?, client.query());
    }
    url::Url::parse(&decoded(link.strip_prefix('E')?)?).ok()
}

/// Refer one address at `at` through a referrer for `L0` (a folder link of `folder`, or a file link), and check the
/// written reference brings the client to the address's real file. Returns what was written and how many links
/// were signed.
fn refer(at: &Place, folder: Option<&str>, address: &str, kind: Kind) -> (Option<String>, usize) {
    let signed = Cell::new(0);
    let folder = folder.map(url);
    let mut referrer = Referrer::new(LINK, folder.clone(), stand_in(&signed));
    let written = referrer.refer(at, address, kind);
    let mut truth = at.truth.join(&fill(address)).unwrap();
    truth.set_fragment(None);
    let reference = written.as_deref().unwrap_or(address);
    if truth.scheme().starts_with("http") && written.is_some() || folder.is_some() {
        assert_eq!(
            fetched(at, folder.as_ref(), reference).as_ref(),
            Some(&truth),
            "{address:?} written as {reference:?}"
        );
    }
    (written, signed.get())
}

const FOLDER: &str = "https://cdn.example/show/";

#[test]
fn through_a_folder_link_a_relative_address_inside_it_stays_as_written() {
    let master = place("https://cdn.example/show/master.m3u8", "/master.m3u8");
    let variant = place("https://cdn.example/show/720/index.m3u8", "/720/index.m3u8");
    for (at, address) in [
        (&master, "720/index.m3u8"),
        (&master, "seg.ts?t=1"),
        (&master, "./seg.ts"),
        (&variant, "seg1.ts"),
        (&variant, "../480/index.m3u8"),
        (&variant, "seg1.ts#t=1"),
    ] {
        assert_eq!(
            refer(at, Some(FOLDER), address, Kind::File),
            (None, 0),
            "{address}"
        );
    }
}

#[test]
fn through_a_folder_link_an_address_that_would_leave_is_rewritten() {
    let at = place("https://cdn.example/show/720/index.m3u8", "/720/index.m3u8");
    // Inside the folder but written so the client would go straight to the target: a path through the link, unsigned.
    for (address, written) in [
        ("https://cdn.example/show/720/seg1.ts", "seg1.ts"),
        (
            "https://cdn.example/show/480/seg1.ts?t=1",
            "../480/seg1.ts?t=1",
        ),
        ("/show/720/seg1.ts", "seg1.ts"),
        ("//cdn.example/show/seg1.ts", "../seg1.ts"),
    ] {
        assert_eq!(
            refer(&at, Some(FOLDER), address, Kind::File),
            (Some(written.to_string()), 0),
            "{address}"
        );
    }
    // Outside it: a link for that one file, named for it.
    for address in [
        "https://other.example/a/seg1.ts?t=1",
        "https://cdn.example/other/seg1.ts",
        "/seg1.ts",
        "../../seg1.ts",
        "https://cdn.example/showcase/seg1.ts",
    ] {
        let (written, signed) = refer(&at, Some(FOLDER), address, Kind::File);
        let written = written.unwrap_or_else(|| panic!("{address} stayed as written"));
        assert!(written.starts_with("../../E"), "{address} became {written}");
        assert!(written.ends_with("/seg1.ts"), "{address} became {written}");
        assert_eq!(signed, 1, "{address}");
    }
}

#[test]
fn an_address_a_client_might_resolve_differently_is_rewritten() {
    let at = place("https://cdn.example/show/master.m3u8", "/master.m3u8");
    for address in ["a\\seg.ts", "%2e/seg.ts", "seg%2Ets"] {
        let (written, _) = refer(&at, Some(FOLDER), address, Kind::File);
        assert!(written.is_some(), "{address} stayed as written");
    }
}

#[test]
fn a_manifest_redirected_out_of_the_folder_has_every_address_rewritten() {
    // Asked for inside the folder, served from another host.
    let at = place("https://other.example/x/index.m3u8", "/index.m3u8");
    for address in [
        "seg1.ts",
        "720/index.m3u8",
        "https://other.example/x/seg2.ts",
    ] {
        let (written, signed) = refer(&at, Some(FOLDER), address, Kind::File);
        assert!(written.unwrap().starts_with("../E"), "{address}");
        assert_eq!(signed, 1);
    }
    // Redirected within the folder: the addresses still come back through it, unsigned.
    let at = place("https://cdn.example/show/moved/index.m3u8", "/index.m3u8");
    assert_eq!(
        refer(&at, Some(FOLDER), "seg1.ts", Kind::File),
        (Some("moved/seg1.ts".to_string()), 0)
    );
}

#[test]
fn through_a_file_link_every_address_gets_its_own_link() {
    // `/s/<link>` and `/s/<link>/<name>`, as v0.2.0 wrote them.
    for (asked, up) in [("", ""), ("/stream.m3u8", "../")] {
        let at = place("https://cdn.example/show/master.m3u8", asked);
        for address in [
            "seg1.ts",
            "https://cdn.example/show/seg1.ts",
            "/show/seg1.ts",
        ] {
            let (written, signed) = refer(&at, None, address, Kind::File);
            let expected = format!(
                "{up}E{}/seg1.ts",
                URL_SAFE_NO_PAD.encode("https://cdn.example/show/seg1.ts")
            );
            assert_eq!(
                written.as_deref(),
                Some(expected.as_str()),
                "{address} from {asked:?}"
            );
            assert_eq!(signed, 1);
        }
    }
}

#[test]
fn addresses_a_client_does_not_fetch_over_http_stay_as_they_are() {
    let at = place("https://cdn.example/show/master.m3u8", "/master.m3u8");
    for address in ["skd://key-id", "data:text/plain,hi", ""] {
        assert_eq!(refer(&at, None, address, Kind::File).0, None, "{address}");
    }
}

#[test]
fn an_address_with_no_file_name_gets_a_bare_link() {
    let at = place("https://cdn.example/show/master.m3u8", "");
    let (written, _) = refer(&at, None, "https://other.example/live/", Kind::File);
    assert_eq!(
        written,
        Some(format!(
            "E{}",
            URL_SAFE_NO_PAD.encode("https://other.example/live/")
        ))
    );
}

/// MovieBox's DASH, as the relay eval found it: segment templates relative to the manifest's own folder.
const MOVIEBOX_MEDIA: &str = "$RepresentationID$/$Number$.m4s";
const MOVIEBOX_INIT: &str = "$RepresentationID$/init.mp4";

#[test]
fn a_relative_segment_template_stays_as_written_through_a_folder_link() {
    let at = place(
        "https://cdn.example/dash/abc/index_web.mpd",
        "/index_web.mpd",
    );
    for template in [
        MOVIEBOX_MEDIA,
        MOVIEBOX_INIT,
        "seg_$Number%05d$.m4s",
        "v_$Bandwidth$/s-$Time$.m4s?x=$$",
    ] {
        assert_eq!(
            refer(
                &at,
                Some("https://cdn.example/dash/abc/"),
                template,
                Kind::Template
            ),
            (None, 0),
            "{template}"
        );
    }
}

#[test]
fn through_a_file_link_a_segment_template_gets_a_folder_link_for_its_folder() {
    let at = place(
        "https://cdn.example/dash/abc/index_web.mpd",
        "/index_web.mpd",
    );
    let folder = format!(
        "F{}",
        URL_SAFE_NO_PAD.encode("https://cdn.example/dash/abc/")
    );
    assert_eq!(
        refer(&at, None, MOVIEBOX_MEDIA, Kind::Template),
        (Some(format!("../{folder}/{MOVIEBOX_MEDIA}")), 1)
    );
    // The folder ends before the first `$` or query, wherever the template points.
    let (written, _) = refer(
        &at,
        None,
        "https://media.example/v/1/seg-$Number$.m4s?a=b/c",
        Kind::Template,
    );
    let folder = format!("F{}", URL_SAFE_NO_PAD.encode("https://media.example/v/1/"));
    assert_eq!(written, Some(format!("../{folder}/seg-$Number$.m4s?a=b/c")));
    let (written, _) = refer(&at, None, "../v/seg.m4s?n=$Number$&p=a/b", Kind::Template);
    let folder = format!("F{}", URL_SAFE_NO_PAD.encode("https://cdn.example/dash/v/"));
    assert_eq!(
        written,
        Some(format!("../{folder}/seg.m4s?n=$Number$&p=a/b"))
    );
}

#[test]
fn a_template_at_a_hosts_root_is_left_as_written() {
    // No link can name a host's root, so nothing could bring it back; it is left for the client to fetch as written.
    let at = place("https://cdn.example/index.mpd", "/index.mpd");
    assert_eq!(refer(&at, None, "$Number$.m4s", Kind::Template), (None, 0));
}

#[test]
fn a_template_with_no_identifier_is_one_file() {
    let at = place("https://cdn.example/dash/abc/index.mpd", "/index.mpd");
    let (written, signed) = refer(&at, None, "init.mp4", Kind::Template);
    assert!(written.unwrap().starts_with("../E"));
    assert_eq!(signed, 1);
}

#[test]
fn a_base_folder_elsewhere_gets_a_folder_link_and_a_base_file_a_file_link() {
    let at = place("https://cdn.example/dash/abc/index.mpd", "/index.mpd");
    let (written, signed) = refer(
        &at,
        Some("https://cdn.example/dash/abc/"),
        "https://media.example/v/",
        Kind::Base,
    );
    assert_eq!(
        written,
        Some(format!(
            "../F{}/",
            URL_SAFE_NO_PAD.encode("https://media.example/v/")
        ))
    );
    assert_eq!(signed, 1);
    let (written, _) = refer(
        &at,
        Some("https://cdn.example/dash/abc/"),
        "https://media.example/v/movie.mp4",
        Kind::Base,
    );
    assert!(written.unwrap().starts_with("../E"));
    // A base inside the folder, written absolute, goes through the folder link.
    assert_eq!(
        refer(
            &at,
            Some("https://cdn.example/dash/abc/"),
            "https://cdn.example/dash/abc/video/",
            Kind::Base
        ),
        (Some("video/".to_string()), 0)
    );
}

#[test]
fn a_folder_is_signed_once_and_its_files_come_through_it() {
    let at = place("https://cdn.example/dash/abc/index.mpd", "/index.mpd");
    let signed = Cell::new(0);
    let mut referrer = Referrer::new(LINK, None, stand_in(&signed));
    let first = referrer.refer(
        &at,
        "https://media.example/v/seg-$Number$.m4s",
        Kind::Template,
    );
    let second = referrer.refer(
        &at,
        "https://media.example/v/init-$RepresentationID$.mp4",
        Kind::Template,
    );
    let file = referrer.refer(&at, "https://media.example/v/sub/index.m4s", Kind::File);
    assert_eq!(signed.get(), 1);
    let folder = format!(
        "../F{}/",
        URL_SAFE_NO_PAD.encode("https://media.example/v/")
    );
    assert_eq!(first, Some(format!("{folder}seg-$Number$.m4s")));
    assert_eq!(second, Some(format!("{folder}init-$RepresentationID$.mp4")));
    assert_eq!(file, Some(format!("{folder}sub/index.m4s")));
}

#[test]
fn a_reference_climbs_only_as_far_as_it_must() {
    let rel = |base: &str, target: &str| relative(&url(base), &url(target));
    let r = "https://relay.invalid";
    assert_eq!(rel(&format!("{r}/s/L"), &format!("{r}/s/E/a.ts")), "E/a.ts");
    assert_eq!(
        rel(&format!("{r}/s/L/n.m3u8"), &format!("{r}/s/E/a.ts")),
        "../E/a.ts"
    );
    assert_eq!(
        rel(
            &format!("{r}/s/L/a/b/i.m3u8"),
            &format!("{r}/s/L/a/c/s.ts?t=1")
        ),
        "../c/s.ts?t=1"
    );
    assert_eq!(
        rel(&format!("{r}/s/L/a/i.m3u8"), &format!("{r}/s/L/a/")),
        "./"
    );
    assert_eq!(
        rel(&format!("{r}/s/L/a/i.m3u8"), &format!("{r}/s/L/a/x:y.ts")),
        "./x:y.ts"
    );
    assert_eq!(
        rel(&format!("{r}/s/L/a/i.m3u8"), &format!("{r}/s/F/")),
        "../../F/"
    );
}

#[test]
fn a_template_is_filled_as_a_client_fills_it() {
    assert_eq!(fill("$RepresentationID$/$Number%05d$.m4s"), "1/1.m4s");
    assert_eq!(fill("a$$b$Time$"), "a$b1");
    assert_eq!(fill("open$end"), "open$end");
    assert_eq!(fill("plain.mp4"), "plain.mp4");
}
