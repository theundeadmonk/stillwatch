//! One `Message` as bytes, and back.
//!
//! A frame is one whole message, at most `MAX` bytes. Numbers are little endian,
//! and each tag is one byte that must never change its meaning:
//!
//! - an end is only its tag
//! - a row is its tag, the route, the kind of check, the path, and then
//!   - if complete, the facts, the file and product version, then 0, or 1 and the
//!     eight parts of the fixed versions, and last the product and company name
//!   - if partial, the facts
//!   - if failed, the `token` of the reason, up to the end of the frame
//!
//! A text is its length in bytes as a `u16` and then that much UTF-8. A version
//! or name of length 0 is one the file does not have. The facts are the size and
//! then the creation time, a `u64` each.
//!
//! Both sides must be of the same build, as a frame does not say its format.
//!
//! This keeps all that a `Row` holds today but its scope. That is never sent, as
//! only the side that writes the database can be trusted with it. Both sides
//! refuse what the inspector could not have given, without saying why.
//!
//! A frame that decodes is well formed and no more. Its text is still untrusted,
//! and an end is only what the sender claims. What carries the frames must keep
//! each one whole and all of them in order, which nothing here can check.

use super::{
    super::{PATH_UNITS, TEXT_CHARS, valid_path, valid_text},
    session::{Check, Facts, Message, Row, Versions, token},
};
use crate::{Route, inspect::Reason, pe::FixedVersions};
use std::mem;

const END: u8 = 1;
const ROW: u8 = 2;

const STARTUP: u8 = 1;
const LIVE: u8 = 2;

const COMPLETE: u8 = 1;
const PARTIAL: u8 = 2;
const FAILED: u8 = 3;

/// The longest frame, which is a complete check: its tags, path, facts, two
/// versions, two names and fixed versions.
pub const MAX: usize = 3 + (2 + 3 * PATH_UNITS) + 2 * 8 + 4 * (2 + 4 * TEXT_CHARS) + (1 + 8 * 2);

/// The frame of `message`. `None` if it is a row of another scope than `scope`
/// or one that `decode` would refuse.
pub fn encode(scope: i64, message: &Message) -> Option<Vec<u8>> {
    let row = match message {
        Message::Row(row) => row,
        Message::End => return Some(vec![END]),
    };
    if row.scope != scope || !valid_path(&row.path) {
        return None;
    }
    let route = match row.route {
        Route::Startup => STARTUP,
        Route::Live => LIVE,
    };
    let kind = match row.check {
        Check::Complete { .. } => COMPLETE,
        Check::Partial { .. } => PARTIAL,
        Check::Failed { .. } => FAILED,
    };
    let mut frame = vec![ROW, route, kind];
    put_text(&mut frame, &row.path)?;
    match &row.check {
        Check::Complete { facts, versions } => {
            put_facts(&mut frame, facts);
            put_optional(&mut frame, versions.file.as_deref())?;
            put_optional(&mut frame, versions.product.as_deref())?;
            frame.push(versions.fixed.is_some().into());
            if let Some(FixedVersions { file, product }) = versions.fixed {
                for part in file.into_iter().chain(product) {
                    frame.extend(part.to_le_bytes());
                }
            }
            put_optional(&mut frame, versions.product_name.as_deref())?;
            put_optional(&mut frame, versions.company_name.as_deref())?;
        }
        Check::Partial { facts } => put_facts(&mut frame, facts),
        Check::Failed { reason } => frame.extend(token(*reason)?.as_bytes()),
    }
    Some(frame)
}

fn put_text(frame: &mut Vec<u8>, text: &str) -> Option<()> {
    frame.extend(u16::try_from(text.len()).ok()?.to_le_bytes());
    frame.extend(text.as_bytes());
    Some(())
}

/// Puts a version or name, or that the file does not have it.
fn put_optional(frame: &mut Vec<u8>, text: Option<&str>) -> Option<()> {
    // An empty one would read as absent.
    if text.is_some_and(|text| !valid_text(text)) {
        return None;
    }
    put_text(frame, text.unwrap_or_default())
}

fn put_facts(frame: &mut Vec<u8>, facts: &Facts) {
    frame.extend(facts.size.to_le_bytes());
    frame.extend(facts.created.to_le_bytes());
}

/// The message that is exactly `frame`, with a row put under `scope`. `None` if
/// there is anything wrong with it.
pub fn decode(scope: i64, frame: &[u8]) -> Option<Message> {
    if frame.len() > MAX {
        return None;
    }
    let mut rest = Rest(frame);
    let message = match rest.byte()? {
        END => Message::End,
        ROW => Message::Row(rest.row(scope)?),
        _ => return None,
    };
    rest.0.is_empty().then_some(message)
}

/// Decodes each of `frames` when it is asked for, and ends for good at the first
/// one that is refused. To `receive` that is a stream that was cut off.
pub fn decode_all(
    scope: i64,
    frames: impl Iterator<Item = Vec<u8>>,
) -> impl Iterator<Item = Message> {
    frames.map_while(move |frame| decode(scope, &frame)).fuse()
}

/// What is left of a frame. Each part is taken from its start, or is `None` if
/// it is not all there or not valid. Nothing is copied before it was checked.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    fn text(&mut self) -> Option<&'a str> {
        let length = u16::from_le_bytes(self.array()?);
        let (taken, rest) = self.0.split_at_checked(length.into())?;
        self.0 = rest;
        str::from_utf8(taken).ok()
    }

    fn row(&mut self, scope: i64) -> Option<Row> {
        let route = match self.byte()? {
            STARTUP => Route::Startup,
            LIVE => Route::Live,
            _ => return None,
        };
        let kind = self.byte()?;
        let path = self.text().filter(|path| valid_path(path))?;
        let check = match kind {
            COMPLETE => Check::Complete {
                facts: self.facts()?,
                versions: Versions {
                    file: self.optional()?,
                    product: self.optional()?,
                    fixed: self.fixed()?,
                    product_name: self.optional()?,
                    company_name: self.optional()?,
                },
            },
            PARTIAL => Check::Partial {
                facts: self.facts()?,
            },
            FAILED => Check::Failed {
                reason: self.reason()?,
            },
            _ => return None,
        };
        Some(Row {
            scope,
            route,
            path: path.into(),
            check,
        })
    }

    fn facts(&mut self) -> Option<Facts> {
        Some(Facts {
            size: u64::from_le_bytes(self.array()?),
            created: u64::from_le_bytes(self.array()?),
        })
    }

    /// `Some(None)` is a version or name that the file does not have.
    fn optional(&mut self) -> Option<Option<String>> {
        match self.text()? {
            "" => Some(None),
            text => valid_text(text).then(|| Some(text.into())),
        }
    }

    /// `Some(None)` is a file without fixed versions.
    fn fixed(&mut self) -> Option<Option<FixedVersions>> {
        match self.byte()? {
            0 => Some(None),
            1 => Some(Some(FixedVersions {
                file: self.parts()?,
                product: self.parts()?,
            })),
            _ => None,
        }
    }

    fn parts(&mut self) -> Option<[u16; 4]> {
        let mut parts = [0; 4];
        for part in &mut parts {
            *part = u16::from_le_bytes(self.array()?);
        }
        Some(parts)
    }

    /// Takes all that is left.
    fn reason(&mut self) -> Option<Reason> {
        let rest = mem::take(&mut self.0);
        let mut known = Reason::ALL.into_iter();
        known.find(|reason| token(*reason).is_some_and(|token| token.as_bytes() == rest))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Store, alone, failed,
            session::{self, Cause, Handled, Status},
        },
        *,
    };
    use crate::delivery::worker::tests::bounded;

    const PATH: &str = r"C:\App\a.exe";

    /// A row and its frame, spelled out as neither may ever change alone.
    fn example() -> (Row, Vec<u8>) {
        let row = Row {
            scope: 1,
            route: Route::Live,
            path: "C:\\\u{e9}.exe".into(),
            check: Check::Complete {
                facts: Facts {
                    size: 0x0102_0304_0506_0708,
                    created: 1 << 63,
                },
                versions: Versions {
                    file: Some("1|2".into()),
                    product: None,
                    fixed: Some(FixedVersions {
                        file: [1, 0x0203, 0, 0xffff],
                        product: [4, 5, 6, 0x8000],
                    }),
                    product_name: Some("\u{540d}".into()),
                    company_name: Some("Co".into()),
                },
            },
        };
        let frame = [
            &[2, 2, 1][..],
            b"\x09\0C:\\\xc3\xa9.exe",
            &[8, 7, 6, 5, 4, 3, 2, 1],
            &[0, 0, 0, 0, 0, 0, 0, 0x80],
            b"\x03\x001|2",
            &[0, 0],
            &[1],
            &[1, 0, 3, 2, 0, 0, 0xff, 0xff],
            &[4, 0, 5, 0, 6, 0, 0, 0x80],
            b"\x03\0\xe5\x90\x8d",
            b"\x02\0Co",
        ];
        (row, frame.concat())
    }

    /// The frame of a complete check without fixed versions, whether or not
    /// its texts are valid.
    fn raw(texts: [&[u8]; 5]) -> Vec<u8> {
        let [path, file, product, product_name, company_name] = texts.map(|text| {
            let length = u16::try_from(text.len()).unwrap().to_le_bytes();
            [&length, text].concat()
        });
        let tags = &[2, 2, 1][..];
        let versions = [tags, &path, &[0; 16], &file, &product, &[0]].concat();
        [versions, product_name, company_name].concat()
    }

    fn complete(path: &str, versions: Versions) -> Row {
        Row {
            path: path.into(),
            check: Check::Complete {
                facts: Facts {
                    size: 0,
                    created: 0,
                },
                versions,
            },
            ..failed(Route::Live, "", Reason::Unknown)
        }
    }

    fn encoded(row: &Row) -> Option<Vec<u8>> {
        encode(row.scope, &Message::Row(row.clone()))
    }

    fn decoded(frame: &[u8]) -> Option<Row> {
        match decode(1, frame)? {
            Message::Row(row) => Some(row),
            Message::End => panic!("an end"),
        }
    }

    /// Fails unless `row` comes back as it was. Gives the length of its frame.
    fn round_trip(row: Row) -> usize {
        let frame = encoded(&row).unwrap();
        assert_eq!(decoded(&frame), Some(row));
        frame.len()
    }

    #[test]
    fn a_frame_has_exactly_the_agreed_bytes() {
        let (row, frame) = example();
        assert_eq!(encoded(&row).as_ref(), Some(&frame));
        assert_eq!(decoded(&frame), Some(row.clone()));

        // The scope is that of the writer, whatever the sender has.
        assert!(encode(2, &Message::Row(row.clone())).is_none());
        let Some(Message::Row(other)) = decode(2, &frame) else {
            panic!("no row");
        };
        assert_eq!(other, Row { scope: 2, ..row });

        assert_eq!(encode(1, &Message::End), Some(vec![1]));
        assert!(matches!(decode(1, &[1]), Some(Message::End)));
    }

    #[test]
    fn every_kind_of_row_comes_back_unchanged_up_to_the_longest() {
        let some = |text: &str| Some(text.to_owned());
        let longest = |character: &str| Some(character.repeat(256));
        let fixed = Some(FixedVersions {
            file: [1, 2, 3, 4],
            product: [5, 6, 7, u16::MAX],
        });
        for (file, product, fixed, product_name, company_name) in [
            (None, None, None, None, None),
            (
                None,
                some("2026 | R1 \u{e9}"),
                None,
                some("T\u{f6}\u{f6}l"),
                None,
            ),
            (some("1.0"), some("1"), fixed, None, some("\u{540d}")),
        ] {
            let versions = Versions {
                file,
                product,
                fixed,
                product_name,
                company_name,
            };
            round_trip(complete(PATH, versions));
        }
        for (route, size, created) in [(Route::Startup, u64::MAX, 0), (Route::Live, 0, u64::MAX)] {
            let check = Check::Partial {
                facts: Facts { size, created },
            };
            round_trip(Row {
                check,
                ..failed(route, PATH, Reason::Unknown)
            });
            for reason in Reason::ALL {
                if reason != Reason::Incomplete {
                    round_trip(failed(route, PATH, reason));
                }
            }
        }

        // The most bytes that any part can have, and the most pairs in a path.
        let versions = Versions {
            file: longest("\u{1f600}"),
            product: longest("\u{1f601}"),
            fixed,
            product_name: longest("\u{1f602}"),
            company_name: longest("\u{1f603}"),
        };
        let length = round_trip(complete(&"\u{20ac}".repeat(1024), versions.clone()));
        assert_eq!((length, MAX), (7214, 7214));
        round_trip(complete(&"\u{1f600}".repeat(512), versions));
    }

    #[test]
    fn what_the_inspector_could_not_have_given_is_refused_both_ways() {
        let long_path = format!("{}a", "\u{1f600}".repeat(512));
        let long_text = "1".repeat(257);
        let path = PATH.as_bytes();
        assert!(decoded(&raw([path, b"1", b"", b"", b"1"])).is_some());

        for bad in ["", &long_path] {
            assert!(encoded(&complete(bad, Versions::default())).is_none());
            assert!(decoded(&raw([bad.as_bytes(), b"", b"", b"", b""])).is_none());
        }
        // An empty text can only be refused here, as it would read as absent.
        for bad in ["", &long_text] {
            let bad = Some(bad.to_owned());
            let file = Versions {
                file: bad.clone(),
                ..Versions::default()
            };
            let product = Versions {
                product: bad.clone(),
                ..Versions::default()
            };
            let product_name = Versions {
                product_name: bad.clone(),
                ..Versions::default()
            };
            let company_name = Versions {
                company_name: bad,
                ..Versions::default()
            };
            for versions in [file, product, product_name, company_name] {
                assert!(encoded(&complete(PATH, versions)).is_none());
            }
        }
        let long_text = long_text.as_bytes();
        for texts in [
            [path, long_text, b"", b"", b""],
            [path, b"", long_text, b"", b""],
            [path, b"", b"", long_text, b""],
            [path, b"", b"", b"", long_text],
            [b"\xff", b"", b"", b"", b""],
            [path, b"\xc3", b"", b"", b""],
            [path, b"", b"\xed\xa0\x80", b"", b""],
            [path, b"", b"", b"\xc3", b""],
            [path, b"", b"", b"", b"\xed\xa0\x80"],
        ] {
            assert!(decoded(&raw(texts)).is_none(), "{texts:?}");
        }

        assert!(encoded(&failed(Route::Live, PATH, Reason::Incomplete)).is_none());
        let reason = |token: &str| [&[2, 2, 3, 1, 0, b'a'], token.as_bytes()].concat();
        assert!(decoded(&reason("in-use")).is_some());
        for bad in ["", "in-us", "in-use ", "In-use", "incomplete"] {
            assert!(decoded(&reason(bad)).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_damaged_frame_is_refused() {
        let (_, frame) = example();
        for length in 0..frame.len() {
            assert!(decode(1, &frame[..length]).is_none(), "{length}");
        }
        assert!(decode(1, &[&frame[..], &[0]].concat()).is_none());
        assert!(decode(1, &[1, 0]).is_none());
        assert!(decode(1, &vec![2; MAX + 1]).is_none());
        // The tags, both bytes of each length, and the tag of the fixed versions.
        for (place, bad) in [
            (0, 0),
            (0, 3),
            (1, 0),
            (1, 3),
            (2, 0),
            (2, 4),
            (3, 8),
            (4, 0xff),
            (30, 2),
            (31, 0xff),
            (35, 1),
            (36, 0xff),
            (37, 2),
            (54, 2),
            (55, 0xff),
            (59, 1),
            (60, 0xff),
        ] {
            let mut frame = frame.clone();
            frame[place] = bad;
            assert!(decode(1, &frame).is_none(), "{bad} at {place}");
        }
    }

    #[test]
    fn a_malformed_frame_cuts_the_stream_off_for_good() {
        bounded(|| {
            let (row, frame) = example();
            let malformed = frame[..frame.len() - 1].to_vec();
            let frames = [frame, malformed, vec![END]];
            let mut messages = decode_all(1, frames.clone().into_iter());
            assert!(matches!(messages.next(), Some(Message::Row(_))));
            for _ in 0..2 {
                assert!(messages.next().is_none());
            }

            // So the end behind it never confirms the attempt.
            let store = Store::in_wal_mode("store-codec");
            let mut handled = Vec::new();
            let received = session::receive(
                store.begin(false).unwrap(),
                decode_all(1, frames.into_iter()),
                |done| handled.push(done),
            );
            assert_eq!(received.err(), Some(Cause::Uncertain.into()));
            assert_eq!(handled, [Handled::Saved]);
            let uncertain = Status::Pending { prior: false };
            let rows = vec![alone(1, row)];
            assert_eq!(store.read(store.latest()), (uncertain, rows));
            store.remove();
        });
    }
}
