//! The `/Contents` string of a signature dictionary is not encrypted in an
//! encrypted document (ISO 32000-2, 7.6.2), because the signature is made after
//! the encryption.
//!
//! The fixture is encrypted with AES-256 and an empty user password. It was
//! written by qpdf (pikepdf 10). `/Contents` of the signature is only a short
//! placeholder:
//!
//! ```python
//! pdf = pikepdf.new()
//! pdf.add_blank_page()
//! pdf.Root.Sig = pdf.make_indirect(pikepdf.Object.parse(
//!     b"<</Type/Sig/Filter/Adobe.PPKLite/ByteRange[0 10 20 10]"
//!     b"/Contents<30030201050000000000>/Reason(why)>>"))
//! pdf.Root.Note = pdf.make_indirect(pikepdf.Object.parse(
//!     b"<</Type/Annot/Subtype/Text/Contents(note)>>"))
//! pdf.save("encrypted-signature.pdf",
//!          encryption=pikepdf.Encryption(owner="owner", user="", R=6),
//!          object_stream_mode=pikepdf.ObjectStreamMode.disable)
//! ```

use pdf::file::FileOptions;
use pdf::object::{PlainRef, Resolve};

const PDF: &[u8] = include_bytes!("resources/encrypted-signature.pdf");

#[test]
fn signature_contents_are_not_decrypted() {
    let file = FileOptions::cached().load(PDF).unwrap();
    let r = file.resolver();
    let string = |id, key: &str| {
        let dict = r.resolve(PlainRef { id, gen: 0 }).unwrap().into_dictionary().unwrap();
        dict.get(key).unwrap().as_string().unwrap().as_bytes().to_vec()
    };

    assert_eq!(string(4, "Contents"), b"\x30\x03\x02\x01\x05\0\0\0\0\0");
    // the other strings are encrypted
    assert_eq!(string(4, "Reason"), b"why");
    assert_eq!(string(2, "Contents"), b"note");
}
